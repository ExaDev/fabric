//! The [`PeeringGrant`]s of this host, each of which lets one microVM send to a host of another fabric, and the two hosts use each other.
//!
//! The host of the microVM signs a grant for its address and offers it to a host of the other fabric. When the operator there accepts it, that host signs it too and returns it, and both install it. From then on the two hosts have a tunnel, and the filter of the other host admits what the first one sends from the address. Two microVMs reach each other once each of them has a grant.
//!
//! One grant, whichever of the two hosts issued it, also lets each of them boot microVMs and run commands on the other, and has the ledger of each admit the receipts for that (Architecture Section 6.10). When the last one ends, the receipts of what still runs are refused, and it is throttled as any microVM without signed receipts.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fabric_ledger::FabricLedger;
use fabric_schema::cose::{CoseSignEnvelope, PEERING_GRANT_AAD, PeeringGrant};
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use overwire::derive_vm_vip;
use serde::{Deserialize, Serialize};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, hex_encode, write_state_file};
use crate::enrolment::unix_ms;
use crate::records::random_id;
use crate::usage_receipts::{parse_vm_id, verifying_key};
use crate::vips::VipDirectory;

const GRANTS_FILE: &str = "peering-grants.cbor";
const CONTENT_TYPE: &str = "application/fabric-peering-grant+cbor";
/// Offers of one peer that wait for an answer, so that a peer cannot fill the disk of another host.
const MAX_WAITING_OFFERS: usize = 64;

type GrantId = [u8; 16];

/// A grant as `PeeringGrants` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PeeringGrantInfo {
    #[n(1)]
    pub grant_id_hex: String,
    /// The host of the other fabric.
    #[n(2)]
    pub peer_host_id_hex: String,
    #[n(3)]
    pub peer_fabric_id_hex: String,
    /// The microVM that may send, which is of this host when `issued_here` is set and of the peer when it is not.
    #[n(4)]
    pub vm_name: String,
    #[n(5)]
    pub wg_vip: String,
    #[n(6)]
    pub issued_here: bool,
    /// Whether both hosts signed it. An offer lets nobody send.
    #[n(7)]
    pub accepted: bool,
    #[n(8)]
    pub expires_at_ms: u64,
}

/// Payload of `PeeringOffer`.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
struct Offer {
    #[n(1)]
    vm_name: String,
    /// The grant with the signature of the sender.
    #[n(2)]
    envelope: CoseSignEnvelope,
}

/// A grant of this host, or an offer of one, as the state directory has it.
#[derive(Debug, Clone, Encode, Decode)]
#[cbor(map)]
struct Held {
    #[n(1)]
    peer: HostId,
    #[n(2)]
    vm_name: String,
    #[n(3)]
    grant: PeeringGrant,
    /// `grant` with the signatures that it has.
    #[n(4)]
    envelope: CoseSignEnvelope,
    #[n(5)]
    issued_here: bool,
    #[n(6)]
    accepted: bool,
}

impl Held {
    fn peer_fabric(&self) -> FabricId {
        if self.issued_here { self.grant.peer_fabric_id } else { self.grant.issuer_fabric_id }
    }

    fn info(&self) -> PeeringGrantInfo {
        PeeringGrantInfo {
            grant_id_hex: hex_encode(&self.grant.grant_id),
            peer_host_id_hex: hex_encode(&self.peer.0),
            peer_fabric_id_hex: self.peer_fabric().to_hex(),
            vm_name: self.vm_name.clone(),
            wg_vip: Ipv6Addr::from(self.grant.bilateral_wg_vip).to_string(),
            issued_here: self.issued_here,
            accepted: self.accepted,
            expires_at_ms: self.grant.expires_at_ms,
        }
    }
}

/// What counts the accepted grants of the host `local`: the filter of its tunnel, and its ledger.
#[derive(Clone, Copy)]
pub(crate) struct GrantUsers<'a> {
    pub(crate) local: (HostId, FabricId),
    pub(crate) vips: &'a VipDirectory,
    pub(crate) ledger: &'a FabricLedger,
}

/// The grants and offers of this host that have not expired, as the state directory has them.
pub(crate) struct PeeringGrants {
    state_dir: PathBuf,
    held: Mutex<BTreeMap<GrantId, Held>>,
}

impl PeeringGrants {
    /// Reads the grants of `state_dir`, and installs the accepted ones for `users`. One that cannot be installed is left out, such as a grant of the fabric that this host left.
    pub(crate) fn open(state_dir: &Path, users: GrantUsers<'_>) -> FabricResult<Self> {
        let now = unix_ms()?;
        let held: Vec<Held> = match fs::read(state_dir.join(GRANTS_FILE)) {
            Ok(bytes) => minicbor::decode(&bytes)
                .map_err(|e| FabricError::InvalidState(format!("decode {GRANTS_FILE}: {e}")))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {GRANTS_FILE}: {e}"))),
        };
        let mut grants = BTreeMap::new();
        for held in held.into_iter().filter(|held| now < held.grant.expires_at_ms) {
            if held.accepted {
                if let Err(e) = install(users, &held, now) {
                    eprintln!("fabricd: the peering grant for {} does not count: {e}", held.vm_name);
                    continue;
                }
            }
            grants.insert(held.grant.grant_id, held);
        }
        Ok(Self { state_dir: state_dir.to_owned(), held: Mutex::new(grants) })
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<GrantId, Held>> {
        // `change` replaces the map as a whole, so it is whole after a panic too.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `change`, and stores the outcome before anyone sees it. Forgets what has expired.
    fn change<T>(
        &self,
        change: impl FnOnce(&mut BTreeMap<GrantId, Held>) -> FabricResult<T>,
    ) -> FabricResult<T> {
        let now = unix_ms()?;
        let mut held = self.lock();
        let mut next = held.clone();
        next.retain(|_, held| now < held.grant.expires_at_ms);
        let outcome = change(&mut next)?;
        let bytes = minicbor::to_vec(next.values().collect::<Vec<_>>())
            .map_err(|e| FabricError::InvalidState(format!("encode {GRANTS_FILE}: {e}")))?;
        write_state_file(&self.state_dir, GRANTS_FILE, &bytes)?;
        *held = next;
        Ok(outcome)
    }

    fn get(&self, id: GrantId) -> Option<Held> {
        self.lock().get(&id).cloned()
    }

    fn infos(&self, now_ms: u64) -> Vec<PeeringGrantInfo> {
        self.lock().values().filter(|held| now_ms < held.grant.expires_at_ms).map(Held::info).collect()
    }

    /// Whether `host` of the fabric `fabric` and this host accepted a grant, and so have a tunnel and may use each other.
    pub(crate) fn is_between(&self, host: HostId, fabric: FabricId, now_ms: u64) -> bool {
        self.lock().values().any(|held| {
            held.accepted
                && held.peer == host
                && held.peer_fabric() == fabric
                && now_ms < held.grant.expires_at_ms
        })
    }

    /// The addresses of microVMs of other fabrics that this host may send to, each with the host that it is on.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn routes(&self, now_ms: u64) -> BTreeMap<Ipv6Addr, HostId> {
        self.lock()
            .values()
            .filter(|held| held.accepted && !held.issued_here && now_ms < held.grant.expires_at_ms)
            .map(|held| (Ipv6Addr::from(held.grant.bilateral_wg_vip), held.peer))
            .collect()
    }

    /// Forgets every grant and offer between this host and `peer`, and has `users` admit nothing under them.
    pub(crate) fn forget(&self, peer: HostId, users: GrantUsers<'_>) -> FabricResult<()> {
        let held = self.lock().clone();
        let of_peer: Vec<_> = held.values().filter(|held| held.peer == peer).collect();
        if of_peer.is_empty() {
            return Ok(());
        }
        for held in of_peer {
            users.vips.remove_peering_grant(held.grant.grant_id)?;
            users.ledger.remove_peering_grant(held.grant.grant_id)?;
        }
        self.change(|held| {
            held.retain(|_, held| held.peer != peer);
            Ok(())
        })
    }
}

/// Has `users` admit what `held` allows, once both hosts have signed it.
fn install(users: GrantUsers<'_>, held: &Held, now_ms: u64) -> FabricResult<()> {
    let GrantUsers { local: (local, fabric), vips, ledger } = users;
    let parties = [(local, verifying_key(local)?), (held.peer, verifying_key(held.peer)?)];
    let grant = PeeringGrant::verify(&held.envelope, parties[0], parties[1], now_ms)?;
    if grant != held.grant {
        return Err(FabricError::Denied("the signatures are for another grant".into()));
    }
    vips.install_peering_grant(&held.envelope, parties, now_ms)?;
    ledger.register_peering_grant(&held.envelope, parties[0], parties[1], fabric, now_ms)
}

/// The fabric of `peer`, which has to be another one than `own`.
fn other_fabric(peer: &PeerEntry, own: FabricId) -> FabricResult<FabricId> {
    let name = &peer.meta.node_name;
    match peer.meta.fabric_id {
        Some(fabric) if fabric != own => Ok(fabric),
        Some(_) => Err(FabricError::Denied(format!(
            "{name} is of the fabric of this host, whose microVMs reach each other without a grant"
        ))),
        None => Err(FabricError::Unsupported(format!("{name} does not say which fabric it is of"))),
    }
}

fn encoded(value: &impl Encode<()>) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value).map_err(|e| FabricError::InvalidState(format!("encode a peering grant: {e}")))
}

fn decoded<T: for<'b> Decode<'b, ()>>(bytes: &[u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode a peering grant: {e}")))
}

fn unknown(id: GrantId) -> FabricError {
    FabricError::NotFound(format!("no offer of a peering grant {}", hex_encode(&id)))
}

impl FabricDaemon {
    /// Offers `peer`, the name or id of a host of another fabric, that the microVM `vm_name` of this host may send to it for `valid_ms` from now on.
    ///
    /// # Errors
    ///
    /// With `Denied` when the peer is of the same fabric or refuses the offer.
    pub(crate) async fn offer_peering(
        &self,
        peer: &str,
        vm_name: String,
        valid_ms: u64,
    ) -> FabricResult<PeeringGrantInfo> {
        let peer = self.resolve_target_peer(peer).await?;
        let (local, fabric) = (self.identity.host_id, self.identity.fabric_id);
        let grant = PeeringGrant {
            grant_id: random_id()?,
            peering_hop: 0,
            issuer_fabric_id: fabric,
            peer_fabric_id: other_fabric(&peer, fabric)?,
            residency_allow: Vec::new(),
            bilateral_wg_vip: derive_vm_vip(fabric, &vm_name).0.octets(),
            expires_at_ms: unix_ms()?.saturating_add(valid_ms),
        };
        let key = self.identity.signing_key();
        let envelope = CoseSignEnvelope::sign_ed25519_multi(
            &[(local, &key)],
            Some(CONTENT_TYPE),
            encoded(&grant)?,
            PEERING_GRANT_AAD,
        )?;
        let offer = encoded(&Offer { vm_name: vm_name.clone(), envelope: envelope.clone() })?;
        let held = Held {
            peer: peer.meta.host_id,
            vm_name,
            grant,
            envelope,
            issued_here: true,
            accepted: false,
        };
        let info = held.info();
        // The peer may accept before its answer to the offer is here.
        self.peering_grants.change(|grants| {
            grants.insert(held.grant.grant_id, held);
            Ok(())
        })?;
        self.call_peer_entry(&peer, PeerFrameOp::PeeringOffer, offer).await?;
        Ok(info)
    }

    /// Keeps the offer of the peer `from` until the operator accepts it or it expires. It takes the place of an earlier offer for the same microVM.
    pub(crate) async fn take_peering_offer(&self, from: HostId, payload: &[u8]) -> FabricResult<()> {
        let Offer { vm_name, envelope } = decoded(payload)?;
        let grant: PeeringGrant = decoded(&envelope.payload)?;
        let own = self.identity.fabric_id;
        let peer = self.known_peer(from).await?;
        if [grant.issuer_fabric_id, grant.peer_fabric_id] != [other_fabric(&peer, own)?, own] {
            return Err(FabricError::Denied("the grant is not from the fabric of the peer to that of this host".into()));
        }
        if grant.bilateral_wg_vip != derive_vm_vip(grant.issuer_fabric_id, &vm_name).0.octets() {
            return Err(FabricError::Denied(format!("the address of the grant is not that of '{vm_name}'")));
        }
        grant.validate(unix_ms()?)?;
        let signer = [(from, verifying_key(from)?)].into();
        envelope.verify_ed25519_all(&signer, &[from], PEERING_GRANT_AAD)?;
        self.peering_grants.change(|grants| {
            grants.retain(|_, held| {
                held.accepted
                    || held.issued_here
                    || held.peer != from
                    || held.grant.bilateral_wg_vip != grant.bilateral_wg_vip
            });
            if grants.contains_key(&grant.grant_id) {
                return Err(FabricError::AlreadyExists("another grant has this id".into()));
            }
            let waiting = grants.values().filter(|held| held.peer == from && !held.accepted && !held.issued_here);
            if waiting.count() >= MAX_WAITING_OFFERS {
                return Err(FabricError::Denied(format!(
                    "{MAX_WAITING_OFFERS} offers of this host wait for an answer already"
                )));
            }
            let held = Held { peer: from, vm_name, grant, envelope, issued_here: false, accepted: false };
            grants.insert(held.grant.grant_id, held);
            Ok(())
        })
    }

    /// Accepts the offer `grant_id_hex` of a peer, which has to be connected, and lets its microVM send to this host. Accepting it again changes nothing.
    pub(crate) async fn accept_peering(&self, grant_id_hex: &str) -> FabricResult<PeeringGrantInfo> {
        let id = parse_vm_id(grant_id_hex)
            .map_err(|_| FabricError::InvalidState(format!("'{grant_id_hex}' is no id of a peering grant")))?;
        let mut held = self.peering_grants.get(id).filter(|held| !held.issued_here).ok_or_else(|| unknown(id))?;
        if !held.accepted {
            let key = self.identity.signing_key();
            held.envelope.add_ed25519_signature((self.identity.host_id, &key), PEERING_GRANT_AAD)?;
            let peer = self.known_peer(held.peer).await?;
            // The peer goes first, because it can be asked again when this host fails after it.
            self.call_peer_entry(&peer, PeerFrameOp::PeeringAccept, encoded(&held.envelope)?).await?;
            self.keep_accepted(&mut held)?;
        }
        Ok(held.info())
    }

    /// Takes the grant back that the peer `from` accepted.
    pub(crate) fn take_accepted_peering(&self, from: HostId, payload: &[u8]) -> FabricResult<()> {
        let envelope: CoseSignEnvelope = decoded(payload)?;
        let id = decoded::<PeeringGrant>(&envelope.payload)?.grant_id;
        let offered = self.peering_grants.get(id).filter(|held| held.issued_here && held.peer == from);
        let mut held = offered.ok_or_else(|| unknown(id))?;
        if held.accepted {
            return Ok(());
        }
        held.envelope = envelope;
        self.keep_accepted(&mut held)
    }

    pub(crate) fn grant_users(&self) -> GrantUsers<'_> {
        let local = (self.identity.host_id, self.identity.fabric_id);
        GrantUsers { local, vips: &self.vips, ledger: &self.ledger }
    }

    /// Installs and stores `held`, which both hosts signed.
    fn keep_accepted(&self, held: &mut Held) -> FabricResult<()> {
        install(self.grant_users(), held, unix_ms()?)?;
        held.accepted = true;
        self.peering_grants.change(|grants| {
            grants.insert(held.grant.grant_id, held.clone());
            Ok(())
        })
    }

    pub(crate) fn list_peering_grants(&self) -> FabricResult<Vec<PeeringGrantInfo>> {
        Ok(self.peering_grants.infos(unix_ms()?))
    }

    async fn known_peer(&self, host: HostId) -> FabricResult<PeerEntry> {
        self.peers.lock().await.get(&host).cloned().ok_or_else(|| {
            FabricError::NotFound(format!("the host {} is not connected", hex_encode(&host.0)))
        })
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use fabric_schema::identity::derive_underlay_ula;

    use super::*;
    use crate::daemon::tests::pair_of_two_fabrics;
    use crate::membership::tests::restart;
    use crate::vips::Underlay;

    const VM: &str = "web";
    const HOUR_MS: u64 = 3_600_000;

    /// Has `daemon` know a WireGuard interface to `peer`, as the supervisor of a tunnel does.
    async fn connect(daemon: &FabricDaemon, peer: &FabricDaemon) {
        let underlay = Underlay {
            id: "lan",
            iface: "wg-lan",
            fabric: peer.identity().fabric_id,
            wg_mtu: 1420,
            inner_mtu: 1380,
        };
        daemon.vips.bind_underlay(peer.identity().host_id, underlay).await.unwrap();
    }

    /// Whether the filter of `daemon` admits what `sender` sends from the address of [`VM`] in the fabric of `owner`.
    fn admits(daemon: &FabricDaemon, sender: &FabricDaemon, owner: &FabricDaemon) -> bool {
        let of = sender.identity();
        let outer = derive_underlay_ula(of.fabric_id, &of.host_id, "lan").octets();
        let inner = derive_vm_vip(owner.identity().fabric_id, VM).0.octets();
        let rules = daemon.vips.controller().admission_rules(unix_ms().unwrap()).unwrap();
        rules.keys().any(|rule| rule.outer == outer && rule.inner == inner)
    }

    fn is_between(daemon: &FabricDaemon, peer: &FabricDaemon) -> bool {
        let peer = peer.identity();
        daemon.peering_grants.is_between(peer.host_id, peer.fabric_id, unix_ms().unwrap())
    }

    async fn offer(from: &FabricDaemon, to: &FabricDaemon) -> PeeringGrantInfo {
        let to = hex_encode(&to.identity().host_id.0);
        from.offer_peering(&to, VM.into(), HOUR_MS).await.unwrap()
    }

    /// Has `to` accept a grant of `from`.
    pub(crate) async fn grant(from: &FabricDaemon, to: &FabricDaemon) {
        grant_for(from, to, HOUR_MS).await;
    }

    /// The same as [`grant`], for `valid_ms` from now on.
    pub(crate) async fn grant_for(from: &FabricDaemon, to: &FabricDaemon, valid_ms: u64) {
        let peer = hex_encode(&to.identity().host_id.0);
        let offered = from.offer_peering(&peer, VM.into(), valid_ms).await.unwrap();
        to.accept_peering(&offered.grant_id_hex).await.unwrap();
    }

    #[tokio::test]
    async fn an_accepted_grant_opens_the_tunnel_between_two_fabrics() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        assert_ne!(a.identity().fabric_id, b.identity().fabric_id);
        connect(&a, &b).await;
        connect(&b, &a).await;

        let offered = offer(&a, &b).await;
        assert!(!offered.accepted);
        assert!(!admits(&b, &a, &a), "an offer lets nobody send");
        assert!(!is_between(&a, &b) && !is_between(&b, &a));

        let accepted = b.accept_peering(&offered.grant_id_hex).await.unwrap();
        assert!(accepted.accepted && !accepted.issued_here);
        assert!(admits(&b, &a, &a));
        assert!(!admits(&a, &b, &a), "the peer does not send from an address of this fabric");
        assert!(!admits(&b, &a, &b), "nor this host from one of the peer");
        assert!(is_between(&a, &b) && is_between(&b, &a));
        let vip = derive_vm_vip(a.identity().fabric_id, VM).0;
        let now = unix_ms().unwrap();
        assert_eq!(b.peering_grants.routes(now), BTreeMap::from([(vip, a.identity().host_id)]));
        assert_eq!(a.peering_grants.routes(now), BTreeMap::new());
        let issued = PeeringGrantInfo {
            peer_host_id_hex: hex_encode(&b.identity().host_id.0),
            peer_fabric_id_hex: b.identity().fabric_id.to_hex(),
            issued_here: true,
            ..accepted.clone()
        };
        assert_eq!(a.list_peering_grants().unwrap(), [issued]);

        assert_eq!(b.accept_peering(&offered.grant_id_hex).await.unwrap(), accepted);
        let expired = accepted.expires_at_ms;
        let host = a.identity();
        assert!(!b.peering_grants.is_between(host.host_id, host.fabric_id, expired));
        assert_eq!(b.peering_grants.routes(expired), BTreeMap::new());
    }

    #[tokio::test]
    async fn a_grant_and_an_offer_outlast_a_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        let accepted = offer(&a, &b).await;
        b.accept_peering(&accepted.grant_id_hex).await.unwrap();
        let waiting = offer(&b, &a).await;

        let b = restart(b).await;
        connect(&b, &a).await;
        assert!(admits(&b, &a, &a));
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        a.accept_peering(&waiting.grant_id_hex).await.unwrap();
        connect(&a, &b).await;
        assert!(admits(&a, &b, &b));
    }

    #[tokio::test]
    async fn a_peer_that_is_revoked_loses_its_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        let offered = offer(&a, &b).await;
        b.accept_peering(&offered.grant_id_hex).await.unwrap();
        connect(&b, &a).await;
        assert!(admits(&b, &a, &a));
        b.revoke_peer(a.identity().host_id).await.unwrap();
        assert!(!is_between(&b, &a));
        assert!(!admits(&b, &a, &a), "it may enrol again, and still not send under the grant");
        assert_eq!(b.list_peering_grants().unwrap(), []);
    }

    #[tokio::test]
    async fn an_offer_that_does_not_hold_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        let (of_a, of_b) = (a.identity(), b.identity());
        let grant = PeeringGrant {
            grant_id: [1; 16],
            peering_hop: 0,
            issuer_fabric_id: of_a.fabric_id,
            peer_fabric_id: of_b.fabric_id,
            residency_allow: Vec::new(),
            bilateral_wg_vip: derive_vm_vip(of_a.fabric_id, VM).0.octets(),
            expires_at_ms: unix_ms().unwrap() + HOUR_MS,
        };
        let key = of_a.signing_key();
        let send = async |grant: &PeeringGrant, signer: HostId| {
            let payload = encoded(grant).unwrap();
            let envelope =
                CoseSignEnvelope::sign_ed25519_multi(&[(signer, &key)], None, payload, PEERING_GRANT_AAD).unwrap();
            let offer = encoded(&Offer { vm_name: VM.into(), envelope }).unwrap();
            b.take_peering_offer(of_a.host_id, &offer).await
        };
        let stranger = FabricId([9; 5]);
        for refused in [
            PeeringGrant { issuer_fabric_id: stranger, ..grant.clone() },
            PeeringGrant { peer_fabric_id: stranger, ..grant.clone() },
            PeeringGrant { bilateral_wg_vip: derive_vm_vip(of_b.fabric_id, VM).0.octets(), ..grant.clone() },
            PeeringGrant { expires_at_ms: 1, ..grant.clone() },
            PeeringGrant { peering_hop: 1, ..grant.clone() },
        ] {
            assert!(send(&refused, of_a.host_id).await.is_err(), "{refused:?}");
        }
        assert!(send(&grant, HostId([9; 32])).await.is_err(), "the peer did not sign it");
        assert_eq!(b.list_peering_grants().unwrap(), []);
        send(&grant, of_a.host_id).await.unwrap();

        // The host that has the offer cannot state that the other one accepted it.
        let id = hex_encode(&grant.grant_id);
        assert!(a.accept_peering(&id).await.is_err());
        assert!(b.accept_peering(&id).await.is_err(), "the peer does not know of this offer");
        assert!(!is_between(&b, &a));
    }

    #[tokio::test]
    async fn hosts_of_one_fabric_need_no_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        b.join_fabric(a.found_fabric().await.unwrap()).await.unwrap();
        let b = restart(b).await;
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        let peer = hex_encode(&a.identity().host_id.0);
        let refused = b.offer_peering(&peer, VM.into(), HOUR_MS).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
    }
}
