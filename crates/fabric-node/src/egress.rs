//! Egress routes of this fabric: where their credentials are kept, and the gateway that uses them for the microVMs of this host.
//!
//! A credential is sealed with the key of a vault of its own ([`fabric_control::vault`]). Every holder has one share of the key, and a gateway asks enough of them for each request, so it keeps neither the credential nor the key. The frames between hosts are signed but not encrypted, so what carries a share is encrypted to a key that its receiver made for that one message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{Arc, OnceLock};
use std::sync::{Mutex, PoisonError};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
#[cfg(unix)]
use async_trait::async_trait;
use fabric_control::vault::{create_vault, SealedSecret, VaultId, VaultShare, VaultSharing};
#[cfg(unix)]
use fabric_control::vault::VaultKey;
use fabric_proxy::egress::EgressRoute;
#[cfg(unix)]
use fabric_proxy::egress::{EgressGateway, EgressVault};
use fabric_proxy::is_route_name;
#[cfg(unix)]
use fabric_schema::guest_rpc::GuestFleetResp;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::crypto::ActiveKeyExchange;
#[cfg(unix)]
use rustls::RootCertStore;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(unix)]
use crate::daemon::answer_guest;
use crate::daemon::{hex_encode, write_state_file, FabricDaemon, PeerEntry, PeerFrameOp};

/// A credential on its way into the vault. Its `Debug` form does not have it.
#[derive(Clone, PartialEq, Eq, Encode, Decode, Zeroize, ZeroizeOnDrop)]
#[cbor(transparent)]
pub struct Credential(#[cbor(with = "minicbor::bytes")] pub Vec<u8>);

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credential({} bytes)", self.0.len())
    }
}

/// A route with its sealed credential, the same on every host that has it.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct RouteRecord {
    #[n(0)]
    route: EgressRoute,
    #[n(1)]
    credential: SealedSecret,
    /// The vault whose key the credential is sealed with.
    #[n(2)]
    sharing: VaultSharing,
    #[n(3)]
    holders: BTreeSet<HostId>,
}

impl RouteRecord {
    fn digest(&self) -> FabricResult<Digest32> {
        Ok(Digest32(*blake3::hash(&encode(self)?).as_bytes()))
    }

    /// The hosts that have this record.
    fn hosts(&self) -> BTreeSet<HostId> {
        self.holders.union(&self.route.gateways).copied().collect()
    }
}

/// What one host has of a route.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct StoredRoute {
    #[n(0)]
    record: RouteRecord,
    /// `None` on a gateway that is not a holder.
    #[n(1)]
    share: Option<VaultShare>,
}

/// What `VaultStore` carries, encrypted.
#[derive(Debug, Encode, Decode)]
enum VaultChange {
    #[n(0)]
    Store(#[n(0)] Box<StoredRoute>),
    #[n(1)]
    Remove {
        #[n(0)]
        name: String,
    },
}

/// Asks a holder for its share of the credential of a route.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct ShareRequest {
    #[n(0)]
    name: String,
    /// The record that the share has to belong to, since a holder may have another version.
    #[n(1)]
    record: Digest32,
    /// Key that the answer is encrypted to.
    #[cbor(n(2), with = "minicbor::bytes")]
    public_key: Vec<u8>,
}

/// Bytes encrypted to a public key of X25519MLKEM768.
#[derive(Debug, Encode, Decode)]
#[cbor(map)]
struct EncryptedMessage {
    #[cbor(n(0), with = "minicbor::bytes")]
    key_share: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// The two hosts of a message, which it is bound to.
#[derive(Clone, Copy)]
struct Between {
    from: HostId,
    to: HostId,
}

impl EncryptedMessage {
    fn new(public_key: &[u8], between: Between, message: &[u8]) -> FabricResult<Self> {
        let exchange = X25519MLKEM768.start_and_complete(public_key).map_err(key_exchange)?;
        let key = message_key(exchange.secret.secret_bytes(), public_key, &exchange.pub_key, between);
        let ciphertext = cipher(&key)
            .encrypt(&Nonce::default(), Payload::from(message))
            .map_err(|_| FabricError::InvalidState("a message is too large to encrypt".into()))?;
        Ok(Self { key_share: exchange.pub_key, ciphertext })
    }

    fn open(
        &self,
        exchange: Box<dyn ActiveKeyExchange>,
        between: Between,
    ) -> FabricResult<Zeroizing<Vec<u8>>> {
        let public_key = exchange.pub_key().to_vec();
        let secret = exchange.complete(&self.key_share).map_err(key_exchange)?;
        let key = message_key(secret.secret_bytes(), &public_key, &self.key_share, between);
        cipher(&key)
            .decrypt(&Nonce::default(), Payload::from(&*self.ciphertext))
            .map(Zeroizing::new)
            .map_err(|_| FabricError::Denied("a message was not encrypted for this host".into()))
    }
}

fn key_exchange(e: rustls::Error) -> FabricError {
    FabricError::Denied(format!("key exchange: {e}"))
}

/// Key for one message, whose nonce can therefore be constant.
fn message_key(secret: &[u8], public_key: &[u8], key_share: &[u8], between: Between) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key("fabric-node egress vault message v1");
    // Each part has a length fixed by the key exchange or its type.
    for part in [secret, public_key, key_share, &between.from.0, &between.to.0] {
        hasher.update(part);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
}

fn encode(value: &impl Encode<()>) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value).map_err(|e| FabricError::InvalidState(format!("encode a route: {e}")))
}

fn decode<T: for<'b> Decode<'b, ()>>(bytes: &[u8]) -> FabricResult<T> {
    minicbor::decode(bytes).map_err(|e| FabricError::InvalidState(format!("decode a route: {e}")))
}

/// What this host has of the egress routes, in one file for each.
pub(crate) struct RouteStore {
    dir: PathBuf,
    /// The key that each peer was last given to encrypt a change with.
    offered: Mutex<BTreeMap<HostId, Box<dyn ActiveKeyExchange>>>,
    /// Held while this host makes a change, since a peer has one offered key for it.
    changing: AsyncMutex<()>,
    /// The authorities that the operating system trusts, read when the first microVM needs them.
    #[cfg(unix)]
    roots: OnceLock<RootCertStore>,
}

impl fmt::Debug for RouteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteStore").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl RouteStore {
    pub(crate) fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("egress"),
            offered: Mutex::default(),
            changing: AsyncMutex::default(),
            #[cfg(unix)]
            roots: OnceLock::new(),
        }
    }

    fn load(&self, name: &str) -> FabricResult<Option<StoredRoute>> {
        if !is_route_name(name) {
            return Ok(None);
        }
        match fs::read(self.dir.join(name)) {
            Ok(bytes) => decode(&Zeroizing::new(bytes)).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FabricError::Transport(format!("read egress route '{name}': {e}"))),
        }
    }

    fn apply(&self, change: &VaultChange) -> FabricResult<()> {
        match change {
            VaultChange::Store(stored) => {
                stored.record.route.validate()?;
                write_state_file(&self.dir, &stored.record.route.name, &Zeroizing::new(encode(stored)?))
            }
            VaultChange::Remove { name } if is_route_name(name) => {
                match fs::remove_file(self.dir.join(name)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        Err(FabricError::Transport(format!("remove egress route '{name}': {e}")))
                    }
                    _ => Ok(()),
                }
            }
            VaultChange::Remove { name } => {
                Err(FabricError::InvalidState(format!("'{name}' is not a route name")))
            }
        }
    }

    /// The routes that this host has.
    pub(crate) fn routes(&self) -> FabricResult<Vec<EgressRoute>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(FabricError::Transport(format!("list egress routes: {e}"))),
        };
        let mut routes = Vec::new();
        for entry in entries {
            let name = entry
                .map_err(|e| FabricError::Transport(format!("list egress routes: {e}")))?
                .file_name();
            // A temporary file has a dot in its name, which a route has not.
            if let Some(stored) = name.to_str().map(|name| self.load(name)).transpose()?.flatten() {
                routes.push(stored.record.route);
            }
        }
        routes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(routes)
    }

    #[cfg(unix)]
    fn roots(&self) -> FabricResult<RootCertStore> {
        if let Some(roots) = self.roots.get() {
            return Ok(roots.clone());
        }
        let found = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            return Err(FabricError::InvalidState(format!(
                "this host has no certificate authorities: {:?}",
                found.errors
            )));
        }
        Ok(self.roots.get_or_init(|| roots).clone())
    }
}

/// What the gateway for the microVMs of `0` works with.
#[cfg(unix)]
struct HostVault(FabricDaemon);

#[cfg(unix)]
#[async_trait]
impl EgressVault for HostVault {
    fn route(&self, name: &str) -> Option<EgressRoute> {
        let stored = self.0.egress.load(name).unwrap_or_else(|e| {
            eprintln!("egress: {e}");
            None
        })?;
        let route = stored.record.route;
        route.gateways.contains(&self.0.identity.host_id).then_some(route)
    }

    async fn credential(&self, route: &EgressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        self.0.open_credential(route).await
    }
}

impl FabricDaemon {
    /// Seal `credential` for `route` so that `threshold` of `holders` open it, and give every host its part. The route replaces an earlier one of the same name on all of them.
    ///
    /// Returns the names of peers that were not reached and may still have the earlier one. If the call fails, some hosts may have the new route and others the earlier one, and it has to be repeated.
    pub(crate) async fn put_egress_route(
        &self,
        route: EgressRoute,
        credential: &Credential,
        threshold: u16,
        holders: BTreeSet<HostId>,
    ) -> FabricResult<Vec<String>> {
        route.validate()?;
        // Refused here and not at the first request.
        route.injection.field(&credential.0)?;
        let (key, sharing, shares) = create_vault(VaultId::random()?, threshold, &holders)?;
        let sealed = key.seal(&credential.0, &encode(&route)?)?;
        let mut shares: BTreeMap<HostId, VaultShare> =
            shares.into_iter().map(|share| (share.holder(), share)).collect();
        let record = RouteRecord { route, credential: sealed, sharing, holders };

        let hosts = record.hosts();
        let peers = self.peers.lock().await.clone();
        let unknown = hosts.iter().find(|&host| *host != self.identity.host_id && !peers.contains_key(host));
        if let Some(host) = unknown {
            return Err(FabricError::NotFound(format!("host {} is not joined", hex_encode(&host.0))));
        }
        let change_for = |host: &HostId| {
            if hosts.contains(host) {
                VaultChange::Store(Box::new(StoredRoute { record: record.clone(), share: shares.remove(host) }))
            } else {
                VaultChange::Remove { name: record.route.name.clone() }
            }
        };
        self.change_egress_route(&peers, &hosts, change_for).await
    }

    /// Remove the route `name` with its credential from every host. Returns the names of peers that were not reached and may still have it.
    pub(crate) async fn remove_egress_route(&self, name: &str) -> FabricResult<Vec<String>> {
        let peers = self.peers.lock().await.clone();
        let change_for = |_: &HostId| VaultChange::Remove { name: name.to_owned() };
        self.change_egress_route(&peers, &BTreeSet::new(), change_for).await
    }

    /// Make the change that `change_for` gives for each host, which it is asked for once, on this one and all of `peers`. Fails if one of `needed` cannot, and otherwise returns the names of the others that could not.
    async fn change_egress_route(
        &self,
        peers: &BTreeMap<HostId, PeerEntry>,
        needed: &BTreeSet<HostId>,
        mut change_for: impl FnMut(&HostId) -> VaultChange,
    ) -> FabricResult<Vec<String>> {
        let _changing = self.egress.changing.lock().await;
        self.egress.apply(&change_for(&self.identity.host_id))?;
        let mut unreached = Vec::new();
        for (host, peer) in peers {
            if !needed.contains(host) && peer.check_understands(PeerFrameOp::VaultStore).is_err() {
                // It has never had a route.
                continue;
            }
            match self.change_egress_route_of(peer, &change_for(host)).await {
                Ok(()) => {}
                Err(e) if needed.contains(host) => {
                    return Err(FabricError::Transport(format!(
                        "peer {} did not take the route: {e}",
                        peer.meta.node_name
                    )));
                }
                Err(_) => unreached.push(peer.meta.node_name.clone()),
            }
        }
        Ok(unreached)
    }

    async fn change_egress_route_of(&self, peer: &PeerEntry, change: &VaultChange) -> FabricResult<()> {
        let key = self.call_peer_entry(peer, PeerFrameOp::VaultKey, Vec::new()).await?.payload;
        let between = Between { from: self.identity.host_id, to: peer.meta.host_id };
        let message = EncryptedMessage::new(&key, between, &Zeroizing::new(encode(change)?))?;
        self.call_peer_entry(peer, PeerFrameOp::VaultStore, encode(&message)?).await?;
        Ok(())
    }

    /// Answer `VaultKey` of the peer `from` with a public key for its next `VaultStore`.
    pub(crate) fn offer_vault_key(&self, from: HostId) -> FabricResult<Vec<u8>> {
        let exchange = X25519MLKEM768.start().map_err(key_exchange)?;
        let public_key = exchange.pub_key().to_vec();
        self.egress
            .offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(from, exchange);
        Ok(public_key)
    }

    /// Make the change that `VaultStore` of the peer `from` asks for. A frame that is sent again is refused, because its key was used.
    pub(crate) fn take_vault_change(&self, from: HostId, payload: &[u8]) -> FabricResult<()> {
        let exchange = self
            .egress
            .offered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&from)
            .ok_or_else(|| FabricError::Denied("no key was offered for this change".into()))?;
        let between = Between { from, to: self.identity.host_id };
        let change = decode::<EncryptedMessage>(payload)?.open(exchange, between)?;
        self.egress.apply(&decode(&change)?)
    }

    /// Answer `VaultShare` of the peer `from`, which has to be a gateway of the route in the version that this host has.
    pub(crate) fn give_share(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        let request: ShareRequest = decode(payload)?;
        let share = match self.egress.load(&request.name)? {
            Some(StoredRoute { record, share: Some(share) })
                if record.route.gateways.contains(&from) && record.digest()? == request.record =>
            {
                share
            }
            _ => {
                return Err(FabricError::Denied(format!(
                    "no share of route '{}' for this host",
                    request.name
                )))
            }
        };
        let between = Between { from: self.identity.host_id, to: from };
        encode(&EncryptedMessage::new(&request.public_key, between, &share.to_cbor()?)?)
    }
}

/// The gateway of this host.
#[cfg(unix)]
impl FabricDaemon {
    /// Open the credential of `route` with the shares of enough holders.
    async fn open_credential(&self, route: &EgressRoute) -> FabricResult<Zeroizing<Vec<u8>>> {
        let stored = self
            .egress
            .load(&route.name)?
            .filter(|stored| stored.record.route == *route)
            .ok_or_else(|| FabricError::NotFound(format!("route '{}' was replaced", route.name)))?;
        let record = stored.record;
        let threshold = record.sharing.threshold();
        let digest = record.digest()?;
        let mut shares: Vec<VaultShare> = stored.share.into_iter().collect();
        let mut failures = Vec::new();
        for holder in &record.holders {
            if shares.len() >= threshold {
                break;
            }
            if *holder == self.identity.host_id {
                continue;
            }
            match self.ask_for_share(*holder, &route.name, digest, &record.sharing).await {
                Ok(share) => shares.push(share),
                Err(e) => failures.push(e.to_string()),
            }
        }
        let purpose = encode(route)?;
        VaultKey::recover(&record.sharing, &shares)
            .and_then(|key| key.open(&record.credential, &purpose))
            .map_err(|e| FabricError::Denied(format!("credential of route '{}': {e}; {failures:?}", route.name)))
    }

    /// The share of `sharing` that `holder` has for the route `name` in the version `record`.
    async fn ask_for_share(
        &self,
        holder: HostId,
        name: &str,
        record: Digest32,
        sharing: &VaultSharing,
    ) -> FabricResult<VaultShare> {
        let peer = self
            .peers
            .lock()
            .await
            .get(&holder)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("holder {} is not joined", hex_encode(&holder.0))))?;
        let exchange = X25519MLKEM768.start().map_err(key_exchange)?;
        let request = ShareRequest {
            name: name.to_owned(),
            record,
            public_key: exchange.pub_key().to_vec(),
        };
        let answer = self.call_peer_entry(&peer, PeerFrameOp::VaultShare, encode(&request)?).await?;
        let between = Between { from: holder, to: self.identity.host_id };
        let share = VaultShare::from_cbor(&decode::<EncryptedMessage>(&answer.payload)?.open(exchange, between)?)?;
        sharing.check(&share)?;
        if share.holder() != holder {
            return Err(FabricError::Denied(format!("holder {} gave the share of another", hex_encode(&holder.0))));
        }
        Ok(share)
    }

    /// Answer a guest's `EgressStream` and be its egress gateway on the connection until the guest closes it.
    pub(crate) async fn serve_guest_egress(
        &self,
        vm_id_hex: Option<&str>,
        mut stream: tokio::net::UnixStream,
    ) -> FabricResult<()> {
        let vms = self.vms.lock().await;
        let vm = vm_id_hex.and_then(|id| vms.get(id)).map(|vm| {
            vm.info.vm_name.clone().unwrap_or_else(|| vm.info.vm_id_hex.clone())
        });
        drop(vms);
        let gateway = self
            .egress
            .roots()
            .and_then(|roots| EgressGateway::new(Arc::new(HostVault(self.clone())), roots));
        match (vm, gateway) {
            (Some(vm), Ok(gateway)) => {
                answer_guest(&mut stream, &GuestFleetResp::StreamReady).await?;
                gateway.serve_connection(&vm, stream).await
            }
            (vm, gateway) => {
                let message = match gateway {
                    Err(e) => e.to_string(),
                    Ok(_) => format!("no VM for an egress connection: {vm:?}"),
                };
                answer_guest(&mut stream, &GuestFleetResp::Error { message }).await
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
