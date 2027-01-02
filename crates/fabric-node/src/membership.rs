//! Which fabric this host belongs to.
//!
//! The addresses in the tunnels of a fabric contain its id, so its hosts agree on them only when they have the same one. A host starts as a fabric of its own, whose id comes from its key. When it is enrolled in another, it records the id of that and has it from its next start on, because all that runs has addresses with the present one.

use std::fs;
use std::io;
use std::path::Path;

use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, hex_encode, write_state_file};
use crate::enrolment::unix_ms;

/// The recorded id, as hex.
const FABRIC_ID_FILE: &str = "fabric_id";
/// Id that the operator gives the hosts of a fabric instead.
const FABRIC_ID_ENV: &str = "FABRIC_ID";

fn recorded(state_dir: &Path) -> FabricResult<Option<FabricId>> {
    match fs::read_to_string(state_dir.join(FABRIC_ID_FILE)) {
        Ok(id) => Ok(Some(FabricId::from_hex(id.trim())?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FabricError::Transport(format!("read {FABRIC_ID_FILE}: {e}"))),
    }
}

fn configured() -> FabricResult<Option<FabricId>> {
    Ok(std::env::var(FABRIC_ID_ENV).ok().map(|id| FabricId::from_hex(&id)).transpose()?)
}

/// The id for the next start of a host whose key gives the id `own`.
///
/// # Errors
///
/// When the operator configured another id than the recorded one, or either cannot be read.
pub(crate) fn fabric_of(state_dir: &Path, own: FabricId) -> FabricResult<FabricId> {
    choose(own, recorded(state_dir)?, configured()?)
}

fn choose(own: FabricId, recorded: Option<FabricId>, configured: Option<FabricId>) -> FabricResult<FabricId> {
    match (recorded, configured) {
        (Some(recorded), Some(configured)) if recorded != configured => Err(FabricError::InvalidState(format!(
            "{FABRIC_ID_ENV} is {}, but this host belongs to the fabric {}",
            configured.to_hex(),
            recorded.to_hex()
        ))),
        _ => Ok(configured.or(recorded).unwrap_or(own)),
    }
}

/// Which hosts a request may go between.
enum Between {
    /// Those of one fabric. The request is about what they decide or keep together: the state of a microVM or a workspace by its name, a microVM that comes here with its lease, or the loopback that their guests share. Another fabric has its own of the same names and ports.
    Members,
    /// Also two of different fabrics that have a `PeeringGrant`, because the sender uses the processors or the GPU of the receiver.
    Peered,
    /// Also two of different fabrics, for a microVM that the receiver booted for the sender. What serves the request finds the microVM in it and calls `check_tenant`.
    Tenant,
    /// All that are enrolled.
    Enrolled,
}

/// Names every operation, so that a new one is not open to another fabric unnoticed.
const fn between(op: PeerFrameOp) -> Between {
    match op {
        PeerFrameOp::DurableDiskCommitRoot
        | PeerFrameOp::DurableDiskGetRoot
        | PeerFrameOp::DurableDiskPutShard
        | PeerFrameOp::RootfsBlockHashes
        | PeerFrameOp::RootfsWriteBlocks
        | PeerFrameOp::RootfsReadBlocks
        | PeerFrameOp::WorkspaceLatest
        | PeerFrameOp::WorkspaceSyncPush
        | PeerFrameOp::SessionWake
        | PeerFrameOp::GangMember
        | PeerFrameOp::LiveMigBegin
        | PeerFrameOp::CoreVmmMigBegin
        | PeerFrameOp::CoreVmmTestPaging
        | PeerFrameOp::ListenerSync
        | PeerFrameOp::UdpExchangeRemote
        | PeerFrameOp::UnixConnectRemote => Between::Members,

        PeerFrameOp::VmBootRemote
        | PeerFrameOp::ExecRun
        | PeerFrameOp::ExecRunProcess
        | PeerFrameOp::ExecRunProcessInput
        | PeerFrameOp::ExecBinaryRemote
        | PeerFrameOp::ExecBinaryProcessRemote
        | PeerFrameOp::PipeCutThrough
        | PeerFrameOp::GpuDispatchRemote
        | PeerFrameOp::GpuSession
        | PeerFrameOp::SwapShardPut
        | PeerFrameOp::DeviceAttach => Between::Peered,

        PeerFrameOp::VmListRemote
        | PeerFrameOp::VmPingRemote
        | PeerFrameOp::VmExecRemote
        | PeerFrameOp::VmExecProcessRemote
        | PeerFrameOp::VmExecRootRemote
        | PeerFrameOp::VmExecPidNamespaceRemote
        | PeerFrameOp::VmExecJoinPidNamespaceRemote
        | PeerFrameOp::VmShellRemote
        | PeerFrameOp::VmShellProcessRemote
        | PeerFrameOp::VmShellRootRemote
        | PeerFrameOp::VmShellPidNamespaceRemote
        | PeerFrameOp::VmShellJoinPidNamespaceRemote
        | PeerFrameOp::VmSignalRemote
        | PeerFrameOp::VmStopRemote
        | PeerFrameOp::VmDormantRemote
        | PeerFrameOp::VmMigrateRemote
        | PeerFrameOp::VmTcpProxy
        | PeerFrameOp::PeerTcpTunnel
        | PeerFrameOp::CoreVmmNetBridge
        | PeerFrameOp::StackMember
        | PeerFrameOp::WorkspacePackRemote
        | PeerFrameOp::WorkspaceHydrateRemote => Between::Tenant,

        // What hosts say to each other before there is a grant, and answers.
        PeerFrameOp::PeerHello
        | PeerFrameOp::PeerHelloAck
        | PeerFrameOp::PeerList
        | PeerFrameOp::Ack
        | PeerFrameOp::Error
        | PeerFrameOp::ExecResult
        | PeerFrameOp::ExecNotStarted
        | PeerFrameOp::PeeringOffer
        | PeerFrameOp::PeeringAccept
        | PeerFrameOp::TunnelKey
        | PeerFrameOp::TunnelKeyWanted
        // The ledger admits receipts only under a grant, and two hosts sum up after it what it admitted before.
        | PeerFrameOp::UsageReceiptCounterSign
        | PeerFrameOp::LedgerCheckpoint
        // Shows only what a chain of tokens allows.
        | PeerFrameOp::ReadRecords
        // A host of another fabric gets an answer to these that says nothing or as much as it needs.
        | PeerFrameOp::ClusterLeaseSync
        | PeerFrameOp::LeaseAsk
        // These go on with a move or a shadow that began within the fabric, also when one of its hosts turns out to be of another.
        | PeerFrameOp::LiveMigRamPages
        | PeerFrameOp::LiveMigCutover
        | PeerFrameOp::CoreVmmMigRamPages
        | PeerFrameOp::CoreVmmMigCutover
        | PeerFrameOp::RamByDigest
        | PeerFrameOp::SwapHandover
        | PeerFrameOp::ShadowEpochPush
        | PeerFrameOp::CoreVmmShadowEpochPush
        | PeerFrameOp::ShadowWorkspace
        | PeerFrameOp::ShadowPromote
        | PeerFrameOp::WitnessLeaseVote
        | PeerFrameOp::LeaseRenewal
        // What is kept by its hash or for the sender alone.
        | PeerFrameOp::CasPutChunk
        | PeerFrameOp::CasGetChunk
        | PeerFrameOp::CasHasChunks
        | PeerFrameOp::CasPutChunkBatch
        | PeerFrameOp::CasGetChunkBatch
        | PeerFrameOp::DurableDiskGetShard
        | PeerFrameOp::WalStore
        | PeerFrameOp::WalStoreBackground
        // A borrower can retrieve and discard existing shards after a grant expires.
        | PeerFrameOp::SwapShardGet
        | PeerFrameOp::SwapShardDiscard
        | PeerFrameOp::SwapEpoch
        | PeerFrameOp::VaultKey
        | PeerFrameOp::VaultStore
        | PeerFrameOp::VaultShare
        | PeerFrameOp::VaultReshare
        | PeerFrameOp::SessionShare => Between::Enrolled,
    }
}

impl FabricDaemon {
    /// Fails with `Denied` if `op` does not go between this host and `peer`, which sent it or is to get it. One for the tenant of a microVM passes, because only its payload says which microVM it is for.
    pub(crate) fn check_crosses(&self, op: PeerFrameOp, peer: HostId) -> FabricResult<()> {
        match between(op) {
            Between::Members => self.check_member(peer, &format!("{op:?}")),
            Between::Peered => self.check_peered(peer),
            Between::Tenant | Between::Enrolled => Ok(()),
        }
    }

    /// Fails with `Denied` if `peer` is of another fabric, for which `what` is not.
    pub(crate) fn check_member(&self, peer: HostId, what: &str) -> FabricResult<()> {
        if self.authorized_peers.is_foreign(&peer) {
            return Err(FabricError::Denied(format!("{what} is only for hosts of one fabric")));
        }
        Ok(())
    }

    /// Fails with `Denied` if `peer` is of another fabric and has no accepted `PeeringGrant` with this host, so that neither may use the other (Architecture Section 6.10).
    pub(crate) fn check_peered(&self, peer: HostId) -> FabricResult<()> {
        let fabric = self.authorized_peers.fabric_of(&peer);
        if fabric == self.identity.fabric_id || self.peering_grants.is_between(peer, fabric, unix_ms()?) {
            return Ok(());
        }
        Err(FabricError::Denied(format!(
            "no peering grant is in force with the host {} of the fabric {}",
            hex_encode(&peer.0[..8]),
            fabric.to_hex()
        )))
    }

    /// Fails with `Denied` if `one` and `other`, each of which may be this host, are of two fabrics, so that no microVM moves between them.
    pub(crate) fn check_one_fabric(&self, one: HostId, other: HostId) -> FabricResult<()> {
        let [from, to] = [one, other].map(|host| self.authorized_peers.fabric_of(&host));
        if from != to {
            return Err(FabricError::Denied(format!(
                "a microVM does not leave its fabric: this would take it from {} to {}",
                from.to_hex(),
                to.to_hex()
            )));
        }
        Ok(())
    }

    /// The connected peers that count as hosts of this fabric.
    pub(crate) async fn member_entries(&self) -> Vec<PeerEntry> {
        let peers = self.peers.lock().await;
        peers.values().filter(|peer| !self.authorized_peers.is_foreign(&peer.meta.host_id)).cloned().collect()
    }

    /// The connected peers that work of this host may go to: those of this fabric, and those of another with a `PeeringGrant`.
    pub(crate) async fn usable_entries(&self) -> Vec<PeerEntry> {
        let peers = self.peers.lock().await;
        peers.values().filter(|peer| self.check_peered(peer.meta.host_id).is_ok()).cloned().collect()
    }

    /// The fabric that this host belongs to from its next start on.
    pub(crate) fn next_fabric(&self) -> FabricResult<FabricId> {
        fabric_of(&self.config.state_dir, self.identity().fabric_id)
    }

    /// The fabric that hosts enrolled from here join. This host can join no other from then on, so that two hosts that enrol each other do not trade their fabrics.
    pub async fn found_fabric(&self) -> FabricResult<FabricId> {
        let _no_change_meanwhile = self.vms.lock().await;
        let id = self.next_fabric()?;
        self.record_fabric(id)?;
        Ok(id)
    }

    /// Make this host one of the fabric `id` from its next start on.
    ///
    /// # Errors
    ///
    /// With `Denied`, when the host belongs to another fabric, or has microVMs or roaming sessions, whose addresses are those of the present one.
    pub async fn join_fabric(&self, id: FabricId) -> FabricResult<()> {
        let vms = self.vms.lock().await;
        let state_dir = &self.config.state_dir;
        let present = self.next_fabric()?;
        if present != id {
            if configured()?.is_some() {
                return Err(FabricError::Denied(format!("{FABRIC_ID_ENV} keeps this host in the fabric {}", present.to_hex())));
            }
            if recorded(state_dir)?.is_some() {
                return Err(FabricError::Denied(format!(
                    "this host belongs to the fabric {}; to leave it, stop fabricd and remove {}",
                    present.to_hex(),
                    state_dir.join(FABRIC_ID_FILE).display()
                )));
            }
            let mut sessions = fs::read_dir(state_dir.join("roaming"))
                .map_err(|e| FabricError::Transport(format!("read the roaming sessions: {e}")))?;
            if !vms.is_empty() || sessions.next().is_some() {
                return Err(FabricError::Denied(
                    "this host has microVMs or roaming sessions with addresses of its present fabric".into(),
                ));
            }
        }
        self.record_fabric(id)
    }

    /// Record `id`, unless the operator keeps it.
    fn record_fabric(&self, id: FabricId) -> FabricResult<()> {
        let state_dir = &self.config.state_dir;
        if configured()?.is_some() || recorded(state_dir)? == Some(id) {
            return Ok(());
        }
        write_state_file(state_dir, FABRIC_ID_FILE, id.to_hex().as_bytes())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::daemon::tests::{enrolled_pair, pair_of_two_fabrics, track_fake_vm};

    /// The daemons `a` and `b` of [`pair_of_two_fabrics`], after `b` joined the fabric of `a`.
    #[cfg(target_os = "linux")]
    pub(crate) async fn pair_of_one_fabric(dir: &Path) -> [FabricDaemon; 2] {
        let [a, b] = pair_of_two_fabrics(dir).await;
        b.join_fabric(a.found_fabric().await.unwrap()).await.unwrap();
        let b = restart(b).await;
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        [a, b]
    }

    /// A fabric that no daemon of a test is of.
    #[cfg(unix)]
    pub(crate) const OTHER_FABRIC: FabricId = FabricId([0x5a; 5]);

    /// A host `name` of `fabric` whose id has `number` in each byte, and that is like `peer` in everything else. A daemon learns the fabric only by [`FabricDaemon::add_peer`].
    #[cfg(unix)]
    pub(crate) fn peer_like(peer: &PeerEntry, name: &str, number: u8, fabric: FabricId) -> PeerEntry {
        let mut peer = peer.clone();
        peer.meta.node_name = name.into();
        peer.meta.host_id = HostId([number; 32]);
        peer.meta.fabric_id = Some(fabric);
        peer
    }

    /// Make the daemons called `names`, which have not started yet and keep their state in `dir`, one fabric.
    pub(crate) fn found_one_fabric(dir: &Path, names: &[&str]) {
        for name in names {
            let state_dir = dir.join(name);
            fs::create_dir_all(&state_dir).unwrap();
            fs::write(state_dir.join(FABRIC_ID_FILE), FabricId([0xfa, 0xb0, 1, 2, 3]).to_hex()).unwrap();
        }
    }

    #[cfg(unix)]
    pub(crate) async fn restart(daemon: FabricDaemon) -> FabricDaemon {
        daemon.shutdown();
        daemon.close_tunnel().await;
        FabricDaemon::start(daemon.config.clone()).await.unwrap()
    }

    #[test]
    fn the_operator_and_the_record_have_to_agree() {
        let [own, recorded, configured] = [1, 2, 3].map(|byte| FabricId([byte; 5]));
        assert_eq!(choose(own, None, None).unwrap(), own);
        assert_eq!(choose(own, Some(recorded), None).unwrap(), recorded);
        assert_eq!(choose(own, None, Some(configured)).unwrap(), configured);
        assert_eq!(choose(own, Some(recorded), Some(recorded)).unwrap(), recorded);
        assert!(choose(own, Some(recorded), Some(configured)).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_name_means_the_host_of_this_fabric_before_one_of_another() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(tmp.path()).await;
        let peer = a.resolve_target_peer("b").await.unwrap();
        // The ids put the stranger first.
        a.add_peer(peer_like(&peer, "c", 1, OTHER_FABRIC)).await;
        assert_eq!(a.resolve_target_peer("c").await.unwrap().meta.host_id, HostId([1; 32]));
        a.add_peer(peer_like(&peer, "c", 2, a.identity().fabric_id)).await;
        assert_eq!(a.resolve_target_peer("c").await.unwrap().meta.host_id, HostId([2; 32]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hosts_of_one_fabric_derive_the_same_addresses() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = pair_of_two_fabrics(tmp.path()).await;
        let host = b.identity().host_id;
        let address = |daemon: &FabricDaemon| daemon.vips.underlay_ula((host, daemon.identity().fabric_id), "lan");
        assert_ne!(address(&a), address(&b));
        let fabric = a.found_fabric().await.unwrap();
        b.join_fabric(fabric).await.unwrap();
        assert_ne!(b.identity().fabric_id, fabric, "what runs keeps its addresses");
        assert_eq!(b.found_fabric().await.unwrap(), fabric, "a host that b enrols joins the same fabric");

        let b = restart(b).await;
        assert_eq!(b.identity().fabric_id, fabric);
        assert_eq!(address(&a), address(&b));
        let known = a.peers.lock().await[&host].meta.fabric_id;
        assert_ne!(known, Some(fabric), "a heard of b before that");
        let met = b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        assert_eq!(met.fabric_id, Some(fabric));
        assert_eq!(a.peers.lock().await[&host].meta.fabric_id, Some(fabric));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_host_joins_a_fabric_only_when_nothing_ties_it_to_another() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &pair_of_two_fabrics(tmp.path()).await;
        let other = FabricId([7; 5]);
        let refused = async |daemon: &FabricDaemon| {
            let outcome = daemon.join_fabric(other).await;
            assert!(matches!(outcome, Err(FabricError::Denied(_))), "{outcome:?}");
        };

        let own = a.found_fabric().await.unwrap();
        assert_eq!(own, a.identity().fabric_id);
        refused(a).await;
        a.join_fabric(own).await.unwrap();

        let session = b.config.state_dir.join("roaming/session.json");
        fs::write(&session, "{}").unwrap();
        refused(b).await;
        fs::remove_file(session).unwrap();
        track_fake_vm(b, [1; 16], Some("web"), tmp.path().join("vsock")).await;
        refused(b).await;
        b.vms.lock().await.clear();
        b.join_fabric(other).await.unwrap();
        assert_eq!(b.found_fabric().await.unwrap(), other);
    }
}
