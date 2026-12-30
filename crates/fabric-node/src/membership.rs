//! Which fabric this host belongs to.
//!
//! The addresses in the tunnels of a fabric contain its id, so its hosts agree on them only when they have the same one. A host starts as a fabric of its own, whose id comes from its key. When it is enrolled in another, it records the id of that and has it from its next start on, because all that runs has addresses with the present one.

use std::fs;
use std::io;
use std::path::Path;

use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, write_state_file};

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

/// Whether a request is about what the hosts of one fabric decide or keep together: the state of a microVM or a workspace by its name, or a microVM that comes here with its lease. Another fabric has its own of the same names.
///
/// `ClusterLeaseSync` and `LeaseAsk` are not among these, because a host of another fabric gets an answer to them that says nothing or as much as it needs.
const fn stays_in_fabric(op: PeerFrameOp) -> bool {
    matches!(
        op,
        PeerFrameOp::DurableDiskCommitRoot
            | PeerFrameOp::DurableDiskGetRoot
            | PeerFrameOp::DurableDiskPutShard
            | PeerFrameOp::WorkspaceLatest
            | PeerFrameOp::WorkspaceSyncPush
            | PeerFrameOp::SessionWake
            | PeerFrameOp::GangMember
            | PeerFrameOp::LiveMigBegin
            | PeerFrameOp::CoreVmmMigBegin
    )
}

impl FabricDaemon {
    /// Fails with `Denied` if `op` stays in the fabric and `peer`, which sent it or is to get it, is of another one.
    pub(crate) fn check_crosses(&self, op: PeerFrameOp, peer: HostId) -> FabricResult<()> {
        if stays_in_fabric(op) && self.authorized_peers.is_foreign(&peer) {
            return Err(FabricError::Denied(format!("{op:?} is only for hosts of one fabric")));
        }
        Ok(())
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
    use crate::daemon::tests::{pair_of_two_fabrics, track_fake_vm};

    /// The daemons `a` and `b` of [`pair_of_two_fabrics`], after `b` joined the fabric of `a`.
    #[cfg(target_os = "linux")]
    pub(crate) async fn pair_of_one_fabric(dir: &Path) -> [FabricDaemon; 2] {
        let [a, b] = pair_of_two_fabrics(dir).await;
        b.join_fabric(a.found_fabric().await.unwrap()).await.unwrap();
        let b = restart(b).await;
        b.join_peer(&a.listen_addr().to_string()).await.unwrap();
        [a, b]
    }

    /// Make the daemons called `names`, which have not started yet and keep their state in `dir`, one fabric.
    #[cfg(unix)]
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
