//! The keys of the peers that this host accepts, the fabric that each of them is of, and its fault domains.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use cascade_leasefs::wal::FaultDomains;
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::sync::Mutex;

use crate::daemon::{write_authorized_peers_file, write_state_file};
use crate::peer_link::{PeerStream, is_from};

/// The file in the state directory that has the fabric of each peer.
const FABRICS_FILE: &str = "peer-fabrics";
/// The file in the state directory that has the fault domains of each peer.
const DOMAINS_FILE: &str = "peer-fault-domains";

/// The enrolled peers, in memory and in the state directory. Reading them never waits for the disk, so a lease renewal is not held up by an enrolment.
#[derive(Debug)]
pub(crate) struct EnrolledPeers {
    state_dir: PathBuf,
    known: RwLock<BTreeSet<HostId>>,
    /// The fabric of this host.
    own: FabricId,
    /// The fabric that each peer last said it is of. One that never said so is not in here.
    fabrics: RwLock<BTreeMap<HostId, FabricId>>,
    /// The names that each peer last said. They stay over a restart, since a site that is down says nothing then. It would seem not to exist, and whole stripes would go to the one that is left.
    domains: RwLock<FaultDomains>,
    /// Held while a file is written, so that the last change is the one that stays.
    file: Mutex<()>,
}

impl EnrolledPeers {
    /// The peers `known` of a host of the fabric `own`.
    ///
    /// # Errors
    ///
    /// When there is a record of their fabrics or fault domains in `state_dir` that cannot be read.
    pub(crate) fn load(state_dir: &Path, own: FabricId, known: BTreeSet<HostId>) -> FabricResult<Self> {
        Ok(Self {
            state_dir: state_dir.to_owned(),
            known: RwLock::new(known),
            own,
            fabrics: RwLock::new(read_record(state_dir, FABRICS_FILE)?),
            domains: RwLock::new(read_record(state_dir, DOMAINS_FILE)?),
            file: Mutex::new(()),
        })
    }

    pub(crate) fn contains(&self, host_id: &HostId) -> bool {
        self.known.read().unwrap_or_else(PoisonError::into_inner).contains(host_id)
    }

    /// Whether the host at the other end of `stream` is one of them.
    pub(crate) fn is_at(&self, stream: &PeerStream) -> bool {
        self.known.read().unwrap_or_else(PoisonError::into_inner).iter().any(|host| is_from(stream, *host))
    }

    /// All of them, in the order of their keys.
    pub(crate) fn all(&self) -> BTreeSet<HostId> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether `host` said last that it is of another fabric, where leases and microVMs of this one have no business. A host that never said so counts as one of this fabric, because a host that took its silent peers for strangers would decide alone on every lease.
    pub(crate) fn is_foreign(&self, host: &HostId) -> bool {
        self.fabric_of(host) != self.own
    }

    /// The fabric that `host` counts as one of, which may be this host itself.
    pub(crate) fn fabric_of(&self, host: &HostId) -> FabricId {
        self.fabrics.read().unwrap_or_else(PoisonError::into_inner).get(host).copied().unwrap_or(self.own)
    }

    /// The peers that count as hosts of this fabric.
    pub(crate) fn members(&self) -> BTreeSet<HostId> {
        self.all().into_iter().filter(|host| !self.is_foreign(host)).collect()
    }

    /// Record that `host` says it is of `fabric`.
    ///
    /// # Errors
    ///
    /// Those of writing the file. What the host said counts until this one restarts even so.
    pub(crate) async fn hear_fabric(&self, host: HostId, fabric: FabricId) -> FabricResult<()> {
        let _file = self.file.lock().await;
        let before = self.fabrics.write().unwrap_or_else(PoisonError::into_inner).insert(host, fabric);
        if before == Some(fabric) { Ok(()) } else { self.write_record(FABRICS_FILE, &self.fabrics) }
    }

    /// The fault domains of the enrolled peers that this host ever heard of, whether they can be reached or not. A key that was enrolled and never used is no host to wait for.
    pub(crate) fn fault_domains(&self) -> FaultDomains {
        let domains = self.domains.read().unwrap_or_else(PoisonError::into_inner);
        domains.iter().filter(|(host, _)| self.contains(host)).map(|(host, names)| (*host, names.clone())).collect()
    }

    /// Record that `host` says `names` for its fault domains.
    ///
    /// # Errors
    ///
    /// Those of writing the file. What the host said counts until this one restarts even so.
    pub(crate) async fn hear_domains(&self, host: HostId, names: Vec<Option<String>>) -> FabricResult<()> {
        let _file = self.file.lock().await;
        let before = self.domains.write().unwrap_or_else(PoisonError::into_inner).insert(host, names.clone());
        if before == Some(names) { Ok(()) } else { self.write_record(DOMAINS_FILE, &self.domains) }
    }

    /// The caller holds `self.file`.
    fn write_record<T: Encode<()>>(&self, name: &str, record: &RwLock<T>) -> FabricResult<()> {
        let bytes = minicbor::to_vec(&*record.read().unwrap_or_else(PoisonError::into_inner))
            .map_err(|e| FabricError::InvalidState(format!("encode {name}: {e}")))?;
        write_state_file(&self.state_dir, name, &bytes)
    }

    /// Make `change` and record the result.
    ///
    /// # Errors
    ///
    /// Those of writing the file. The change counts until this host restarts even so.
    pub(crate) async fn change<T>(&self, change: impl FnOnce(&mut BTreeSet<HostId>) -> T) -> FabricResult<()> {
        let _file = self.file.lock().await;
        // One insertion or removal, so a panic leaves none half done.
        change(&mut self.known.write().unwrap_or_else(PoisonError::into_inner));
        write_authorized_peers_file(&self.state_dir, &self.all())
    }
}

/// What the file `name` in `state_dir` records of the peers, which is nothing if there is no file.
fn read_record<T: for<'b> Decode<'b, ()>>(state_dir: &Path, name: &str) -> FabricResult<BTreeMap<HostId, T>> {
    match std::fs::read(state_dir.join(name)) {
        Ok(bytes) => minicbor::decode(&bytes).map_err(|e| FabricError::InvalidState(format!("decode {name}: {e}"))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(FabricError::Transport(format!("read {name}: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_host_is_foreign_only_once_it_says_so_and_stays_it_over_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let [own, other] = [1, 2].map(|byte| FabricId([byte; 5]));
        let [member, silent, foreign] = [1, 2, 3].map(|byte| HostId([byte; 32]));
        let load = || EnrolledPeers::load(dir.path(), own, [member, silent, foreign].into()).unwrap();
        let peers = load();
        assert_eq!(peers.members(), peers.all(), "nobody said anything yet");
        peers.hear_fabric(member, own).await.unwrap();
        peers.hear_fabric(foreign, other).await.unwrap();
        for peers in [peers, load()] {
            assert_eq!(peers.members(), [member, silent].into());
            assert!(peers.is_foreign(&foreign));
            assert!(peers.contains(&foreign), "it is enrolled all the same");
        }

        let peers = load();
        peers.hear_fabric(foreign, own).await.unwrap();
        assert_eq!(load().members(), peers.all(), "it joined this fabric");
    }

    #[tokio::test]
    async fn the_domains_of_a_peer_stay_over_a_restart_until_it_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let [named, silent] = [1, 2].map(|byte| HostId([byte; 32]));
        let load = || EnrolledPeers::load(dir.path(), FabricId([1; 5]), [named, silent].into()).unwrap();
        let names = |site: &str| vec![Some(site.to_owned()), None];
        let peers = load();
        peers.hear_domains(named, names("old")).await.unwrap();
        peers.hear_domains(named, names("new")).await.unwrap();
        for peers in [&peers, &load()] {
            assert_eq!(peers.fault_domains(), [(named, names("new"))].into(), "the other said nothing");
        }
        peers.change(|known| known.remove(&named)).await.unwrap();
        assert!(peers.fault_domains().is_empty());
    }
}
