//! What the daemon knows about each host, in the form in which `remexec` chooses between them.

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::guest_rpc::PoolNodeInfo;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use remexec::fleet::{HostLoad, InflightOffload};
use remexec::placement::ClusterHeadroom;
use remexec::pool::{PoolNode, WorkerPool};

use crate::daemon::{FabricDaemon, PeerEntry, PeerMeta};

impl PeerMeta {
    /// The load that the host last reported. What a daemon older than a field does not report is zero, so that no command is placed for something that nobody has claimed.
    pub(crate) fn load(&self) -> HostLoad {
        HostLoad {
            host_id: self.host_id,
            node_name: self.node_name.clone(),
            os: self.os.clone(),
            arch: self.arch.clone(),
            vcpus: self.cpu_cores.unwrap_or(0),
            mem_total_bytes: self.mem_total_bytes.unwrap_or(0),
            mem_free_bytes: self.mem_free_bytes.unwrap_or(0),
            psi_cpu_bp: self.psi_cpu_some_avg10_bp.unwrap_or(0),
            psi_mem_bp: self.psi_mem_some_avg10_bp.unwrap_or(0),
            warm_slots: self.warm_slots_ready.unwrap_or(0),
        }
    }

    fn pool_node(&self, node_name: String, dns_label: &str) -> PoolNode {
        let load = self.load();
        PoolNode {
            host_id: load.host_id,
            info: PoolNodeInfo {
                mesh_fqdn: format!("{dns_label}{}", crate::net::FABRIC_DNS_SUFFIX),
                node_name,
                os: load.os,
                arch: load.arch,
                vcpus: load.vcpus,
                mem_total_bytes: load.mem_total_bytes,
                mem_free_bytes: load.mem_free_bytes,
                gpus: self.gpus.clone().unwrap_or_default(),
            },
        }
    }
}

/// A peer with a command of this host, which counts on it until this value is dropped.
#[derive(Debug)]
pub(crate) struct ChosenPeer {
    pub(crate) entry: PeerEntry,
    _command: InflightOffload,
}

impl FabricDaemon {
    pub(crate) async fn peer_entries(&self) -> Vec<PeerEntry> {
        self.peers.lock().await.values().cloned().collect()
    }

    /// The load of every peer that takes the commands of a guest of this host, for the rules of `remexec`. Each needs the root filesystem of the guest, which stays in its fabric.
    pub(crate) async fn peer_loads(&self) -> Vec<HostLoad> {
        self.loads(&self.members().await)
    }

    async fn members(&self) -> BTreeMap<HostId, PeerEntry> {
        self.member_entries().await.into_iter().map(|peer| (peer.meta.host_id, peer)).collect()
    }

    /// The load of each of `peers` that takes work of this host.
    fn loads(&self, peers: &BTreeMap<HostId, PeerEntry>) -> Vec<HostLoad> {
        let takes_work =
            |peer: &&PeerEntry| !self.is_closed(&peer.meta) && self.check_peered(peer.meta.host_id).is_ok();
        peers.values().filter(takes_work).map(|peer| peer.meta.load()).collect()
    }

    /// `entry` with one command more. Fails with `Unsupported`, because nothing has started, for a peer that takes no work of this host.
    pub(crate) fn choose(&self, entry: PeerEntry) -> FabricResult<ChosenPeer> {
        if self.is_closed(&entry.meta) {
            let node = &entry.meta.node_name;
            return Err(FabricError::Unsupported(format!("the owner of {node} has taken it back")));
        }
        self.check_peered(entry.meta.host_id).map_err(|e| FabricError::Unsupported(e.to_string()))?;
        let command = self.inflight_offloads.begin(entry.meta.host_id);
        Ok(ChosenPeer { entry, _command: command })
    }

    /// The best peer for a command that needs the instruction set `arch`.
    pub(crate) async fn choose_best(&self, arch: &str) -> Option<ChosenPeer> {
        let peers = self.peers.lock().await;
        self.reserve_best(&peers, arch)
    }

    /// As [`Self::choose_best`], for a command that may need the root filesystem of a guest, which stays in its fabric.
    pub(crate) async fn choose_best_member(&self, arch: &str) -> Option<ChosenPeer> {
        self.reserve_best(&self.members().await, arch)
    }

    fn reserve_best(&self, peers: &BTreeMap<HostId, PeerEntry>, arch: &str) -> Option<ChosenPeer> {
        let loads = self.loads(peers);
        let (best, command) = self.inflight_offloads.reserve(&loads, arch)?;
        let entry = peers.get(&best.host_id)?.clone();
        Some(ChosenPeer { entry, _command: command })
    }

    /// What a guest of this host may count on when it decides whether a command leaves it.
    pub(crate) async fn cluster_headroom(&self) -> ClusterHeadroom {
        let peers = self.peer_loads().await;
        ClusterHeadroom::new(&self.local_meta().load(), &peers, &self.inflight_offloads)
    }

    /// This host and the peers that take work as one pool. A member keeps its short name when a foreign peer shares it. Colliding foreign peers use names qualified by fabric ID.
    ///
    /// # Errors
    /// Two workers of one fabric have the same name.
    pub(crate) async fn worker_pool(&self) -> FabricResult<WorkerPool> {
        let peers = self.usable_entries().await.into_iter().map(|peer| peer.meta).filter(|meta| !self.is_closed(meta));
        let metas = std::iter::once(self.local_meta()).chain(peers);
        let mut names_in_fabric = BTreeSet::new();
        let mut counts = BTreeMap::new();
        let mut workers = Vec::new();
        for meta in metas {
            let name = meta.node_name.to_ascii_lowercase();
            let fabric = self.authorized_peers.fabric_of(&meta.host_id);
            if !names_in_fabric.insert((fabric, name.clone())) {
                return Err(FabricError::AlreadyExists(format!(
                    "two nodes have the name '{}' in fabric {}", meta.node_name, fabric.to_hex()
                )));
            }
            *counts.entry(name.clone()).or_insert(0_usize) += 1;
            workers.push((meta, fabric, name));
        }
        let nodes = workers.iter().map(|(meta, fabric, name)| {
            if *fabric == self.identity.fabric_id {
                return meta.pool_node(meta.node_name.clone(), &meta.node_name);
            }
            let qualified = format!("{}.{}", meta.node_name, fabric.to_hex());
            let name = if counts[name] > 1 { qualified.clone() } else { meta.node_name.clone() };
            meta.pool_node(name, &qualified)
        });
        WorkerPool::new(nodes.collect())
    }

}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::tests::{enrolled_pair, pair_of_two_fabrics};
    use crate::peering::tests::grant;

    #[tokio::test]
    async fn work_goes_to_a_host_of_another_fabric_only_under_a_grant() {
        const MEMORY: u64 = 256 << 20;

        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &pair_of_two_fabrics(tmp.path()).await;
        let named = || a.select_placement_peer(Some("b"), None, false, 1, MEMORY);
        let in_pool = async || a.worker_pool().await.unwrap().select(&[]).unwrap().len();
        assert!(matches!(named().await, Err(FabricError::Denied(_))));
        assert!(a.loads(&*a.peers.lock().await).is_empty());
        assert!(a.choose_best(std::env::consts::ARCH).await.is_none());
        assert_eq!(in_pool().await, 1);
        assert!(a.resolve_fabric_dns("b.fabric.internal").await.is_empty());
        let entry = a.peer_entries().await.remove(0);
        assert!(matches!(a.choose(entry), Err(FabricError::Unsupported(_))));

        grant(b, a).await;
        assert_eq!(named().await.unwrap().unwrap().meta.node_name, "b");
        assert_eq!(a.loads(&*a.peers.lock().await).len(), 1);
        assert!(a.peer_loads().await.is_empty(), "a guest keeps its root filesystem in its fabric");
        assert_eq!(in_pool().await, 2);
        assert_eq!(a.worker_pool().await.unwrap().select(&["b".into()]).unwrap()[0].host_id, b.identity.host_id);
        assert_eq!(a.resolve_fabric_dns("b.fabric.internal").await.len(), 1);
    }

    /// A connected foreign worker and a same-fabric peer with the same name and a higher host ID.
    async fn name_collision(dir: &std::path::Path) -> (FabricDaemon, FabricDaemon, HostId) {
        let [local, foreign] = pair_of_two_fabrics(dir).await;
        grant(&foreign, &local).await;
        let mut peers = local.peers.lock().await;
        let foreign_entry = peers.get_mut(&foreign.identity.host_id).unwrap();
        foreign_entry.meta.listen_addr = "192.0.2.10:1".into();
        let member_id = HostId([255; 32]);
        assert!(foreign.identity.host_id < member_id);
        let mut member = foreign_entry.clone();
        member.meta.host_id = member_id;
        member.meta.fabric_id = Some(local.identity.fabric_id);
        member.meta.listen_addr = "192.0.2.20:1".into();
        peers.insert(member_id, member);
        drop(peers);
        (local, foreign, member_id)
    }

    #[tokio::test]
    async fn fabric_dns_prefers_a_member_with_the_same_name() {
        let dir = tempfile::tempdir().unwrap();
        let (local, foreign, _) = name_collision(dir.path()).await;
        let fabric = foreign.identity.fabric_id.to_hex();
        assert_eq!(local.resolve_fabric_dns("B.Fabric.Internal.").await, [[192, 0, 2, 20]]);
        assert_eq!(
            local.resolve_fabric_dns(&format!("b.{fabric}.fabric.internal")).await,
            [[192, 0, 2, 10]]
        );
    }

    #[tokio::test]
    async fn a_foreign_name_collision_keeps_both_workers_in_the_pool() {
        let dir = tempfile::tempdir().unwrap();
        let (local, foreign, member_id) = name_collision(dir.path()).await;
        let pool = local.worker_pool().await.unwrap();
        assert_eq!(pool.select(&[]).unwrap().len(), 3);
        assert_eq!(pool.select(&["b".into()]).unwrap()[0].host_id, member_id);

        let qualified = format!("b.{}", foreign.identity.fabric_id.to_hex());
        let selected = pool.select(std::slice::from_ref(&qualified)).unwrap();
        assert_eq!(selected[0].host_id, foreign.identity.host_id);
        assert_eq!(selected[0].info.mesh_fqdn, format!("{qualified}.fabric.internal"));
    }

    /// A daemon with peers that are like its real one but for what `change` makes of their number and report.
    async fn with_peers(dir: &std::path::Path, change: &[fn(&mut PeerMeta)]) -> FabricDaemon {
        let [daemon, _peer] = enrolled_pair(dir).await;
        let mut peers = daemon.peers.lock().await;
        let known = peers.values().next().unwrap().clone();
        peers.clear();
        for (number, change) in (1..).zip(change) {
            let mut peer = known.clone();
            peer.meta = PeerMeta {
                node_name: format!("peer-{number}"),
                host_id: HostId([number; 32]),
                arch: "riscv64".into(),
                gpus: None,
                cpu_cores: Some(8),
                mem_total_bytes: Some(64 << 30),
                mem_free_bytes: Some(32 << 30),
                psi_cpu_some_avg10_bp: Some(0),
                psi_mem_some_avg10_bp: Some(0),
                warm_slots_ready: Some(0),
                ..peer.meta
            };
            change(&mut peer.meta);
            peers.insert(peer.meta.host_id, peer);
        }
        drop(peers);
        daemon
    }

    fn name(peer: Option<&ChosenPeer>) -> Option<&str> {
        peer.map(|peer| peer.entry.meta.node_name.as_str())
    }

    #[tokio::test]
    async fn commands_that_start_together_go_to_different_peers() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon = with_peers(
            tmp.path(),
            &[
                |_| {},
                |meta| meta.mem_free_bytes = Some(48 << 30),
                |meta| {
                    meta.arch = "aarch64".into();
                    meta.mem_free_bytes = Some(60 << 30);
                },
            ],
        )
        .await;
        let first = daemon.choose_best("riscv64").await;
        let second = daemon.choose_best("riscv64").await;
        assert_eq!([name(first.as_ref()), name(second.as_ref())], [Some("peer-2"), Some("peer-1")]);
        // A command that ended no longer counts.
        drop(first);
        let third = daemon.choose_best("riscv64").await;
        assert_eq!(name(third.as_ref()), Some("peer-2"));
        assert!(daemon.choose_best("s390x").await.is_none());
    }

    /// No other peer can take a command of a guest as it is.
    #[tokio::test]
    async fn a_guest_only_hears_of_a_peer_that_runs_its_programs() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon = with_peers(tmp.path(), &[|_| {}]).await;
        let headroom = daemon.cluster_headroom().await;
        assert_eq!(headroom.best_peer, None);
        assert_eq!(headroom.total_vcpus, daemon.host_caps.cpu_cores + 8);

        let daemon = with_peers(&tmp.path().join("same"), &[|meta| {
            meta.arch = std::env::consts::ARCH.into();
        }])
        .await;
        let best = daemon.cluster_headroom().await.best_peer.unwrap();
        assert_eq!((best.node_name.as_str(), best.vcpus), ("peer-1", 8));
    }

    #[tokio::test]
    async fn a_pool_with_two_nodes_of_one_name_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon = with_peers(tmp.path(), &[|_| {}, |_| {}]).await;
        assert_eq!(daemon.worker_pool().await.unwrap().select(&[]).unwrap().len(), 3);
        let same_name = |meta: &mut PeerMeta| meta.node_name = "twin".into();
        let daemon = with_peers(&tmp.path().join("twins"), &[same_name, same_name]).await;
        daemon.worker_pool().await.unwrap_err();
    }
}
