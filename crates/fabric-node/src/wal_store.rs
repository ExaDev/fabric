//! The `1 + m` journal of the CAS objects of this host, with its peers as the other holders, and the parts of Loop 1 that compact it into `(k, m)` stripes and repair those (Architecture Layer 2, 1b.2).

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use cascade_leasefs::wal::{Compaction, FaultDomains, Look, PARITY, Repair, STRIPE_BYTES, WalAnswer, WalBytes, WalPeers, WalPolicy, WalRequest, WalStore};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult, QosClass};

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp, PeerMeta};
use crate::qos;
use crate::workspace::LocalHostCapabilities;

/// How long an absent host may take to come back before its shards are made up for, while a stripe has more than one parity shard left.
const TRANSIENT_REBOOT_GRACE_MS: u64 = 30 * 60 * 1_000;

const POLICY: WalPolicy = WalPolicy {
    compact_after_ms: 5 * 60 * 1_000,
    // The longest reboot that Loop 1 waits for before it does the work of a host.
    take_over_after_ms: 60 * 60 * 1_000,
    repair_after_ms: TRANSIENT_REBOOT_GRACE_MS,
};
/// Time between two passes. Short in the tests of this crate, which wait for one.
const PASS_INTERVAL: Duration = if cfg!(test) { Duration::from_millis(500) } else { Duration::from_secs(60) };
/// Time between two passes that read every shard, to find those whose bytes have changed.
const SCRUB_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// The most stripes that one pass spreads over more fault domains. Each is read and written once, which at 20 Mbit/s takes about as long as the time between two passes for all of them. The compaction and the repair wait for that.
const SPREAD_AT_ONCE: usize = 64 * 1024 * 1024 / STRIPE_BYTES;
/// How long a peer may take for one request, which has a stripe of data at most.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Open the journal of `host` in the store below `state_dir`.
pub(crate) fn open(state_dir: &Path, host: HostId) -> FabricResult<WalStore> {
    WalStore::open(state_dir.join("cas"), host, POLICY)
}

/// What a host asks another one to learn whether it takes background data. Its answer says nothing else.
const TAKES_DATA: WalRequest = WalRequest::Compacted(Vec::new());

/// Whether the system says that the link of this host is metered. Many servers cannot say, and they do the work, since they would keep whole copies for ever otherwise.
#[cfg(all(unix, not(test)))]
async fn link_is_metered(_: &FabricDaemon) -> bool {
    matches!(crate::link_cost::is_metered().await, Ok(true))
}

/// This daemon asks no Windows host about its link, so such a host does the work whatever its link costs.
#[cfg(all(not(unix), not(test)))]
async fn link_is_metered(_: &FabricDaemon) -> bool {
    false
}

/// A test decides it for each of its daemons, since they are all on one host.
#[cfg(test)]
async fn link_is_metered(daemon: &FabricDaemon) -> bool {
    daemon.wal_link_is_metered.load(Ordering::Relaxed)
}

/// What the requests of a journal are for, which decides how they go to a peer.
#[derive(Debug, Clone, Copy)]
enum Work {
    /// A caller waits for them.
    Call,
    Compaction,
    Repair,
    /// Whole stripes go to more fault domains.
    Spread,
}

// A stripe that lacks a shard has at most `m - 1` parity shards left. Loop 1 raises the class of its repair at one or none, so with a larger `m` it depends on the stripe.
const _: () = assert!(PARITY <= 2);

impl Work {
    const fn op(self) -> PeerFrameOp {
        match self {
            Self::Call => PeerFrameOp::WalStore,
            Self::Compaction | Self::Repair | Self::Spread => PeerFrameOp::WalStoreBackground,
        }
    }

    /// A repair looks for lost shards as idle work, and moves data only for a stripe that lacks one.
    const fn class_of(self, request: &WalRequest) -> Option<QosClass> {
        match (self, request) {
            (Self::Repair, WalRequest::Compacted(_) | WalRequest::Replaced(_) | WalRequest::WholeShards { .. })
            | (Self::Call | Self::Compaction | Self::Spread, _) => qos::class_of(self.op()),
            (Self::Repair, _) => Some(QosClass::P2ForegroundStream),
        }
    }
}

/// The names of the fault domains that a peer said, in the order in which the journal compares them. Another order in a later version would compare the site of one host with the power feed of another.
pub(crate) fn domains_of_peer(meta: &PeerMeta) -> Vec<Option<String>> {
    [&meta.site, &meta.power_domain, &meta.asn, &meta.storage_domain].map(Clone::clone).into()
}

/// The same of this host.
fn domains_here(host_caps: &LocalHostCapabilities) -> Vec<Option<String>> {
    [&host_caps.site, &host_caps.power_domain, &host_caps.asn, &host_caps.storage_domain].map(Clone::clone).into()
}

/// The enrolled peers of a daemon as holders of copies and shards.
pub(crate) struct DaemonWalPeers<'a> {
    daemon: &'a FabricDaemon,
    work: Work,
}

#[async_trait]
impl WalPeers for DaemonWalPeers<'_> {
    async fn hosts(&self) -> Vec<HostId> {
        let peers = self.daemon.peers.lock().await;
        let holders = peers.iter().filter(|(_, peer)| peer.check_understands(self.work.op()).is_ok());
        holders.map(|(host, _)| *host).collect()
    }

    async fn is_metered(&self, host: HostId) -> bool {
        let peer = self.daemon.peers.lock().await.get(&host).cloned();
        let Some(peer) = peer else { return false };
        matches!(self.ask(&peer, TAKES_DATA).await, Err(FabricError::Denied(_)))
    }

    /// A peer that said it has no journal is left out, because its site would be one to wait for, and it never takes a shard.
    async fn fault_domains(&self) -> FaultDomains {
        let mut domains = self.daemon.authorized_peers.fault_domains();
        let peers = self.daemon.peers.lock().await;
        domains.retain(|host, _| peers.get(host).is_none_or(|peer| peer.check_understands(self.work.op()).is_ok()));
        domains.insert(self.daemon.identity().host_id, domains_here(&self.daemon.host_caps));
        domains
    }

    async fn call(&self, host: HostId, request: WalRequest) -> FabricResult<WalAnswer> {
        let peer = self.daemon.peers.lock().await.get(&host).cloned();
        let peer = peer.ok_or_else(|| FabricError::Transport("the holder is no peer any more".into()))?;
        // A refusal of the shard itself would come after the peer has paid for it. The compaction needs no question here, since it asks each host the same before it chooses the holders.
        if matches!((self.work, &request), (Work::Repair, WalRequest::PutShard { .. })) {
            self.ask(&peer, TAKES_DATA)
                .await
                .map_err(|e| FabricError::Denied(format!("no shard was sent: {e}")))?;
        }
        self.ask(&peer, request).await
    }
}

impl DaemonWalPeers<'_> {
    async fn ask(&self, peer: &PeerEntry, request: WalRequest) -> FabricResult<WalAnswer> {
        let payload = minicbor::to_vec(&request)
            .map_err(|e| FabricError::InvalidState(format!("encode a journal request: {e}")))?;
        let class = self.work.class_of(&request);
        let call = self.daemon.call_peer_entry_as(peer, self.work.op(), class, payload);
        let answer = tokio::time::timeout(CALL_TIMEOUT, call)
            .await
            .map_err(|_| FabricError::Transport(format!("no answer from peer {}", peer.meta.node_name)))??;
        minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode a journal answer: {e}")))
    }
}

impl FabricDaemon {
    /// The peers for what a caller waits for.
    pub(crate) const fn wal_peers(&self) -> DaemonWalPeers<'_> {
        DaemonWalPeers { daemon: self, work: Work::Call }
    }

    /// The chunk `digest` from what this host has: its chunks, its journal, or a stripe that it knows, whose shards can be on peers.
    pub(crate) async fn chunk_here(&self, digest: Digest32) -> FabricResult<Vec<u8>> {
        match self.cas.get_chunk(digest).await {
            Err(FabricError::NotFound(_)) => {}
            found_or_corrupt => return found_or_corrupt,
        }
        // The journal has no empty records.
        if digest.0 == *blake3::hash(&[]).as_bytes() {
            return Ok(Vec::new());
        }
        self.wal.read(&self.wal_peers(), digest).await
    }

    /// Bytes on the disk of this host for the journal and for the stripes.
    pub fn wal_stored_bytes(&self) -> FabricResult<WalBytes> {
        self.wal.stored_bytes()
    }

    /// One pass of the compaction on this host, with `now` as the time that the age of an entry is measured at.
    pub async fn compact_wal_once(&self, now: BootTime) -> FabricResult<Compaction> {
        let peers = DaemonWalPeers { daemon: self, work: Work::Compaction };
        self.wal.compact(&peers, now).await
    }

    /// Make up for the lost shards of the stripes that it is for this host to repair.
    pub async fn repair_stripes_once(&self, look: Look, now: BootTime) -> FabricResult<Repair> {
        let peers = DaemonWalPeers { daemon: self, work: Work::Repair };
        self.wal.repair(&peers, look, now).await
    }

    /// Spread the whole stripes that have more shards in one fault domain than can be lost. Returns how many.
    pub async fn spread_stripes_once(&self) -> FabricResult<usize> {
        let peers = DaemonWalPeers { daemon: self, work: Work::Spread };
        self.wal.spread_stripes(&peers, SPREAD_AT_ONCE).await
    }

    pub(crate) fn spawn_wal_maintenance(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            let mut scrubbed: Option<tokio::time::Instant> = None;
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(PASS_INTERVAL) => {
                        // The first pass reads the shards, since a host may never run for a whole interval.
                        let is_due = scrubbed.is_none_or(|at| at.elapsed() >= SCRUB_INTERVAL);
                        let look = if is_due { Look::Contents } else { Look::Presence };
                        let passed = daemon.maintain_wal(link_is_metered(&daemon).await, look, BootTime::now()).await;
                        if passed && look == Look::Contents {
                            scrubbed = Some(tokio::time::Instant::now());
                        }
                    }
                }
            }
        });
    }

    /// Compact, repair and spread unless `metered`, since the shards go to other hosts. Returns whether the repair looked at every stripe that it is for this host to repair.
    async fn maintain_wal(&self, metered: bool, look: Look, now: BootTime) -> bool {
        self.wal_link_is_metered.store(metered, Ordering::Relaxed);
        if metered {
            return false;
        }
        match self.compact_wal_once(now).await {
            Ok(pass) if pass.damaged > 0 => {
                eprintln!("fabricd: compact the journal: {} damaged entries stay as they are", pass.damaged);
            }
            Ok(_) => {}
            Err(e) => eprintln!("fabricd: compact the journal: {e}"),
        }
        let is_repaired = match self.repair_stripes_once(look, now).await {
            Ok(pass) if pass.unreadable > 0 => {
                eprintln!("fabricd: repair stripes: {} have too few shards on the hosts that answer", pass.unreadable);
                true
            }
            Ok(_) => true,
            Err(e) => {
                eprintln!("fabricd: repair stripes: {e}");
                false
            }
        };
        if let Err(e) = self.spread_stripes_once().await {
            eprintln!("fabricd: spread stripes: {e}");
        }
        is_repaired
    }

    /// Answer a request of the journal of `sender`.
    ///
    /// Fails with `Denied` if the link of this host is metered and the request brings background data, or is the question that comes before it. The sender then takes another host.
    pub(crate) fn handle_wal_peer_op(
        &self,
        sender: HostId,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
        let request = minicbor::decode(payload)
            .map_err(|e| FabricError::InvalidState(format!("decode a journal request: {e}")))?;
        let leads_to_data = matches!(request, WalRequest::Compacted(_) | WalRequest::Land(_) | WalRequest::PutShard { .. });
        if op == PeerFrameOp::WalStoreBackground && leads_to_data && self.wal_link_is_metered.load(Ordering::Relaxed) {
            return Err(FabricError::Denied("the link of this host is metered".into()));
        }
        let answer = minicbor::to_vec(self.wal.serve(sender, request)?)
            .map_err(|e| FabricError::InvalidState(format!("encode a journal answer: {e}")))?;
        Ok((op, answer))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::daemon::DaemonConfig;
    use crate::warm_vms::WithHostKernel;

    /// Start the daemon of `node`, or start it again.
    async fn start(dir: &Path, node: usize, site: Option<&str>) -> FabricDaemon {
        let config = DaemonConfig {
            state_dir: dir.join(format!("n{node}")),
            node_name: format!("n{node}"),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            socket_path: dir.join(format!("{node}.sock")),
            bootstrap_peers: Vec::new(),
        };
        let named = |level: &str| site.map(|_| format!("{level} {node}"));
        let host_caps = LocalHostCapabilities {
            site: site.map(str::to_owned),
            power_domain: named("feed"),
            asn: named("asn"),
            storage_domain: named("disks"),
            ..LocalHostCapabilities::probe()
        };
        FabricDaemon::start_on_host(config, None, Vec::new(), host_caps, Arc::new(WithHostKernel)).await.unwrap()
    }

    /// Daemons that are all enrolled with each other, and that name no fault domain.
    async fn enrolled(dir: &Path, count: usize) -> Vec<FabricDaemon> {
        enrolled_at(dir, &vec![None; count]).await
    }

    /// The same with the names of their sites.
    async fn enrolled_at(dir: &Path, sites: &[Option<&str>]) -> Vec<FabricDaemon> {
        let mut daemons: Vec<FabricDaemon> = Vec::new();
        for site in sites {
            enrol_one_more(dir, &mut daemons, *site).await;
        }
        daemons
    }

    /// Start another daemon at `site`, and enrol it with all of `daemons`.
    async fn enrol_one_more(dir: &Path, daemons: &mut Vec<FabricDaemon>, site: Option<&str>) {
        let daemon = start(dir, daemons.len(), site).await;
        for other in daemons.iter() {
            other.enroll_peer(daemon.identity().host_id).await.unwrap();
            daemon.enroll_peer(other.identity().host_id).await.unwrap();
            daemon.join_peer(&other.listen_addr().to_string()).await.unwrap();
        }
        daemons.push(daemon);
    }

    fn payload(seed: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        let mut hasher = blake3::Hasher::new();
        hasher.update(&seed.to_le_bytes());
        hasher.finalize_xof().fill(&mut bytes);
        bytes
    }

    fn journal_bytes(daemons: &[FabricDaemon]) -> u64 {
        daemons.iter().map(|daemon| daemon.wal_stored_bytes().unwrap().journal).sum()
    }

    #[tokio::test]
    async fn aged_writes_are_compacted_into_stripes_and_read_back_without_two_hosts() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 5).await;
        let writes: Vec<_> = (0..20).map(|seed| payload(seed, 30_000)).collect();
        let written: u64 = writes.iter().map(|write| write.len() as u64).sum();
        let mut objects = Vec::new();
        for write in &writes {
            let (digest, _, replicated) = daemons[0].cas_put(write).await.unwrap();
            assert_eq!(replicated, 2, "a small write has 1 + 2 copies");
            objects.push(digest);
        }
        assert!(journal_bytes(&daemons) >= 3 * written);

        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        for daemon in &daemons {
            daemon.compact_wal_once(aged).await.unwrap();
        }
        assert_eq!(journal_bytes(&daemons), 0, "every copy is released");
        let stored: u64 = daemons.iter().map(|daemon| daemon.wal_stored_bytes().unwrap().total()).sum();
        // (3, 2) over five hosts is 5/3, and the manifests and headers stay below another 1/6.
        assert!(stored * 6 < written * 11, "{stored} bytes for {written} bytes of data");

        daemons[0].shutdown();
        daemons[1].shutdown();
        for reader in &daemons[2..] {
            for (digest, write) in objects.iter().zip(&writes) {
                assert!(reader.cas_get(*digest).await.unwrap() == *write);
            }
        }
        for daemon in &daemons[2..] {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn the_running_daemon_compacts_by_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 4).await;
        // More than a stripe of entries, so that their age does not matter.
        for seed in 0..6 {
            daemons[0].cas_put(&payload(seed, 200_000)).await.unwrap();
        }
        let compacted = async {
            while daemons[0].wal_stored_bytes().unwrap().shards == 0 {
                tokio::time::sleep(PASS_INTERVAL).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), compacted).await.expect("a pass of the daemon");
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    /// The files of the shards that a daemon holds.
    fn shard_files(daemon: &FabricDaemon) -> Vec<std::path::PathBuf> {
        let dir = daemon.config.state_dir.join("cas/wal/shards");
        std::fs::read_dir(dir).unwrap().map(|file| file.unwrap().path()).collect()
    }

    #[test]
    fn a_repair_looks_as_idle_work_and_moves_shards_before_it() {
        let stripe = Digest32([1; 32]);
        let questions = [
            TAKES_DATA,
            WalRequest::Replaced(vec![stripe]),
            WalRequest::WholeShards { stripes: vec![stripe], read: true },
        ];
        let moves = [
            WalRequest::ReadShard { stripe, offset: 0, len: 1 },
            WalRequest::PutShard { stripe, digest: stripe, data: vec![0], writer: HostId([2; 32]) },
        ];
        for request in &questions {
            assert_eq!(Work::Repair.class_of(request), Some(QosClass::P5BackgroundScrub), "{request:?}");
        }
        for request in &moves {
            assert_eq!(Work::Repair.class_of(request), Some(QosClass::P2ForegroundStream), "{request:?}");
            for work in [Work::Compaction, Work::Spread] {
                assert_eq!(work.class_of(request), Some(QosClass::P5BackgroundScrub), "{work:?} {request:?}");
            }
            assert_eq!(Work::Call.class_of(request), None, "{request:?}");
        }
    }

    #[tokio::test]
    async fn the_running_daemon_puts_a_lost_shard_back() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 4).await;
        daemons[0].cas_put(&payload(0, 300_000)).await.unwrap();
        let lost = shard_files(&daemons[2]).remove(0);
        std::fs::remove_file(&lost).unwrap();
        let restored = async {
            while !lost.exists() {
                tokio::time::sleep(PASS_INTERVAL).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), restored).await.expect("a pass of the daemon");
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn an_object_survives_two_losses_after_a_host_is_gone_and_its_stripe_repaired() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 5).await;
        let write = payload(0, 300_000);
        let (digest, _, _) = daemons[0].cas_put(&write).await.unwrap();
        let old = shard_files(&daemons[0]).remove(0);
        let old = old.file_name().unwrap();
        daemons[0].shutdown();
        // The old shards go only once the new stripe is durable.
        let has_a_new_shard = |daemon: &FabricDaemon| {
            let shards = shard_files(daemon);
            !shards.is_empty() && shards.iter().all(|shard| shard.file_name() != Some(old))
        };
        let repaired = async {
            while !daemons[1..].iter().all(has_a_new_shard) {
                tokio::time::sleep(PASS_INTERVAL).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), repaired).await.expect("a pass of the daemons");
        daemons[1].shutdown();
        daemons[2].shutdown();
        for reader in &daemons[3..] {
            assert!(reader.cas_get(digest).await.unwrap() == write);
        }
        for daemon in &daemons[3..] {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn no_pass_runs_over_a_metered_link() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 4).await;
        let write = payload(0, 30_000);
        daemons[0].cas_put(&write).await.unwrap();
        // To the passes that the daemons run themselves, the entries are young.
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        for daemon in &daemons {
            assert!(!daemon.maintain_wal(true, Look::Contents, aged).await);
        }
        assert!(journal_bytes(&daemons) >= 3 * write.len() as u64);
        // A host refuses the shards of the others until a pass finds its own link free.
        for daemon in &daemons {
            assert!(daemon.maintain_wal(false, Look::Contents, BootTime::now()).await);
        }
        for daemon in &daemons {
            assert!(daemon.maintain_wal(false, Look::Contents, aged).await);
        }
        assert_eq!(journal_bytes(&daemons), 0);
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn a_host_with_a_metered_link_takes_only_what_a_caller_waits_for() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 1).await;
        let sender = HostId([7; 32]);
        let put = |seed: u8| {
            let data = vec![seed; 10];
            let digest = Digest32(*blake3::hash(&data).as_bytes());
            minicbor::to_vec(WalRequest::PutShard { stripe: Digest32([seed; 32]), digest, data, writer: sender }).unwrap()
        };
        let whole = |seed: u8| minicbor::to_vec(WalRequest::WholeShards { stripes: vec![Digest32([seed; 32])], read: true }).unwrap();
        let (background, call) = (PeerFrameOp::WalStoreBackground, PeerFrameOp::WalStore);
        // No task of the daemon runs between a pass here and the requests after it, since a request does not wait.
        assert!(!daemons[0].maintain_wal(true, Look::Contents, BootTime::now()).await);
        let refused = daemons[0].handle_wal_peer_op(sender, background, &put(1)).unwrap_err();
        assert!(matches!(refused, FabricError::Denied(_)), "{refused}");
        let question = minicbor::to_vec(TAKES_DATA).unwrap();
        daemons[0].handle_wal_peer_op(sender, background, &question).unwrap_err();
        daemons[0].handle_wal_peer_op(sender, call, &question).unwrap();
        daemons[0].handle_wal_peer_op(sender, background, &whole(1)).unwrap();
        daemons[0].handle_wal_peer_op(sender, call, &put(2)).unwrap();
        assert!(daemons[0].maintain_wal(false, Look::Contents, BootTime::now()).await);
        daemons[0].handle_wal_peer_op(sender, background, &put(1)).unwrap();
        daemons[0].shutdown();
    }

    #[tokio::test]
    async fn the_compaction_uses_the_hosts_without_a_metered_link() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 5).await;
        let write = payload(0, 30_000);
        let (digest, _, _) = daemons[0].cas_put(&write).await.unwrap();
        daemons[4].wal_link_is_metered.store(true, Ordering::Relaxed);
        let peers = DaemonWalPeers { daemon: &daemons[0], work: Work::Compaction };
        // A host that does not answer this is not among those that the pass offers a shard.
        let refused = peers.call(daemons[4].identity().host_id, TAKES_DATA).await.unwrap_err();
        assert!(matches!(refused, FabricError::Denied(_)), "{refused}");
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        assert_eq!(daemons[0].compact_wal_once(aged).await.unwrap().stripes, 1);
        let shards: Vec<_> = daemons.iter().map(|daemon| shard_files(daemon).len()).collect();
        assert_eq!(shards, [1, 1, 1, 1, 0]);
        assert!(daemons[0].cas_get(digest).await.unwrap() == write);
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn a_repair_sends_no_shard_to_a_host_with_a_metered_link() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 5).await;
        let write = payload(0, 300_000);
        let (digest, _, _) = daemons[0].cas_put(&write).await.unwrap();
        let old = shard_files(&daemons[4]).remove(0);
        daemons[4].wal_link_is_metered.store(true, Ordering::Relaxed);
        std::fs::remove_file(&old).unwrap();

        let peers = DaemonWalPeers { daemon: &daemons[0], work: Work::Repair };
        let data = vec![1; 10];
        let shard = Digest32(*blake3::hash(&data).as_bytes());
        let put = WalRequest::PutShard { stripe: shard, digest: shard, data, writer: daemons[0].identity().host_id };
        let refused = peers.call(daemons[4].identity().host_id, put).await.unwrap_err();
        assert!(refused.to_string().contains("no shard was sent"), "{refused}");

        // The stripe goes to the four other hosts instead, by a pass of the daemon that wrote it.
        let has_a_new_shard = |daemon: &FabricDaemon| {
            let shards = shard_files(daemon);
            !shards.is_empty() && shards.iter().all(|shard| shard.file_name() != old.file_name())
        };
        let repaired = async {
            while !daemons[..4].iter().all(has_a_new_shard) {
                tokio::time::sleep(PASS_INTERVAL).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), repaired).await.expect("a pass of the daemons");
        assert!(shard_files(&daemons[4]).is_empty());
        assert!(daemons[1].cas_get(digest).await.unwrap() == write);
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn a_repair_knows_which_hosts_have_a_metered_link_and_reads_from_them_if_it_must() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 5).await;
        daemons[0].cas_put(&payload(0, 300_000)).await.unwrap();
        let peers = DaemonWalPeers { daemon: &daemons[0], work: Work::Repair };
        let metered = daemons[4].identity().host_id;
        assert!(!peers.is_metered(metered).await);
        daemons[4].wal_link_is_metered.store(true, Ordering::Relaxed);
        assert!(peers.is_metered(metered).await);
        assert!(!peers.is_metered(daemons[3].identity().host_id).await);

        for daemon in &daemons[1..] {
            daemon.wal_link_is_metered.store(true, Ordering::Relaxed);
        }
        let lost = shard_files(&daemons[0]).remove(0);
        std::fs::remove_file(&lost).unwrap();
        // A pass of the daemon itself can come first.
        daemons[0].repair_stripes_once(Look::Presence, BootTime::now()).await.unwrap();
        assert!(lost.exists());
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    #[tokio::test]
    async fn an_empty_object_is_read_back() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled(tmp.path(), 1).await;
        let (digest, _, _) = daemons[0].cas_put(&[]).await.unwrap();
        assert!(daemons[0].cas_get(digest).await.unwrap().is_empty());
        daemons[0].shutdown();
    }

    /// Five hosts at one site, and two at another.
    const TWO_SITES: [Option<&str>; 7] =
        [Some("near"), Some("near"), Some("near"), Some("near"), Some("near"), Some("far"), Some("far")];

    #[tokio::test]
    async fn no_site_gets_more_shards_of_a_stripe_than_can_be_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled_at(tmp.path(), &TWO_SITES).await;
        let peers = DaemonWalPeers { daemon: &daemons[0], work: Work::Compaction };
        let said = peers.fault_domains().await;
        assert_eq!(said.len(), daemons.len());
        for (node, daemon) in daemons.iter().enumerate() {
            let names = ["feed", "asn", "disks"].map(|level| Some(format!("{level} {node}")));
            let names: Vec<_> = [TWO_SITES[node].map(str::to_owned)].into_iter().chain(names).collect();
            assert_eq!(said[&daemon.identity().host_id], names, "n{node}");
        }

        let (digest, _, _) = daemons[0].cas_put(&payload(0, 30_000)).await.unwrap();
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        assert_eq!(daemons[0].compact_wal_once(aged).await.unwrap().stripes, 1);
        let shards: Vec<_> = daemons.iter().map(|daemon| shard_files(daemon).len()).collect();
        assert_eq!((shards[..5].iter().sum::<usize>(), &shards[5..]), (2, &[1, 1][..]), "{shards:?}");

        // Either site can go.
        for daemon in &daemons[5..] {
            daemon.shutdown();
        }
        assert!(daemons[0].cas_get(digest).await.unwrap() == payload(0, 30_000));

        // One that has no journal is not waited for.
        let far = daemons[6].identity().host_id;
        daemons[0].peers.lock().await.get_mut(&far).unwrap().meta.capabilities = None;
        assert!(!peers.fault_domains().await.contains_key(&far));
        for daemon in &daemons[..5] {
            daemon.shutdown();
        }
    }

    /// The passes of the running daemons do the repair and the spreading.
    #[tokio::test]
    async fn a_site_that_returns_after_a_repair_gets_shards_again() {
        let tmp = tempfile::tempdir().unwrap();
        let mut daemons = enrolled_at(tmp.path(), &TWO_SITES).await;
        let write = payload(0, 30_000);
        let (digest, _, _) = daemons[0].cas_put(&write).await.unwrap();
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        assert_eq!(daemons[0].compact_wal_once(aged).await.unwrap().stripes, 1);

        for daemon in &daemons[5..] {
            daemon.shutdown();
        }
        // Each site had as many shards as can be lost, so the repair waits for nothing.
        wait_for_shards(&daemons[..5], |shards| *shards == [1; 5]).await;

        for node in [5, 6] {
            daemons[node] = start(tmp.path(), node, TWO_SITES[node]).await;
            for other in &daemons[..node] {
                daemons[node].join_peer(&other.listen_addr().to_string()).await.unwrap();
            }
        }
        wait_for_shards(&daemons, |shards| shards[..5].iter().sum::<usize>() == 2 && shards[5..] == [1, 1]).await;

        for daemon in &daemons[..5] {
            daemon.shutdown();
        }
        assert!(daemons[5].cas_get(digest).await.unwrap() == write);
        for daemon in &daemons[5..] {
            daemon.shutdown();
        }
    }

    /// No shard is ever lost here, so nothing but the spreading moves one of a stripe that is there.
    #[tokio::test]
    async fn stripes_go_to_a_new_site_as_idle_work() {
        let tmp = tempfile::tempdir().unwrap();
        let mut daemons = enrolled_at(tmp.path(), &TWO_SITES[..5]).await;
        daemons[0].cas_put(&payload(0, 30_000)).await.unwrap();
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        assert_eq!(daemons[0].compact_wal_once(aged).await.unwrap().stripes, 1);
        for daemon in &daemons {
            daemon.sent_as.lock().unwrap().clear();
        }

        for site in &TWO_SITES[5..] {
            enrol_one_more(tmp.path(), &mut daemons, *site).await;
        }
        wait_for_shards(&daemons, |shards| shards[..5].iter().sum::<usize>() == 2 && shards[5..] == [1, 1]).await;
        for (node, daemon) in daemons.iter().enumerate() {
            for (op, class) in daemon.sent_as.lock().unwrap().iter() {
                if matches!(op, PeerFrameOp::WalStore | PeerFrameOp::WalStoreBackground) {
                    assert_eq!(*class, Some(QosClass::P5BackgroundScrub), "{op:?} of n{node}");
                }
            }
            daemon.shutdown();
        }
    }

    /// Wait until the counts of shards on `daemons` are as `is_done` wants them.
    async fn wait_for_shards(daemons: &[FabricDaemon], is_done: impl Fn(&[usize]) -> bool) {
        let count = || daemons.iter().map(|daemon| shard_files(daemon).len()).collect::<Vec<_>>();
        let wait = async {
            while !is_done(&count()) {
                tokio::time::sleep(PASS_INTERVAL).await;
            }
        };
        let is_in_time = tokio::time::timeout(Duration::from_secs(60), wait).await.is_ok();
        assert!(is_in_time, "{:?}", count());
    }

    #[tokio::test]
    async fn a_key_that_no_host_ever_used_holds_up_no_stripe() {
        let tmp = tempfile::tempdir().unwrap();
        let daemons = enrolled_at(tmp.path(), &[Some("near"); 4]).await;
        daemons[0].enroll_peer(HostId([9; 32])).await.unwrap();
        daemons[0].cas_put(&payload(0, 30_000)).await.unwrap();
        let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
        assert_eq!(daemons[0].compact_wal_once(aged).await.unwrap().stripes, 1);
        for daemon in &daemons {
            daemon.shutdown();
        }
    }

    /// The last host is down while the first starts again. If it is alone at its site, the stripes wait for it, and if all hosts are at one site they do not.
    #[tokio::test]
    async fn a_daemon_that_starts_again_knows_the_site_of_a_host_that_is_down() {
        for (last, stripes) in [("far", 0), ("near", 1)] {
            let tmp = tempfile::tempdir().unwrap();
            let sites = [Some("near"), Some("near"), Some("near"), Some("near"), Some(last)];
            let mut daemons = enrolled_at(tmp.path(), &sites).await;
            daemons[0].shutdown();
            daemons[4].shutdown();
            daemons[0] = start(tmp.path(), 0, sites[0]).await;
            for other in &daemons[1..4] {
                daemons[0].join_peer(&other.listen_addr().to_string()).await.unwrap();
            }
            daemons[0].cas_put(&payload(0, 30_000)).await.unwrap();
            let aged = BootTime::now().saturating_add_ms(POLICY.compact_after_ms);
            let pass = daemons[0].compact_wal_once(aged).await.unwrap();
            assert_eq!((pass.stripes, pass.waiting > 0), (stripes, stripes == 0), "a host at the {last} site");
            for daemon in &daemons[..4] {
                daemon.shutdown();
            }
        }
    }
}
