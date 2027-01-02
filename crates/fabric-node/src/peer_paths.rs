//! Paths between this host and its peers: the addresses the host advertises, the order in which the addresses of a peer are tried, and the direct links that are measured before traffic needs them. `overwire` decides all of it from the medium that linkd reports for each interface.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, QosClass, UnderlayDiscovery, UnderlayMedium, UnderlayPath};
use overwire::direct_links::UNDERLAY_REFRESH_PERIOD;
use overwire::{
    DIRECT_LINK_RTT, DirectLinkMonitor, DirectLinkProbe, DirectLinkProber, MultipathRouter,
    OverwireController, PeerUnderlays, ProbeOutcome, ProbeSession, UnderlayAddr, UnderlayTier,
    advertised_underlays, reachable_underlays,
};
use tokio::sync::watch;

use crate::daemon::{
    FabricDaemon, PeerEntry, PeerFrameEnvelope, PeerFrameOp, PeerMeta, read_framed_bytes,
    sign_peer_frame, verify_peer_frame, write_framed_bytes,
};
use crate::durable_disk::CasHasChunksReq;
use crate::hw_identity::HostIdentityAnchor;
use crate::peer_link::{PeerLinks, PeerStream};
use crate::qos;
use crate::swap_tier::random_bytes;

/// How long a peer may take to answer a request that it can answer from memory.
const ANSWER_LIMIT: Duration = Duration::from_secs(2);

/// A link to a peer that is nearer than [`DIRECT_LINK_RTT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectPath {
    pub(crate) tier: UnderlayTier,
    pub(crate) rtt_us: u64,
}

/// Why a peer has no direct link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoLink {
    /// None of its addresses is one that counts.
    NoAddress,
    /// None of them answered.
    NoAnswer,
    /// The shortest round trip is not under [`DIRECT_LINK_RTT`].
    Slow(Duration),
}

impl fmt::Display for NoLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAddress => write!(f, "none of its addresses is on such a link"),
            Self::NoAnswer => write!(f, "it does not answer"),
            Self::Slow(rtt) => write!(f, "its fastest answer took {rtt:?}, and the limit is {DIRECT_LINK_RTT:?}"),
        }
    }
}

/// How often [`PeerPaths::measure`] measures a peer that answers too slowly. A delay only ever adds to the length of a link, so the shortest round trip is the nearest to it.
const MEASUREMENTS: u32 = 10;

/// The mean pause between two measurements, so that they do not all fall into one moment in which a host is busy.
const MEASUREMENT_PAUSE: Duration = Duration::from_millis(100);

/// The direct links that a shadow of a microVM needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShadowLinks {
    /// To the host of the shadow.
    pub(crate) shadow: DirectPath,
    /// Names of the other hosts of this fabric that are directly linked to this one.
    pub(crate) witnesses: Vec<String>,
    /// Longest round trip among all of these links.
    pub(crate) max_rtt_us: u64,
    /// Storage domains that this host, the host of the shadow and the witnesses declare, each counted once.
    pub(crate) storage_domains: u32,
}

/// What this host knows about the ways to its peers. Every clone has the same state.
#[derive(Clone)]
pub(crate) struct PeerPaths {
    local: watch::Receiver<Vec<UnderlayPath>>,
    peers: Arc<watch::Sender<Vec<PeerUnderlays>>>,
    router: Arc<Mutex<MultipathRouter>>,
    probe: Arc<dyn DirectLinkProbe>,
}

impl PeerPaths {
    /// The monitor keeps the paths up to date while [`run_monitor`] runs it.
    pub(crate) fn new(
        identity: &HostIdentityAnchor,
        controller: OverwireController,
        discovery: Arc<dyn UnderlayDiscovery>,
        probe: Arc<dyn DirectLinkProbe>,
    ) -> (Self, DirectLinkMonitor) {
        let router = Arc::default();
        let prober = DirectLinkProber::new(Arc::clone(&router), Arc::clone(&probe));
        let monitor = DirectLinkMonitor::new(controller, identity.host_id, discovery, prober);
        let paths = Self {
            local: monitor.paths(),
            peers: Arc::default(),
            router,
            probe,
        };
        (paths, monitor)
    }

    /// The addresses for this host to advertise. `advertise_addr` is the one that its operator configured.
    pub(crate) fn advertised(
        &self,
        identity: &HostIdentityAnchor,
        listen_port: u16,
        advertise_addr: &str,
    ) -> Vec<UnderlayAddr> {
        advertised_underlays(
            &self.local.borrow(),
            identity.fabric_id,
            &identity.host_id,
            listen_port,
            advertise_addr,
        )
    }

    /// The interfaces of this host that are on Wi-Fi.
    pub(crate) fn wifi_interfaces(&self) -> Vec<String> {
        let is_wifi = |path: &&UnderlayPath| path.medium == Some(UnderlayMedium::Wifi);
        self.local.borrow().iter().filter(is_wifi).map(|path| path.interface_name.clone()).collect()
    }

    /// The addresses to try for `peer`, best first.
    pub(crate) fn candidates(&self, peer: &PeerEntry) -> Vec<String> {
        self.router()
            .rank_candidates(
                peer.meta.host_id,
                &self.reachable(&peer.meta),
                &peer.connect_addr,
                BootTime::now(),
            )
            .into_iter()
            .map(|(_, addr)| addr)
            .collect()
    }

    /// The address that is tried first for `peer`, with its tier and last round trip.
    pub(crate) fn active(
        &self,
        peer: &PeerMeta,
    ) -> Option<(UnderlayTier, Option<Duration>, String)> {
        self.router().active_summary(
            peer.host_id,
            &self.reachable(peer),
            &peer.listen_addr,
            BootTime::now(),
        )
    }

    /// Whether `peer` answers a request at any of its addresses.
    pub(crate) async fn answers(&self, peer: &PeerEntry) -> bool {
        for addr in self.candidates(peer) {
            if let Ok(Ok(_)) = tokio::time::timeout(ANSWER_LIMIT, self.probe.open(peer.meta.host_id, &addr)).await {
                return true;
            }
            self.record_failure(peer.meta.host_id, &addr);
        }
        false
    }

    pub(crate) fn record_success(&self, peer: HostId, addr: &str, rtt: Duration) {
        self.router().record_success(peer, addr, rtt);
    }

    pub(crate) fn record_failure(&self, peer: HostId, addr: &str) {
        self.router().record_failure(peer, addr, BootTime::now());
    }

    /// Tells the monitor which peers there are, which measures the direct links to them when that changed.
    pub(crate) fn set_peers<'a>(&self, peers: impl IntoIterator<Item = &'a PeerEntry>) {
        let peers: Vec<_> = peers
            .into_iter()
            .map(|peer| PeerUnderlays {
                peer: peer.meta.host_id,
                underlays: advertised_by(&peer.meta).to_vec(),
            })
            .collect();
        self.peers.send_if_modified(|known| {
            let changed = *known != peers;
            *known = peers;
            changed
        });
    }

    pub(crate) fn forget(&self, peer: HostId) {
        self.router().forget_peer(peer);
    }

    /// Measures every direct address of each of `peers` at the same time, and returns for each the nearest one that is closer than [`DIRECT_LINK_RTT`], or why there is none, in the same order. A peer that answers too slowly is measured again for a while, because one of the hosts may be busy, not least with the other measurements. So those that follow the first are made one after another.
    ///
    /// The medium of an address decides whether it is direct, since a tunnel to a host nearby also answers quickly. A loopback address that this host is connected at is direct as well, although no interface leads to it.
    pub(crate) async fn measure(
        &self,
        peers: &[PeerEntry],
    ) -> FabricResult<Vec<Result<DirectPath, NoLink>>> {
        self.measure_where(peers, |_, _| true).await
    }

    /// The same as [`Self::measure`] for the links that are on a cable at both ends.
    pub(crate) async fn measure_wired(&self, peers: &[PeerEntry]) -> FabricResult<Vec<Result<DirectPath, NoLink>>> {
        self.measure_where(peers, |peer, known| self.is_wired(peer, known)).await
    }

    /// Whether neither this host nor `peer` is on Wi-Fi when this one uses the address `known`. An end that does not say what it is on is not taken for a wired one.
    fn is_wired(&self, peer: &PeerMeta, known: &UnderlayAddr) -> bool {
        let is_wired_there = peer.wifi_interfaces.as_ref().is_some_and(|wifi| !wifi.contains(&known.iface));
        let Some(here) = known.addr.parse().ok().and_then(local_end) else {
            return false;
        };
        let is_wired_here = match self.local.borrow().iter().find(|path| path.local_addr == here) {
            Some(path) => path.medium.is_some_and(UnderlayMedium::is_wired),
            None => here.is_loopback(),
        };
        is_wired_here && is_wired_there
    }

    async fn measure_where(
        &self,
        peers: &[PeerEntry],
        counts: impl Fn(&PeerMeta, &UnderlayAddr) -> bool,
    ) -> FabricResult<Vec<Result<DirectPath, NoLink>>> {
        let peers: Vec<_> = peers
            .iter()
            .map(|peer| {
                let mut underlays = self.measurable(peer);
                underlays.retain(|known| counts(&peer.meta, known));
                PeerUnderlays { peer: peer.meta.host_id, underlays }
            })
            .collect();
        let mut outcomes = self.probe(&peers).await?;
        for _ in 1..MEASUREMENTS {
            let slow: Vec<_> = peers.iter().flat_map(|peer| slow_addresses(peer, &outcomes)).collect();
            if slow.is_empty() {
                break;
            }
            tokio::time::sleep(measurement_pause()?).await;
            for address in &slow {
                outcomes.extend(self.probe(std::slice::from_ref(address)).await?);
            }
        }
        Ok(peers.iter().map(|peer| nearest(peer, &outcomes).ok_or_else(|| no_link(peer, &outcomes))).collect())
    }

    /// Measures every direct address of each of `peers` once, at the same time.
    async fn probe(&self, peers: &[PeerUnderlays]) -> FabricResult<Vec<ProbeOutcome>> {
        let now = BootTime::now();
        // A router without any history has every direct address measured.
        let outcomes = DirectLinkProber::new(Arc::default(), Arc::clone(&self.probe))
            .run_once(peers, now)
            .await?;
        let mut router = self.router();
        for outcome in &outcomes {
            match outcome.rtt {
                Ok(rtt) => router.record_probe(outcome.peer, &outcome.addr, rtt, now),
                Err(_) => router.record_failure(outcome.peer, &outcome.addr, now),
            }
        }
        Ok(outcomes)
    }

    /// The addresses at which this host may reach `peer`.
    pub(crate) fn measurable(&self, peer: &PeerEntry) -> Vec<UnderlayAddr> {
        let mut underlays = self.reachable(&peer.meta);
        let used = &peer.connect_addr;
        if used
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_loopback())
        {
            underlays.retain(|known| known.addr != *used);
            underlays.push(UnderlayAddr {
                tier: UnderlayTier::DirectLan,
                addr: used.clone(),
                iface: String::new(),
                ula_v6: String::new(),
            });
        }
        underlays
    }

    fn reachable(&self, peer: &PeerMeta) -> Vec<UnderlayAddr> {
        reachable_underlays(&self.local.borrow(), advertised_by(peer))
    }

    fn router(&self) -> MutexGuard<'_, MultipathRouter> {
        // Each call leaves a complete router behind, so one that panicked did not leave half a change.
        self.router.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The address of the interface by which this host reaches `addr`. `None` if there is no way to it.
fn local_end(addr: SocketAddr) -> Option<IpAddr> {
    let any = if addr.is_ipv4() { IpAddr::from(Ipv4Addr::UNSPECIFIED) } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    // This sends nothing. The system chooses the interface, as it does for a connection to `addr`.
    socket.connect(addr).ok()?;
    socket.local_addr().ok().map(|here| here.ip())
}

/// A pause of a random length around [`MEASUREMENT_PAUSE`]. The hosts of a gang begin to measure each other at the same moment, and with equal pauses each would find the others busy every time.
fn measurement_pause() -> FabricResult<Duration> {
    let [random] = random_bytes::<1>()?;
    Ok(MEASUREMENT_PAUSE / 2 + MEASUREMENT_PAUSE * u32::from(random) / u32::from(u8::MAX))
}

/// The addresses at which `peer` still answers, each by itself, unless one of them was within [`DIRECT_LINK_RTT`].
fn slow_addresses(peer: &PeerUnderlays, outcomes: &[ProbeOutcome]) -> Vec<PeerUnderlays> {
    if nearest(peer, outcomes).is_some() {
        return Vec::new();
    }
    let answers = |known: &&UnderlayAddr| {
        let last = outcomes.iter().rfind(|outcome| outcome.peer == peer.peer && outcome.addr == known.addr);
        last.is_some_and(|outcome| outcome.rtt.is_ok())
    };
    let alone = |known: &UnderlayAddr| PeerUnderlays { peer: peer.peer, underlays: vec![known.clone()] };
    peer.underlays.iter().filter(answers).map(alone).collect()
}

/// The nearest address of `peer` in `outcomes` that is closer than [`DIRECT_LINK_RTT`].
fn nearest(peer: &PeerUnderlays, outcomes: &[ProbeOutcome]) -> Option<DirectPath> {
    outcomes
        .iter()
        .filter(|outcome| outcome.peer == peer.peer)
        .filter_map(|outcome| {
            let rtt = *outcome.rtt.as_ref().ok()?;
            let known = peer
                .underlays
                .iter()
                .find(|known| known.addr == outcome.addr)?;
            (rtt < DIRECT_LINK_RTT).then(|| DirectPath {
                tier: known.tier,
                rtt_us: micros(rtt),
            })
        })
        .min_by_key(|path| path.rtt_us)
}

/// Why none of `outcomes` is a direct link to `peer`.
fn no_link(peer: &PeerUnderlays, outcomes: &[ProbeOutcome]) -> NoLink {
    if peer.underlays.is_empty() {
        return NoLink::NoAddress;
    }
    let of_peer = outcomes.iter().filter(|outcome| outcome.peer == peer.peer);
    of_peer.filter_map(|outcome| outcome.rtt.as_ref().ok().copied()).min().map_or(NoLink::NoAnswer, NoLink::Slow)
}

fn micros(rtt: Duration) -> u64 {
    u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX)
}

/// The addresses in `peer`, of which a daemon older than the field has none.
fn advertised_by(peer: &PeerMeta) -> &[UnderlayAddr] {
    peer.underlays.as_deref().unwrap_or_default()
}

/// What measures the links of the host with this identity, over connections that it makes.
pub(crate) type ProbeOf = fn(&HostIdentityAnchor, &Arc<PeerLinks>) -> Arc<dyn DirectLinkProbe>;

/// The [`ProbeOf`] of a daemon.
pub(crate) fn over_peer_frames(identity: &HostIdentityAnchor, links: &Arc<PeerLinks>) -> Arc<dyn DirectLinkProbe> {
    Arc::new(PeerFrameProbe { identity: identity.clone(), links: Arc::clone(links) })
}

/// Measures links with a request that a peer answers from memory, in the signed frames of every other request.
struct PeerFrameProbe {
    identity: HostIdentityAnchor,
    links: Arc<PeerLinks>,
}

#[async_trait]
impl DirectLinkProbe for PeerFrameProbe {
    async fn open(&self, peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
        let mut session = PeerFrameSession {
            identity: self.identity.clone(),
            peer,
            stream: self.links.dial(addr, peer, None, &[]).await?,
            request_id: 0,
        };
        // The first answer shows that the peer knows this host.
        session.round_trip().await?;
        Ok(Box::new(session))
    }
}

struct PeerFrameSession {
    identity: HostIdentityAnchor,
    peer: HostId,
    stream: PeerStream,
    request_id: u64,
}

#[async_trait]
impl ProbeSession for PeerFrameSession {
    async fn round_trip(&mut self) -> FabricResult<()> {
        self.request_id += 1;
        let nothing = CasHasChunksReq {
            digests: Vec::new(),
        };
        let request = sign_peer_frame(
            &self.identity,
            self.request_id,
            PeerFrameOp::CasHasChunks,
            encode(&nothing)?,
        );
        write_framed_bytes(&mut self.stream, &encode(&request)?).await?;
        let reply: PeerFrameEnvelope =
            minicbor::decode(&read_framed_bytes(&mut self.stream).await?).map_err(|error| {
                FabricError::InvalidState(format!("decode probe reply: {error}"))
            })?;
        verify_peer_frame(&reply)?;
        if reply.sender_host_id != self.peer || reply.request_id != self.request_id {
            return Err(FabricError::Denied(
                "another host answered the probe".into(),
            ));
        }
        if reply.op != PeerFrameOp::CasHasChunks {
            return Err(FabricError::Denied(format!(
                "the peer refused the probe: {}",
                String::from_utf8_lossy(&reply.payload)
            )));
        }
        Ok(())
    }
}

fn encode<T: minicbor::Encode<()>>(value: &T) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(value)
        .map_err(|error| FabricError::InvalidState(format!("encode probe: {error}")))
}

/// Runs `monitor` until `daemon` shuts down, and tells every peer when the addresses of this host change.
pub(crate) async fn run_monitor(daemon: FabricDaemon, monitor: DirectLinkMonitor) {
    let mut local = daemon.paths.local.clone();
    let announcer = daemon.clone();
    let announce = async move {
        while local.changed().await.is_ok() {
            announcer.announce_underlays().await;
        }
    };
    let watch = async {
        loop {
            let ended = monitor
                .run(daemon.paths.peers.subscribe(), |outcome| {
                    if let Err(error) = outcome.rtt {
                        eprintln!("fabricd: no direct link at {}: {error}", outcome.addr);
                    }
                })
                .await;
            if let Err(error) = ended {
                eprintln!("fabricd: cannot read the underlays of this host: {error}");
            }
            tokio::time::sleep(UNDERLAY_REFRESH_PERIOD).await;
        }
    };
    tokio::select! {
        () = daemon.shutdown_notify.notified() => {}
        () = announce => {}
        () = watch => {}
    }
}

impl FabricDaemon {
    /// Sends every peer the current metadata of this host, and takes theirs from the answer.
    async fn announce_underlays(&self) {
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        for peer in peers {
            if let Err(error) = self.greet_peer(&peer).await {
                eprintln!(
                    "fabricd: {} did not take the underlays of this host: {error}",
                    peer.meta.node_name
                );
            }
        }
    }

    async fn greet_peer(&self, peer: &PeerEntry) -> FabricResult<()> {
        let hello = minicbor::to_vec(self.local_meta())
            .map_err(|error| FabricError::InvalidState(format!("encode hello: {error}")))?;
        let reply = self
            .call_peer_entry(peer, PeerFrameOp::PeerHello, hello)
            .await?;
        self.take_hello_ack(&reply, &peer.connect_addr).await?;
        Ok(())
    }

    /// Measures the links to `shadow` and to every other peer of this fabric. One of another fabric is no witness and brings no storage domain, because no quorum spans two fabrics, whether they are peered or not.
    ///
    /// # Errors
    ///
    /// `Denied` when `shadow` is of another fabric, or there is no direct link to it.
    pub(crate) async fn shadow_links(&self, shadow: &PeerEntry) -> FabricResult<ShadowLinks> {
        self.check_one_fabric(self.identity.host_id, shadow.meta.host_id)?;
        let mut peers = vec![shadow.clone()];
        peers.extend(self.member_entries().await.into_iter().filter(|peer| peer.meta.host_id != shadow.meta.host_id));
        let mut found = peers.iter().zip(self.paths.measure(&peers).await?);
        let (_, link) = found.next().ok_or_else(|| FabricError::InvalidState("the shadow peer was not measured".into()))?;
        let link = link.map_err(|why| {
            FabricError::Denied(format!("no direct link to the shadow peer '{}': {why}", shadow.meta.node_name))
        })?;
        let mut domains: BTreeSet<&str> =
            [&self.host_caps.storage_domain, &shadow.meta.storage_domain].into_iter().flatten().map(String::as_str).collect();
        let mut links = ShadowLinks {
            shadow: link,
            witnesses: Vec::new(),
            max_rtt_us: link.rtt_us,
            storage_domains: 0,
        };
        for (peer, link) in found {
            if let Ok(link) = link {
                links.max_rtt_us = links.max_rtt_us.max(link.rtt_us);
                links.witnesses.push(peer.meta.node_name.clone());
                domains.extend(peer.meta.storage_domain.as_deref());
            }
        }
        links.storage_domains = u32::try_from(domains.len()).unwrap_or(u32::MAX);
        Ok(links)
    }

    /// Calls `peer` at each of its addresses in turn until one answers, and records how each did. A refusal by the peer is an answer.
    ///
    /// Fails with `Unsupported`, and sends nothing, if the peer does not report that it understands `op`.
    pub(crate) async fn call_peer_entry(
        &self,
        peer: &PeerEntry,
        op: PeerFrameOp,
        payload: Vec<u8>,
    ) -> FabricResult<PeerFrameEnvelope> {
        self.call_peer_entry_as(peer, op, qos::class_of(op), payload).await
    }

    /// [`Self::call_peer_entry`] with a class other than the one that `op` has by itself.
    pub(crate) async fn call_peer_entry_as(
        &self,
        peer: &PeerEntry,
        op: PeerFrameOp,
        class: Option<QosClass>,
        payload: Vec<u8>,
    ) -> FabricResult<PeerFrameEnvelope> {
        peer.check_understands(op)?;
        let id = peer.meta.host_id;
        self.check_crosses(op, id)?;
        let mut last_error = FabricError::Transport(format!(
            "no reachable underlay for peer {}",
            peer.meta.node_name
        ));
        for addr in self.paths.candidates(peer) {
            let sent = Instant::now();
            match self
                .call_peer_addr_raw(&addr, op, class, payload.clone(), Some(id))
                .await
            {
                Ok(reply) => {
                    self.paths.record_success(id, &addr, sent.elapsed());
                    return Ok(reply);
                }
                Err(refused @ FabricError::Denied(_)) => return Err(refused),
                Err(error) => {
                    self.paths.record_failure(id, &addr);
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fabric_schema::resources::EdgeLinkMetrics;
    use fabric_traits::{LinkEvent, TopologyInference};
    use overwire::prober::PROBE_ROUND_TRIPS;

    use super::*;
    use crate::daemon::tests::enrolled_pair;
    use crate::membership::tests::{OTHER_FABRIC, peer_like};
    use crate::shadow_lease::tests::RecordedPower;
    use crate::shadow_votes::ShadowVoters;

    /// A host with these underlays.
    struct Cables(Vec<UnderlayPath>);

    #[async_trait]
    impl UnderlayDiscovery for Cables {
        async fn discover_underlays(&self, _: HostId) -> FabricResult<Vec<UnderlayPath>> {
            Ok(self.0.clone())
        }

        async fn measure_edge_metrics(
            &self,
            _: HostId,
            _: HostId,
        ) -> FabricResult<EdgeLinkMetrics> {
            Err(FabricError::NotFound("no metrics".into()))
        }

        async fn subscribe_link_events(&self) -> FabricResult<Vec<LinkEvent>> {
            Ok(Vec::new())
        }

        async fn infer_topology_domains(&self, _: HostId) -> FabricResult<TopologyInference> {
            Err(FabricError::NotFound("no domains".into()))
        }
    }

    fn cable(name: &str, medium: UnderlayMedium, ip: [u8; 4]) -> UnderlayPath {
        UnderlayPath {
            underlay_id: name.into(),
            interface_name: name.into(),
            medium: Some(medium),
            local_addr: IpAddr::from(ip),
            mtu: 1500,
            transit_routes: Vec::new(),
        }
    }

    /// Gives `daemon` the underlays in `cables`, which it knows once the monitor has read them.
    async fn plug(daemon: &mut FabricDaemon, cables: Vec<UnderlayPath>) -> DirectLinkMonitor {
        let id = &daemon.identity;
        let controller = OverwireController::new(id.fabric_id, id.host_id, "test");
        let (paths, monitor) = PeerPaths::new(id, controller, Arc::new(Cables(cables)), Arc::clone(&daemon.paths.probe));
        daemon.paths = paths;
        monitor
    }

    /// What `daemon` knows about its only peer, which advertises `underlays`.
    async fn only_peer(daemon: &FabricDaemon, underlays: Vec<UnderlayAddr>) -> PeerEntry {
        let mut peer = daemon.peers.lock().await.values().next().unwrap().clone();
        peer.meta.underlays = Some(underlays);
        peer
    }

    async fn measured(daemon: &FabricDaemon, peer: &PeerEntry) -> Option<DirectPath> {
        let peers = std::slice::from_ref(peer);
        daemon.paths.measure(peers).await.unwrap()[0].ok()
    }

    fn advertised(tier: UnderlayTier, addr: &str) -> UnderlayAddr {
        UnderlayAddr {
            tier,
            addr: addr.into(),
            iface: "eth0".into(),
            ula_v6: "fd00::1".into(),
        }
    }

    #[tokio::test]
    async fn the_medium_of_an_interface_decides_how_its_address_is_advertised() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        // Every name and address here suggests another tier than the medium.
        let unknown = UnderlayPath {
            medium: None,
            ..cable("eth9", UnderlayMedium::Lan, [198, 51, 100, 9])
        };
        plug(
            &mut a,
            vec![
                cable("tb0", UnderlayMedium::Lan, [198, 51, 100, 7]),
                cable("eth0", UnderlayMedium::Thunderbolt, [192, 0, 2, 1]),
                cable("eth1", UnderlayMedium::Wifi, [198, 51, 100, 8]),
                unknown,
            ],
        )
        .await
        .refresh()
        .await
        .unwrap();
        let port = a.listen_addr().port();
        let found: Vec<_> = a
            .local_meta()
            .underlays
            .unwrap()
            .into_iter()
            .map(|underlay| (underlay.tier, underlay.addr))
            .collect();
        assert_eq!(
            found,
            [
                (UnderlayTier::DirectThunderbolt, format!("192.0.2.1:{port}")),
                (UnderlayTier::DirectLan, format!("198.51.100.7:{port}")),
                (UnderlayTier::DirectLan, format!("198.51.100.8:{port}")),
                (UnderlayTier::Wan, a.local_meta().listen_addr),
            ]
        );
        assert_eq!(a.local_meta().wifi_interfaces.unwrap(), ["eth1"]);
    }

    #[tokio::test]
    async fn a_link_is_wired_only_if_both_ends_are() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = enrolled_pair(tmp.path()).await;
        let mut hosts = Vec::new();
        for (medium, is_wired) in [
            (Some(UnderlayMedium::Thunderbolt), true),
            (Some(UnderlayMedium::UsbNcm), true),
            (Some(UnderlayMedium::DirectEthernet), true),
            (Some(UnderlayMedium::Lan), true),
            (Some(UnderlayMedium::Wifi), false),
            (Some(UnderlayMedium::Wan), false),
            (None, false),
        ] {
            let mut host = a.clone();
            // The first is what makes the addresses of the peer direct, and the second is the one that leads to them.
            let lan = cable("lan", UnderlayMedium::Lan, [192, 0, 2, 1]);
            let used = UnderlayPath { medium, ..cable("used", UnderlayMedium::Lan, [127, 0, 0, 1]) };
            plug(&mut host, vec![lan, used]).await.refresh().await.unwrap();
            all_near(&mut host);
            hosts.push((host, is_wired));
        }
        // The peer is on `eth0` there.
        let mut peer = only_peer(&a, vec![advertised(UnderlayTier::DirectLan, "127.0.0.1:1")]).await;
        peer.connect_addr = "192.0.2.7:1".into();
        let says = |wifi: &[&str]| Some(wifi.iter().map(ToString::to_string).collect());
        for (wifi, is_wired_there) in [(says(&[]), true), (says(&["eth1"]), true), (says(&["eth0"]), false), (None, false)] {
            peer.meta.wifi_interfaces = wifi;
            for (host, is_wired_here) in &hosts {
                let peers = std::slice::from_ref(&peer);
                let wired = host.paths.measure_wired(peers).await.unwrap()[0];
                let what = format!("{:?} to {:?}", host.paths.local.borrow()[1].medium, peer.meta.wifi_interfaces);
                assert_eq!(wired.is_ok(), is_wired_there && *is_wired_here, "{what}");
                assert!(measured(host, &peer).await.is_some(), "{what}");
            }
        }
    }

    #[tokio::test]
    async fn a_call_moves_on_from_a_dead_direct_address_and_leaves_it_alone_afterwards() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        plug(
            &mut a,
            vec![cable("eth0", UnderlayMedium::Lan, [192, 0, 2, 1])],
        )
        .await
        .refresh()
        .await
        .unwrap();
        let gone = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let peer = only_peer(&a, vec![advertised(UnderlayTier::DirectLan, &gone)]).await;
        assert_eq!(
            a.paths.candidates(&peer),
            [gone.clone(), peer.connect_addr.clone()]
        );
        a.call_peer_entry(&peer, PeerFrameOp::PeerList, Vec::new())
            .await
            .unwrap();
        assert_eq!(a.paths.candidates(&peer), [peer.connect_addr.clone(), gone]);
        assert!(
            a.paths
                .router()
                .active_summary(peer.meta.host_id, &[], &peer.connect_addr, BootTime::now(),)
                .is_some_and(|(_, rtt, _)| rtt.is_some())
        );
    }

    #[tokio::test]
    async fn a_probe_accepts_only_the_host_it_was_opened_for() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = enrolled_pair(tmp.path()).await;
        let probe = PeerFrameProbe { identity: a.identity.clone(), links: Arc::clone(&a.links) };
        let addr = b.listen_addr().to_string();
        let mut session = probe.open(b.identity.host_id, &addr).await.unwrap();
        for _ in 0..PROBE_ROUND_TRIPS {
            session.round_trip().await.unwrap();
        }
        let other = probe.open(HostId([7; 32]), &addr).await;
        assert!(matches!(other.err(), Some(FabricError::Transport(_))));
    }

    #[tokio::test]
    async fn a_peer_that_does_not_know_this_host_is_no_direct_link() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = enrolled_pair(tmp.path()).await;
        b.authorized_peers.change(std::collections::BTreeSet::clear).await.unwrap();
        let peer = only_peer(&a, Vec::new()).await;
        let probe = PeerFrameProbe { identity: a.identity.clone(), links: Arc::clone(&a.links) };
        let refused = probe.open(peer.meta.host_id, &peer.connect_addr).await;
        assert!(matches!(refused.err(), Some(FabricError::Denied(_))));
        assert_eq!(measured(&a, &peer).await, None);
        assert!(matches!(
            a.shadow_links(&peer).await,
            Err(FabricError::Denied(_))
        ));
    }

    /// Answers each round trip after the time in milliseconds that the port of the address names, the finest that the timers of tokio tell apart.
    #[derive(Default)]
    struct Distances(Arc<InFlight>);

    /// How many round trips are under way, and the most there were at once.
    #[derive(Default)]
    struct InFlight {
        now: AtomicUsize,
        most: AtomicUsize,
    }

    struct Distance(Duration, Arc<InFlight>);

    #[async_trait]
    impl DirectLinkProbe for Distances {
        async fn open(&self, _: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
            let millis = addr
                .rsplit(':')
                .next()
                .and_then(|port| port.parse().ok())
                .ok_or_else(|| FabricError::Transport(format!("{addr} is gone")))?;
            let distance = Duration::from_millis(millis);
            Ok(Box::new(Distance(distance, Arc::clone(&self.0))))
        }
    }

    #[async_trait]
    impl ProbeSession for Distance {
        async fn round_trip(&mut self) -> FabricResult<()> {
            let InFlight { now, most } = &*self.1;
            most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            tokio::time::sleep(self.0).await;
            now.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A peer that answers late until a moment, because it is busy, and at once from then on.
    struct BusyUntil(tokio::time::Instant);

    #[async_trait]
    impl DirectLinkProbe for BusyUntil {
        async fn open(&self, _: HostId, _: &str) -> FabricResult<Box<dyn ProbeSession>> {
            Ok(Box::new(Self(self.0)))
        }
    }

    #[async_trait]
    impl ProbeSession for BusyUntil {
        async fn round_trip(&mut self) -> FabricResult<()> {
            if tokio::time::Instant::now() < self.0 {
                tokio::time::sleep(2 * DIRECT_LINK_RTT).await;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_near_peer_that_is_busy_for_a_moment_is_still_near() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let peer = only_peer(&a, Vec::new()).await;
        tokio::time::pause();
        // Longer than all the round trips of one probe take.
        let busy = 2 * PROBE_ROUND_TRIPS * 2 * DIRECT_LINK_RTT;
        a.paths.probe = Arc::new(BusyUntil(tokio::time::Instant::now() + busy));
        let links = a.shadow_links(&peer).await.unwrap();
        assert!(links.shadow.rtt_us < micros(DIRECT_LINK_RTT), "{links:?}");
    }

    /// A peer at the end of a link that takes [`DIRECT_LINK_RTT`] every time, and how often it was measured.
    struct Far(Arc<AtomicUsize>);

    #[async_trait]
    impl DirectLinkProbe for Far {
        async fn open(&self, _: HostId, _: &str) -> FabricResult<Box<dyn ProbeSession>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Self(Arc::clone(&self.0))))
        }
    }

    #[async_trait]
    impl ProbeSession for Far {
        async fn round_trip(&mut self) -> FabricResult<()> {
            tokio::time::sleep(DIRECT_LINK_RTT).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_peer_that_is_too_far_is_refused_however_often_it_is_measured() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let peer = only_peer(&a, Vec::new()).await;
        tokio::time::pause();
        let measured = Arc::new(AtomicUsize::new(0));
        a.paths.probe = Arc::new(Far(Arc::clone(&measured)));
        let refused = a.shadow_links(&peer).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        assert_eq!(measured.load(Ordering::SeqCst), MEASUREMENTS as usize);
    }

    /// Peers at no distance whose answers are the work of one thread, which takes turns between the round trips that are under way.
    #[derive(Clone, Default)]
    struct OneThread(Arc<tokio::sync::Mutex<()>>);

    impl OneThread {
        /// A round trip takes two turns, and at least three if another one is under way.
        fn turn() -> Duration {
            DIRECT_LINK_RTT * 2 / 5
        }
    }

    #[async_trait]
    impl DirectLinkProbe for OneThread {
        async fn open(&self, _: HostId, _: &str) -> FabricResult<Box<dyn ProbeSession>> {
            Ok(Box::new(self.clone()))
        }
    }

    #[async_trait]
    impl ProbeSession for OneThread {
        async fn round_trip(&mut self) -> FabricResult<()> {
            for _ in 0..2 {
                let _turn = self.0.lock().await;
                tokio::time::advance(Self::turn()).await;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn near_peers_do_not_make_each_other_far() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let shadow = only_peer(&a, Vec::new()).await;
        for index in 1..=3 {
            let mut other = shadow.clone();
            other.meta.host_id = HostId([index; 32]);
            other.meta.node_name = format!("other-{index}");
            a.peers.lock().await.insert(other.meta.host_id, other);
        }
        tokio::time::pause();
        a.paths.probe = Arc::new(OneThread::default());
        let links = a.shadow_links(&shadow).await.unwrap();
        assert_eq!(links.witnesses, ["other-1", "other-2", "other-3"]);
        assert_eq!(links.max_rtt_us, micros(2 * OneThread::turn()));
    }

    #[tokio::test]
    async fn a_near_host_of_another_fabric_is_no_witness_and_stops_no_session() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        all_near(&mut a);
        let shadow = only_peer(&a, Vec::new()).await;
        a.add_peer(peer_like(&shadow, "witness", 8, a.identity.fabric_id)).await;
        let before = a.shadow_links(&shadow).await.unwrap();
        assert_eq!(before.witnesses, ["witness"]);

        let mut stranger = peer_like(&shadow, "stranger", 7, OTHER_FABRIC);
        stranger.meta.storage_domain = Some("elsewhere".into());
        a.add_peer(stranger.clone()).await;
        let links = a.shadow_links(&shadow).await.unwrap();
        assert_eq!(links.witnesses, ["witness"]);
        assert_eq!(links.storage_domains, before.storage_domains);

        let voters = ShadowVoters {
            vm_name: "app".into(),
            mig_id: "m".into(),
            shadow: shadow.meta.node_name.clone(),
            witnesses: links.witnesses,
        };
        let vm = Arc::new(RecordedPower::default());
        let (_, voting) = a.new_shadow_lease(&voters, &shadow, false, "00", vm).await.unwrap();
        let ids: Vec<HostId> = voting.iter().map(|peer| peer.meta.host_id).collect();
        assert_eq!(ids, [shadow.meta.host_id, HostId([8; 32])]);

        let refused = a.shadow_links(&stranger).await;
        assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("leave its fabric")), "{refused:?}");
    }

    /// A peer at the end of a link that takes [`DIRECT_LINK_RTT`], until it has been measured `answers` times. It is silent from then on.
    #[derive(Clone)]
    struct FarFor {
        answers: usize,
        /// When it was measured.
        measured: Arc<Mutex<Vec<tokio::time::Instant>>>,
    }

    impl FarFor {
        fn new(answers: usize) -> Self {
            Self { answers, measured: Arc::default() }
        }

        fn measured(&self) -> Vec<tokio::time::Instant> {
            self.measured.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl DirectLinkProbe for FarFor {
        async fn open(&self, _: HostId, _: &str) -> FabricResult<Box<dyn ProbeSession>> {
            let mut measured = self.measured.lock().unwrap();
            measured.push(tokio::time::Instant::now());
            if measured.len() > self.answers {
                return Err(FabricError::Transport("silent".into()));
            }
            Ok(Box::new(Far(Arc::default())))
        }
    }

    #[tokio::test]
    async fn hosts_that_measure_at_the_same_moment_do_not_go_on_in_step() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, mut b] = enrolled_pair(tmp.path()).await;
        let (of_a, of_b) = (only_peer(&a, Vec::new()).await, only_peer(&b, Vec::new()).await);
        tokio::time::pause();
        let [by_a, by_b] = [(); 2].map(|()| FarFor::new(MEASUREMENTS as usize));
        a.paths.probe = Arc::new(by_a.clone());
        b.paths.probe = Arc::new(by_b.clone());
        assert_eq!(tokio::join!(measured(&a, &of_a), measured(&b, &of_b)), (None, None));
        let (by_a, by_b) = (by_a.measured(), by_b.measured());
        assert_eq!([by_a.len(), by_b.len()], [MEASUREMENTS as usize; 2]);
        assert_eq!(by_a[0], by_b[0]);
        assert_ne!(by_a[1..], by_b[1..]);
    }

    #[tokio::test]
    async fn a_peer_that_no_longer_answers_is_not_measured_again() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let peer = only_peer(&a, Vec::new()).await;
        tokio::time::pause();
        let twice = FarFor::new(2);
        a.paths.probe = Arc::new(twice.clone());
        assert_eq!(measured(&a, &peer).await, None);
        assert_eq!(twice.measured().len(), 3);
    }

    /// Connects to a peer as a daemon does, and then finds it near, however long this machine takes to answer.
    struct NearOnceOpen(PeerFrameProbe);

    /// Keeps the connection that it was opened with.
    struct Opened {
        _session: Box<dyn ProbeSession>,
    }

    #[async_trait]
    impl DirectLinkProbe for NearOnceOpen {
        async fn open(&self, peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
            Ok(Box::new(Opened { _session: self.0.open(peer, addr).await? }))
        }
    }

    #[async_trait]
    impl ProbeSession for Opened {
        async fn round_trip(&mut self) -> FabricResult<()> {
            Ok(())
        }
    }

    /// The [`ProbeOf`] of a host whose peers are all near.
    pub(crate) fn near_once_open(identity: &HostIdentityAnchor, links: &Arc<PeerLinks>) -> Arc<dyn DirectLinkProbe> {
        Arc::new(NearOnceOpen(PeerFrameProbe { identity: identity.clone(), links: Arc::clone(links) }))
    }

    /// Finds every address at once, whatever its port.
    struct Near;

    #[async_trait]
    impl DirectLinkProbe for Near {
        async fn open(&self, _: HostId, _: &str) -> FabricResult<Box<dyn ProbeSession>> {
            Ok(Box::new(Self))
        }
    }

    #[async_trait]
    impl ProbeSession for Near {
        async fn round_trip(&mut self) -> FabricResult<()> {
            Ok(())
        }
    }

    /// Give `daemon` a direct link to each of its peers.
    pub(crate) fn all_near(daemon: &mut FabricDaemon) {
        daemon.paths.probe = Arc::new(Near);
    }

    /// Give `daemon` a direct link to none of its peers. What it listens with since its start keeps its links.
    pub(crate) fn none_near(daemon: &mut FabricDaemon) {
        daemon.paths.probe = Arc::new(Far(Arc::default()));
    }

    /// Put `daemon` on Wi-Fi. What it listens with since its start stays as it is.
    pub(crate) async fn on_wifi(daemon: &mut FabricDaemon) {
        let wifi = cable("wlan0", UnderlayMedium::Wifi, [127, 0, 0, 1]);
        plug(daemon, vec![wifi]).await.refresh().await.unwrap();
    }

    #[tokio::test]
    async fn only_a_link_that_is_near_enough_counts_and_the_nearest_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let cables = vec![cable("tb0", UnderlayMedium::Thunderbolt, [192, 0, 2, 1])];
        plug(&mut a, cables).await.refresh().await.unwrap();
        a.paths.probe = Arc::new(Distances::default());
        let mut peer = only_peer(
            &a,
            vec![
                advertised(UnderlayTier::DirectLan, "0"),
                advertised(UnderlayTier::DirectThunderbolt, "500"),
                advertised(UnderlayTier::DirectThunderbolt, "gone"),
            ],
        )
        .await;
        // The clock stands still between sleeps, so the measured times are those of the addresses.
        tokio::time::pause();
        peer.connect_addr = "127.0.0.1:600".into();
        let near = measured(&a, &peer).await.unwrap();
        assert_eq!(near.tier, UnderlayTier::DirectLan);
        assert!(near.rtt_us < 2_000, "{near:?}");
        let links = a.shadow_links(&peer).await.unwrap();
        assert_eq!(
            (links.shadow.tier, links.witnesses),
            (near.tier, Vec::new())
        );

        peer.meta.underlays = Some(vec![advertised(UnderlayTier::DirectLan, "3")]);
        assert_eq!(measured(&a, &peer).await, None);
    }

    #[test]
    fn the_nearest_of_the_near_addresses_of_that_peer_wins() {
        let (peer, other) = (HostId([1; 32]), HostId([2; 32]));
        let outcome = |peer, addr: &str, micros| ProbeOutcome {
            peer,
            addr: addr.into(),
            rtt: Ok(Duration::from_micros(micros)),
        };
        let underlays = PeerUnderlays {
            peer,
            underlays: vec![
                advertised(UnderlayTier::DirectThunderbolt, "far"),
                advertised(UnderlayTier::DirectThunderbolt, "near"),
                advertised(UnderlayTier::DirectLan, "nearest"),
            ],
        };
        let outcomes = [
            outcome(other, "nearest", 100),
            outcome(peer, "far", 2_000),
            outcome(peer, "nearest", 500),
            outcome(peer, "near", 1_500),
        ];
        let found = DirectPath {
            tier: UnderlayTier::DirectLan,
            rtt_us: 500,
        };
        assert_eq!(nearest(&underlays, &outcomes), Some(found));
    }

    #[tokio::test]
    async fn a_refusal_is_an_answer_so_no_other_address_is_tried() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, b] = enrolled_pair(tmp.path()).await;
        let cables = vec![cable("eth0", UnderlayMedium::Lan, [192, 0, 2, 1])];
        plug(&mut a, cables).await.refresh().await.unwrap();
        b.authorized_peers.change(std::collections::BTreeSet::clear).await.unwrap();
        let live = b.listen_addr().to_string();
        let mut peer = only_peer(&a, vec![advertised(UnderlayTier::DirectLan, &live)]).await;
        // Nothing can be reached there, which would be the error if the call went on to it.
        peer.connect_addr = "not an address".into();
        let refused = a
            .call_peer_entry(&peer, PeerFrameOp::PeerList, Vec::new())
            .await;
        assert!(
            matches!(refused, Err(FabricError::Denied(_))),
            "{refused:?}"
        );
        assert_eq!(a.paths.candidates(&peer), [live, peer.connect_addr]);
    }

    #[tokio::test]
    async fn a_near_answer_through_a_tunnel_is_no_direct_link() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        a.paths.probe = Arc::new(Distances::default());
        let mut peer = only_peer(&a, vec![advertised(UnderlayTier::Wan, "192.0.2.7:0")]).await;
        tokio::time::pause();
        peer.connect_addr = "192.0.2.7:0".into();
        assert_eq!(measured(&a, &peer).await, None);
        peer.meta.underlays = None;
        assert_eq!(measured(&a, &peer).await, None);
    }

    #[tokio::test]
    async fn a_loopback_address_in_use_is_direct_although_it_is_advertised_as_wan() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        a.paths.probe = Arc::new(Distances::default());
        let mut peer = only_peer(&a, vec![advertised(UnderlayTier::Wan, "127.0.0.1:0")]).await;
        tokio::time::pause();
        peer.connect_addr = "127.0.0.1:0".into();
        assert!(measured(&a, &peer).await.is_some());
        peer.meta.underlays = None;
        assert!(measured(&a, &peer).await.is_some());
        peer.connect_addr = "127.0.0.1:3".into();
        assert_eq!(measured(&a, &peer).await, None);
    }

    #[tokio::test]
    async fn the_links_to_all_peers_are_measured_at_once_and_only_near_ones_are_witnesses() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, _b] = enrolled_pair(tmp.path()).await;
        let in_flight = Arc::<InFlight>::default();
        a.paths.probe = Arc::new(Distances(Arc::clone(&in_flight)));
        let mut shadow = only_peer(&a, Vec::new()).await;
        shadow.connect_addr = "127.0.0.1:0".into();
        // The timer of the slowest probe ends before the prober gives up on it.
        let far = 200;
        {
            let mut peers = a.peers.lock().await;
            for (index, millis) in [(1, 0), (2, far), (3, far)] {
                let mut other = shadow.clone();
                other.meta.host_id = HostId([index; 32]);
                other.meta.node_name = format!("other-{index}");
                other.connect_addr = format!("127.0.0.1:{millis}");
                peers.insert(other.meta.host_id, other);
            }
        }
        tokio::time::pause();
        let links = a.shadow_links(&shadow).await.unwrap();
        assert_eq!(links.witnesses, ["other-1"]);
        // Both far peers are waited for at the same time.
        assert!(in_flight.most.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn a_changed_underlay_reaches_the_peers() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, b] = enrolled_pair(tmp.path()).await;
        let id = a.identity.host_id;
        let known = async |daemon: &FabricDaemon| {
            let peers = daemon.peers.lock().await;
            peers[&id].meta.underlays.clone().unwrap()
        };
        let had = known(&b).await;
        let cables = vec![cable("tb0", UnderlayMedium::Thunderbolt, [192, 0, 2, 1])];
        let monitor = plug(&mut a, cables).await;
        let running = tokio::spawn(run_monitor(a.clone(), monitor));
        let wanted = format!("192.0.2.1:{}", a.listen_addr().port());
        tokio::time::timeout(Duration::from_secs(10), async {
            while !known(&b)
                .await
                .iter()
                .any(|underlay| underlay.addr == wanted)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the peer still knows only {had:?}"));
        running.abort();
    }
}
