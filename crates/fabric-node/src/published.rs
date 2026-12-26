//! Ports of microVMs that hosts offer on their loopback.
//!
//! Every published port is a listener in the route table of `overwire`, on the loopback that the hosts of the fabric share. With [`LoopbackScope::MeshShared`] each host listens on the port, and with [`LoopbackScope::Isolated`] only the one that published it. A connection goes to the microVM by its name, so it still arrives after a move to another host.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::net::IpAddr;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
#[cfg(unix)]
use fabric_proxy::ingress::IngressRoute;
#[cfg(unix)]
use fabric_schema::guest_rpc::GuestLoopbackRoute;
use fabric_schema::identity::{derive_entity_id, EntityId, HostId, MemberId};
use fabric_schema::route::{
    EndpointTuple, ListenerContractVersion, ListenerRecord, ListenerReplica, ListenerUpdate, LoopbackScope,
};
use fabric_traits::{FabricError, FabricResult, ListenerState, RouteTableSync};
use minicbor::{Decode, Encode};
use overwire::route_table::HostRouteTable;
use tokio::sync::Mutex as AsyncMutex;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};

/// The session of the loopback that all hosts of the fabric share.
const SHARED_LOOPBACK: [u8; 16] = *b"fabric/loopback\0";

/// The payload of `ListenerSync` and of its answer: what the sender knows of [`SHARED_LOOPBACK`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct ListenerSync {
    #[n(0)]
    listeners: ListenerUpdate,
    /// Where the listeners among them that are published ports lead.
    #[n(1)]
    published: Vec<PublishedPort>,
}

/// Where a listener that is a published port leads.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct PublishedPort {
    #[n(0)]
    member_id: MemberId,
    #[n(1)]
    host_port: u16,
    /// That of the listener record that this belongs to.
    #[n(2)]
    seq: u64,
    /// Name of the microVM, or its id if it has none.
    #[n(3)]
    vm: String,
    #[n(4)]
    guest_port: u16,
}

type Key = (MemberId, u16);

/// The published ports that this host knows of.
pub(crate) struct PublishedPorts {
    table: HostRouteTable,
    leads: Mutex<BTreeMap<Key, PublishedPort>>,
    /// Those that this process published. The records of an earlier one are withdrawn when a peer still has them.
    own: Mutex<BTreeSet<Key>>,
    /// Held while a port is published, so that two requests do not take the same one.
    publishing: AsyncMutex<()>,
}

/// The reservations of a daemon that has no control plane to ask for one.
pub(crate) struct NoReservations;

fn no_reservations<T>() -> FabricResult<T> {
    Err(FabricError::Unsupported("this host has no control plane that reserves addresses".into()))
}

#[async_trait]
impl RouteTableSync for NoReservations {
    async fn publish_bind(&self, _: EntityId, _: EndpointTuple, _: bool) -> FabricResult<EndpointTuple> {
        no_reservations()
    }
    async fn set_listen_refcount(&self, _: ListenerState) -> FabricResult<()> {
        no_reservations()
    }
    async fn query_endpoint(&self, _: EntityId) -> FabricResult<Vec<ListenerState>> {
        no_reservations()
    }
    async fn invalidate_rejected(&self, _: EntityId, _: EndpointTuple) -> FabricResult<()> {
        no_reservations()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn loopback(port: u16) -> EndpointTuple {
    EndpointTuple::Ip { ip: Ipv4Addr::LOCALHOST.into(), port, protocol: "tcp".into(), v6only: false }
}

fn key_of(record: &ListenerRecord) -> Option<Key> {
    match record.endpoint {
        EndpointTuple::Ip { port, .. } => Some((record.member_id, port)),
        EndpointTuple::Unix { .. } => None,
    }
}

impl PublishedPorts {
    /// `reservations` is the table of the control plane, which is not sent the listeners.
    pub(crate) fn new(reservations: Arc<dyn RouteTableSync>) -> Self {
        Self {
            table: HostRouteTable::new(reservations),
            leads: Mutex::default(),
            own: Mutex::default(),
            publishing: AsyncMutex::default(),
        }
    }

    /// Join `records` into the table and return all it has.
    async fn join(&self, records: Vec<ListenerRecord>) -> FabricResult<Vec<ListenerRecord>> {
        let update = ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id: SHARED_LOOPBACK,
            listeners: records,
        };
        Ok(self.table.replicate_listeners(update).await?.listeners)
    }

    /// All that this host knows, for a peer.
    async fn known(&self) -> FabricResult<ListenerSync> {
        let listeners = ListenerUpdate {
            version: ListenerContractVersion::V1,
            session_id: SHARED_LOOPBACK,
            listeners: self.join(Vec::new()).await?,
        };
        let published = lock(&self.leads).values().cloned().collect();
        Ok(ListenerSync { listeners, published })
    }

    /// Take what the peer `from` knows. `connected` are the hosts that speak for themselves: another peer can end one of their listeners, but not start or change it.
    async fn take(&self, sync: ListenerSync, from: HostId, host: HostId, connected: &BTreeSet<HostId>) -> FabricResult<()> {
        let ListenerSync { listeners: ListenerUpdate { version: ListenerContractVersion::V1, session_id, listeners }, published } = sync;
        if session_id != SHARED_LOOPBACK {
            return Err(FabricError::NotFound("no such session".into()));
        }
        let own = lock(&self.own).clone();
        let is_own = |record: &ListenerRecord| key_of(record).is_some_and(|key| own.contains(&key));
        let may_say = |record: &ListenerRecord| {
            record.host_id == from
                || !record.is_live()
                || !(is_own(record) || connected.contains(&record.host_id))
        };
        let taken: Vec<_> = listeners.into_iter().filter(may_say).collect();
        let versions: BTreeSet<_> = taken.iter().filter_map(|record| Some((key_of(record)?, record.seq))).collect();
        for lead in published {
            if versions.contains(&((lead.member_id, lead.host_port), lead.seq)) {
                self.take_lead(lead);
            }
        }
        let records = self.join(taken).await?;
        let mut stale = Vec::new();
        for record in records.into_iter().filter(|record| record.host_id == host) {
            if !record.is_live() {
                // The microVM moved from here and was stopped on another host.
                key_of(&record).map(|key| lock(&self.own).remove(&key));
            } else if !key_of(&record).is_some_and(|key| lock(&self.own).contains(&key)) {
                stale.push(record.withdrawn());
            }
        }
        self.join(stale).await?;
        Ok(())
    }

    fn take_lead(&self, lead: PublishedPort) {
        let mut leads = lock(&self.leads);
        let key = (lead.member_id, lead.host_port);
        if leads.get(&key).is_none_or(|held| held.seq < lead.seq) {
            leads.insert(key, lead);
        }
    }

    /// The ports that `host` listens on, in the order in which they take one that two want.
    async fn offered_on(&self, host: HostId) -> FabricResult<Vec<(ListenerRecord, PublishedPort)>> {
        let mut replica = ListenerReplica::default();
        replica.join(self.join(Vec::new()).await?)?;
        let leads = lock(&self.leads);
        let mut offered: Vec<_> = replica
            .routes()
            .routed
            .into_iter()
            .filter(|record| record.loopback_scope == LoopbackScope::MeshShared || record.host_id == host)
            .filter_map(|record| Some((record.clone(), leads.get(&key_of(record)?)?.clone())))
            .collect();
        // What is private to this host does not give way to another one.
        offered.sort_by_key(|(record, _)| record.loopback_scope);
        Ok(offered)
    }

    /// Withdraw the live records that `ended` picks. Returns whether there was one.
    async fn withdraw(&self, ended: impl Fn(&ListenerRecord, Option<&PublishedPort>) -> bool) -> FabricResult<bool> {
        let records = self.join(Vec::new()).await?;
        let withdrawn: Vec<_> = {
            let leads = lock(&self.leads);
            let lead_of = |record: &ListenerRecord| key_of(record).and_then(|key| leads.get(&key));
            records
                .into_iter()
                .filter(|record| record.is_live() && ended(record, lead_of(record)))
                .map(ListenerRecord::withdrawn)
                .collect()
        };
        for key in withdrawn.iter().filter_map(key_of) {
            lock(&self.own).remove(&key);
        }
        let any = !withdrawn.is_empty();
        self.join(withdrawn).await?;
        Ok(any)
    }
}

impl FabricDaemon {
    /// Answer `ListenerSync` of the peer `from` with all that this host then knows.
    pub(crate) async fn sync_listeners(&self, from: HostId, payload: &[u8]) -> FabricResult<Vec<u8>> {
        self.take_listeners(from, payload).await?;
        encode(&self.published.known().await?)
    }

    async fn take_listeners(&self, from: HostId, payload: &[u8]) -> FabricResult<()> {
        let from_peer = minicbor::decode(payload)
            .map_err(|e| FabricError::InvalidState(format!("decode ListenerSync: {e}")))?;
        let connected = self.peers.lock().await.keys().copied().collect();
        self.published.take(from_peer, from, self.identity.host_id, &connected).await?;
        self.sync_ingress().await?;
        Ok(())
    }

    /// Exchange the listeners with every peer. Returns the names of those that were not reached or do not know the request, which offer the published ports as they were.
    pub(crate) async fn exchange_listeners(&self) -> FabricResult<Vec<String>> {
        let known = encode(&self.published.known().await?)?;
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        let mut unreached = Vec::new();
        for peer in peers {
            let exchanged = async {
                let answer = self.call_peer_entry(&peer, PeerFrameOp::ListenerSync, known.clone()).await?;
                self.take_listeners(peer.meta.host_id, &answer.payload).await
            };
            if exchanged.await.is_err() {
                unreached.push(peer.meta.node_name);
            }
        }
        Ok(unreached)
    }

    /// The published ports that this host listens on, as routes of its proxy, each with its address.
    #[cfg(unix)]
    pub(crate) async fn published_routes(&self) -> FabricResult<Vec<(SocketAddr, IngressRoute)>> {
        let offered = self.published.offered_on(self.identity.host_id).await?;
        let route = |lead: PublishedPort| {
            let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), lead.host_port);
            let route = IngressRoute {
                name: format!("published-{}", lead.host_port),
                listeners: BTreeMap::from([(self.identity.host_id, address)]),
                tls: None,
                vm: lead.vm,
                port: lead.guest_port,
            };
            (address, route)
        };
        Ok(offered.into_iter().map(|(_, lead)| route(lead)).collect())
    }

    /// End what was published of a microVM that was stopped here, on every host.
    pub(crate) async fn unpublish_ports_of(&self, vm: &str) -> FabricResult<()> {
        if self.published.withdraw(|_, lead| lead.is_some_and(|lead| lead.vm == vm)).await? {
            self.sync_ingress().await?;
            self.exchange_listeners().await?;
        }
        Ok(())
    }

    /// End what a host published that is no longer one of the fabric.
    pub(crate) async fn unpublish_ports_from(&self, host: HostId) -> FabricResult<()> {
        self.published.withdraw(|record, _| record.host_id == host).await?;
        self.sync_ingress().await?;
        Ok(())
    }

    /// Only a Unix host reaches the ports of a microVM, so another one listens on none.
    #[cfg(not(unix))]
    async fn sync_ingress(&self) -> FabricResult<BTreeMap<SocketAddr, String>> {
        Ok(BTreeMap::new())
    }

    /// Offer port `guest_port` of the microVM `vm`, which runs here, on port `host_port` of the loopback of this host, or of every host with [`LoopbackScope::MeshShared`]. A `host_port` of 0 is replaced by a free one of this host.
    ///
    /// Returns the port and the names of the peers that were not reached, which offer it once they are. It ends with the microVM. A repeated call changes nothing.
    ///
    /// # Errors
    ///
    /// [`FabricError::AddrInUse`] when something else has the port on this host, or on the shared loopback, and [`FabricError::Unsupported`] on a host that is not a Unix one.
    pub(crate) async fn publish_port(
        &self,
        vm: &str,
        host_port: u16,
        guest_port: u16,
        scope: LoopbackScope,
    ) -> FabricResult<(u16, Vec<String>)> {
        if cfg!(not(unix)) {
            return Err(FabricError::Unsupported("publishing a port of a microVM requires Unix".into()));
        }
        let _publishing = self.published.publishing.lock().await;
        if guest_port == 0 {
            return Err(FabricError::InvalidState("port 0 of a microVM cannot be published".into()));
        }
        if host_port != 0 {
            return self.publish_on(vm, host_port, guest_port, scope).await;
        }
        loop {
            // Another program can take the port before this host listens on it.
            match self.publish_on(vm, free_port().await?, guest_port, scope).await {
                Err(FabricError::AddrInUse(_)) => {}
                published => return published,
            }
        }
    }

    /// [`Self::publish_port`] for two ports that are not 0, while `publishing` is held.
    async fn publish_on(
        &self,
        vm: &str,
        host_port: u16,
        guest_port: u16,
        scope: LoopbackScope,
    ) -> FabricResult<(u16, Vec<String>)> {
        let (vm_id, vm) = self.local_vm_name(vm).await?;
        let host = self.identity.host_id;
        let in_use = |why: String| FabricError::AddrInUse(format!("port {host_port}: {why}"));
        let entity_id = derive_entity_id(&host.0, vm_id.as_bytes())?;
        let member_id = MemberId(entity_id.0);
        let key = (member_id, host_port);

        for (record, lead) in self.published.offered_on(host).await? {
            if lead.host_port != host_port {
                continue;
            }
            if record.member_id != member_id || lead.guest_port != guest_port || record.loopback_scope != scope {
                return Err(in_use(format!("published for port {} of microVM '{}'", lead.guest_port, lead.vm)));
            }
            return Ok((host_port, self.exchange_listeners().await?));
        }

        let records = self.published.join(Vec::new()).await?;
        let seq = records.iter().filter(|record| key_of(record) == Some(key)).map(|record| record.seq + 1).max();
        let seq = seq.unwrap_or(1);
        self.published.take_lead(PublishedPort { member_id, host_port, seq, vm, guest_port });
        lock(&self.published.own).insert(key);
        let record = ListenerRecord {
            entity_id,
            endpoint: loopback(host_port),
            member_id,
            host_id: host,
            seq,
            so_reuseport: false,
            loopback_scope: scope,
            listen_refcount: 1,
        };
        self.published.join(vec![record]).await?;
        let this_one = |record: &ListenerRecord, _: Option<&PublishedPort>| key_of(record) == Some(key);
        let failed = self.sync_ingress().await?;
        if let Some(why) = failed.get(&SocketAddr::new(Ipv4Addr::LOCALHOST.into(), host_port)) {
            self.published.withdraw(this_one).await?;
            self.sync_ingress().await?;
            return Err(in_use(why.clone()));
        }

        let unreached = self.exchange_listeners().await?;
        // A host that published the port at the same time may have won it.
        let offered = self.published.offered_on(host).await?;
        if offered.iter().any(|(record, _)| key_of(record) == Some(key)) {
            return Ok((host_port, unreached));
        }
        self.published.withdraw(this_one).await?;
        self.exchange_listeners().await?;
        Err(in_use("published on another host at the same time".into()))
    }

    /// The id of a microVM of this host, and the name that other hosts find it by.
    async fn local_vm_name(&self, id_or_name: &str) -> FabricResult<(String, String)> {
        let unknown = || FabricError::NotFound(format!("microVM '{id_or_name}' does not run on this host"));
        let id = self.resolve_local_vm_id(id_or_name).await.ok_or_else(unknown)?;
        let vms = self.vms.lock().await;
        let name = vms.get(&id).ok_or_else(unknown)?.info.vm_name.clone();
        Ok((id.clone(), name.unwrap_or(id)))
    }
}

#[cfg(unix)]
impl FabricDaemon {
    /// The shared ports for the guest of the microVM `vm_id`, except for its own.
    pub(crate) async fn published_for_guest(&self, vm_id: &str) -> FabricResult<Vec<GuestLoopbackRoute>> {
        let caller = self.local_vm_name(vm_id).await.map(|(_, name)| name).ok();
        let offered = self.published.offered_on(self.identity.host_id).await?;
        let for_guest = offered.into_iter().filter(|(record, lead)| {
            record.loopback_scope == LoopbackScope::MeshShared && caller.as_ref() != Some(&lead.vm)
        });
        Ok(for_guest
            .map(|(_, lead)| GuestLoopbackRoute {
                port: lead.host_port,
                owner_node: self.identity.node_name.clone(),
                vm_id_hex: lead.vm,
            })
            .collect())
    }

    /// The port of the microVM `vm` that a guest gets when it connects to `addr`, an address of [`Self::published_for_guest`]. `None` for any other.
    pub(crate) async fn published_guest_port(&self, vm: &str, addr: &str) -> FabricResult<Option<u16>> {
        let Ok(SocketAddr::V4(addr)) = addr.parse() else { return Ok(None) };
        let offered = self.published.offered_on(self.identity.host_id).await?;
        let lead = offered.into_iter().find(|(record, lead)| {
            record.loopback_scope == LoopbackScope::MeshShared && lead.vm == vm && lead.host_port == addr.port()
        });
        Ok(lead.filter(|_| addr.ip().is_loopback()).map(|(_, lead)| lead.guest_port))
    }

    /// The ports of the microVM `vm_id` that were published for one host only, and so are not for other guests.
    pub(crate) async fn isolated_guest_ports(&self, vm_id: &str) -> FabricResult<BTreeSet<u16>> {
        let Ok((_, vm)) = self.local_vm_name(vm_id).await else { return Ok(BTreeSet::new()) };
        let offered = self.published.offered_on(self.identity.host_id).await?;
        let isolated = offered
            .into_iter()
            .filter(|(record, lead)| record.loopback_scope == LoopbackScope::Isolated && lead.vm == vm);
        Ok(isolated.map(|(_, lead)| lead.guest_port).collect())
    }
}

async fn free_port() -> FabricResult<u16> {
    let free = async {
        tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?.local_addr()
    };
    free.await.map(|address| address.port()).map_err(|e| FabricError::Transport(format!("find a free port: {e}")))
}

fn encode(sync: &ListenerSync) -> FabricResult<Vec<u8>> {
    minicbor::to_vec(sync).map_err(|e| FabricError::InvalidState(format!("encode ListenerSync: {e}")))
}

#[cfg(all(test, unix))]
mod tests {
    //! The hosts of a test share one loopback, so only one of them can have a port at a time.

    use super::*;

    use std::io;

    use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UnixStream};

    use crate::daemon::tests::{enrolled_pair, track_fake_vm};
    use crate::daemon::{DaemonControlReq, DaemonControlResp};
    use crate::ingress::tests::{control, echo, free_address, serve_guest, until};

    struct Fabric {
        hosts: [FabricDaemon; 2],
        /// Port that the program in the microVM `web` of the first host listens on.
        program: u16,
        vm_id: String,
        _dir: tempfile::TempDir,
    }

    async fn fabric() -> Fabric {
        let dir = tempfile::tempdir().unwrap();
        let hosts = enrolled_pair(dir.path()).await;
        let vsock = dir.path().join("guest.sock");
        serve_guest(&vsock);
        let vm_id = track_fake_vm(&hosts[0], [1; 16], Some("web"), vsock).await;
        Fabric { hosts, program: echo().await, vm_id, _dir: dir }
    }

    fn free() -> u16 {
        free_address().port()
    }

    async fn publish(daemon: &FabricDaemon, host_port: u16, guest_port: u16, scope: LoopbackScope) -> Result<u16, String> {
        let request = DaemonControlReq::VmPublishPort { vm_id_hex: "web".into(), host_port, guest_port, scope };
        match control(daemon, &request).await {
            DaemonControlResp::VmPortPublished { host_port, unreached } => {
                assert!(unreached.is_empty(), "{unreached:?}");
                Ok(host_port)
            }
            DaemonControlResp::Error { message } => Err(message),
            other => panic!("{other:?}"),
        }
    }

    async fn ask(port: u16) -> io::Result<String> {
        exchange(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?).await
    }

    async fn exchange(mut client: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) -> io::Result<String> {
        client.write_all(b"question").await?;
        client.shutdown().await?;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await?;
        Ok(answer)
    }

    /// The ports that `daemon` would listen on if its loopback were its own.
    async fn offered(daemon: &FabricDaemon) -> Vec<u16> {
        daemon.published_routes().await.unwrap().iter().map(|(address, _)| address.port()).collect()
    }

    /// Stop the microVM `vm_id`. No hypervisor knows it, which the daemon reports once it has done its own part.
    async fn stop(daemon: &FabricDaemon, vm_id: &str) {
        control(daemon, &DaemonControlReq::VmStop { vm_id_hex: vm_id.to_owned() }).await;
        assert!(!daemon.vms.lock().await.contains_key(vm_id));
    }

    #[tokio::test]
    async fn a_shared_port_is_offered_by_every_host_until_the_microvm_stops() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let port = publish(owner, free(), fabric.program, LoopbackScope::MeshShared).await.unwrap();
        assert_eq!(ask(port).await.unwrap(), "question");
        assert_eq!((offered(owner).await, offered(other).await), (vec![port], vec![port]));

        // The other host takes the port once the first one has let go of it.
        *owner.ingress_listeners.lock().await = Default::default();
        until("the other host listens", async || {
            *owner.ingress_listeners.lock().await = Default::default();
            other.sync_ingress().await.unwrap().is_empty()
        })
        .await;
        assert_eq!(ask(port).await.unwrap(), "question");

        stop(owner, &fabric.vm_id).await;
        assert_eq!((offered(owner).await, offered(other).await), (vec![], vec![]));
        until("nothing listens", async || ask(port).await.is_err()).await;
    }

    #[tokio::test]
    async fn an_isolated_port_is_offered_by_its_host_alone() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let port = publish(owner, 0, fabric.program, LoopbackScope::Isolated).await.unwrap();
        assert_ne!(port, 0);
        assert_eq!(ask(port).await.unwrap(), "question");
        assert_eq!((offered(owner).await, offered(other).await), (vec![port], vec![]));
        stop(owner, &fabric.vm_id).await;
        until("nothing listens", async || ask(port).await.is_err()).await;
    }

    #[tokio::test]
    async fn a_port_has_one_microvm() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let shared = LoopbackScope::MeshShared;
        let port = publish(owner, free(), fabric.program, shared).await.unwrap();
        assert_eq!(publish(owner, port, fabric.program, shared).await, Ok(port), "a repeated call");
        for (guest_port, scope) in [(1, shared), (fabric.program, LoopbackScope::Isolated)] {
            let refused = publish(owner, port, guest_port, scope).await.unwrap_err();
            assert!(refused.contains("microVM 'web'"), "{refused}");
        }
        track_fake_vm(other, [2; 16], Some("web"), "unused".into()).await;
        let refused = publish(other, port, 1, shared).await.unwrap_err();
        assert!(refused.contains("microVM 'web'"), "{refused}");

        let taken = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let taken = taken.local_addr().map(|address| (taken, address.port())).unwrap();
        publish(owner, taken.1, fabric.program, shared).await.unwrap_err();
        assert_eq!((offered(owner).await, offered(other).await), (vec![port], vec![port]));
        assert!(publish(owner, 0, 0, shared).await.unwrap_err().contains("port 0"));
        assert_eq!(ask(port).await.unwrap(), "question");
    }

    fn table() -> PublishedPorts {
        PublishedPorts::new(Arc::new(NoReservations))
    }

    #[tokio::test]
    async fn a_host_that_joins_later_or_starts_again_has_what_is_still_published() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let [owner_id, other_id] = [owner, other].map(|daemon| daemon.identity().host_id);
        let port = publish(owner, free(), fabric.program, LoopbackScope::MeshShared).await.unwrap();
        // The table of a host that knows nothing yet, and is told by one that did not publish the port.
        let fresh = table();
        let empty = encode(&fresh.known().await.unwrap()).unwrap();
        let answer = other.sync_listeners(owner_id, &empty).await.unwrap();
        let third = HostId([3; 32]);
        fresh.take(minicbor::decode(&answer).unwrap(), other_id, third, &BTreeSet::from([other_id])).await.unwrap();
        assert_eq!(fresh.offered_on(third).await.unwrap()[0].1.host_port, port);

        // The first host again, after a restart that ended its microVMs.
        let restarted = table();
        let known = other.published.known().await.unwrap();
        restarted.take(known, other_id, owner_id, &BTreeSet::from([other_id])).await.unwrap();
        assert!(restarted.offered_on(owner_id).await.unwrap().is_empty());
        let known = encode(&restarted.known().await.unwrap()).unwrap();
        other.sync_listeners(owner_id, &known).await.unwrap();
        assert!(offered(other).await.is_empty());
    }

    #[tokio::test]
    async fn a_peer_does_not_change_the_ports_of_a_connected_host() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let [owner_id, other_id] = [owner, other].map(|daemon| daemon.identity().host_id);
        let port = publish(owner, free(), fabric.program, LoopbackScope::MeshShared).await.unwrap();
        let mut forged = owner.published.known().await.unwrap();
        forged.listeners.listeners[0].seq += 1;
        forged.published[0].seq += 1;
        forged.published[0].guest_port = 7;
        let forged = encode(&forged).unwrap();
        owner.sync_listeners(other_id, &forged).await.unwrap();
        other.sync_listeners(HostId([3; 32]), &forged).await.unwrap();
        for daemon in [owner, other] {
            let routes = daemon.published_routes().await.unwrap();
            assert_eq!((routes[0].0.port(), routes[0].1.port), (port, fabric.program));
        }
        other.sync_listeners(owner_id, &forged).await.unwrap();
        assert_eq!(other.published_routes().await.unwrap()[0].1.port, 7, "a host changes its own");
    }

    #[tokio::test]
    async fn a_port_ends_when_its_microvm_stops_on_another_host_or_its_host_leaves() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let shared = LoopbackScope::MeshShared;
        let port = publish(owner, free(), fabric.program, shared).await.unwrap();
        let _ = owner.stop_local_vm_after_migration(&fabric.vm_id).await;
        assert_eq!(offered(owner).await, [port], "it follows the microVM");
        let moved = track_fake_vm(other, [2; 16], Some("web"), "unused".into()).await;
        stop(other, &moved).await;
        assert_eq!((offered(owner).await, offered(other).await), (vec![], vec![]));

        track_fake_vm(owner, [1; 16], Some("web"), "unused".into()).await;
        until("the port is free again", async || publish(owner, port, 7, shared).await == Ok(port)).await;
        let routes = other.published_routes().await.unwrap();
        assert_eq!(routes[0].1.port, 7, "not that of the earlier publication");
        other.revoke_peer(owner.identity().host_id).await.unwrap();
        assert!(offered(other).await.is_empty());
    }

    /// Ask `daemon` as the guest of `vm_id` does, and return the answer with the connection.
    async fn as_guest(daemon: &FabricDaemon, vm_id: &str, request: &GuestFleetReq) -> (GuestFleetResp, UnixStream) {
        let (mut guest, host) = UnixStream::pair().unwrap();
        let (daemon, vm_id) = (daemon.clone(), vm_id.to_owned());
        tokio::spawn(async move { daemon.serve_guest_fleet_unix_stream(Some(&vm_id), host).await });
        let bytes = minicbor::to_vec(request).unwrap();
        crate::daemon::write_framed_bytes(&mut guest, &bytes).await.unwrap();
        let answer = crate::daemon::read_framed_bytes(&mut guest).await.unwrap();
        (minicbor::decode(&answer).unwrap(), guest)
    }

    #[tokio::test]
    async fn a_guest_reaches_shared_ports_and_not_isolated_ones() {
        let fabric = fabric().await;
        let [owner, other] = &fabric.hosts;
        let port = publish(owner, free(), fabric.program, LoopbackScope::MeshShared).await.unwrap();
        let guest = track_fake_vm(other, [2; 16], Some("client"), "unused".into()).await;
        let routes_of = async |daemon: &FabricDaemon, vm_id: &str, local_ports: &[u16]| {
            let request = GuestFleetReq::LoopbackSync { local_ports: local_ports.to_vec() };
            match as_guest(daemon, vm_id, &request).await.0 {
                GuestFleetResp::LoopbackRoutes(routes) => routes,
                answer => panic!("{answer:?}"),
            }
        };
        assert_eq!(routes_of(owner, &fabric.vm_id, &[]).await, [], "its own ports are not for a microVM");
        let routes = routes_of(other, &guest, &[]).await;
        assert_eq!(routes.iter().map(|route| route.port).collect::<Vec<_>>(), [port]);

        let connect = GuestFleetReq::FleetTcpConnect {
            peer: routes[0].owner_node.clone(),
            vm_id: Some(routes[0].vm_id_hex.clone()),
            addr: format!("127.0.0.1:{port}"),
        };
        // The VMs of a peer are known once they have been listed.
        other.reconcile_peers_once().await;
        let (answer, stream) = as_guest(other, &guest, &connect).await;
        assert_eq!(answer, GuestFleetResp::StreamReady);
        assert_eq!(exchange(stream).await.unwrap(), "question");
        let guest_port = async |addr: String| other.published_guest_port("web", &addr).await.unwrap();
        assert_eq!(guest_port(format!("127.0.0.1:{port}")).await, Some(fabric.program));
        assert_eq!(guest_port(format!("192.0.2.1:{port}")).await, None);
        assert_eq!(guest_port(format!("127.0.0.1:{}", port ^ 1)).await, None);

        let private = 40_001;
        publish(owner, 0, private, LoopbackScope::Isolated).await.unwrap();
        routes_of(owner, &fabric.vm_id, &[private, 40_002]).await;
        let ports: Vec<u16> = routes_of(other, &guest, &[]).await.iter().map(|route| route.port).collect();
        assert_eq!(ports, [port, 40_002]);
    }

    #[tokio::test]
    async fn of_two_hosts_that_publish_a_port_at_once_one_wins() {
        let host = |id: u8| HostId([id; 32]);
        let record = |id: u8| {
            let entity_id = derive_entity_id(&host(id).0, b"vm").unwrap();
            ListenerRecord {
                entity_id,
                endpoint: loopback(80),
                member_id: MemberId(entity_id.0),
                host_id: host(id),
                seq: 1,
                so_reuseport: false,
                loopback_scope: LoopbackScope::MeshShared,
                listen_refcount: 1,
            }
        };
        let publish = async |id: u8, other: Vec<ListenerRecord>| {
            let ports = table();
            for id in [1, 2] {
                let record = record(id);
                let (member_id, host_port) = key_of(&record).unwrap();
                ports.take_lead(PublishedPort { member_id, host_port, seq: 1, vm: id.to_string(), guest_port: 1 });
            }
            ports.join(vec![record(id)]).await.unwrap();
            ports.join(other).await.unwrap();
            ports.offered_on(host(id)).await.unwrap()
        };
        let one = publish(1, vec![record(2)]).await;
        assert_eq!(one.len(), 1);
        assert_eq!(one, publish(2, vec![record(1)]).await);
    }
}
