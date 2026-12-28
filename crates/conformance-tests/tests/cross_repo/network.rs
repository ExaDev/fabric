//! A listener of `sockbridge` on one host, reached from another by the addresses of `overwire` and over the streams of `wire-mesh`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use fabric_control::ControlQuorum;
use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId, derive_wg_vip,
};
use fabric_schema::route::{EndpointTuple, ListenerContractVersion, ListenerUpdate, LoopbackScope};
use fabric_traits::{
    FabricError, FabricResult, QosClass, QuorumStore, RouteTableSync, TransportEvent, WgVipController,
};
use overwire::{IPPROTO_IPV6_ENCAP, IngressPacket, OverwireController, TunnelAdmitVerdict};
use overwire::route_table::HostRouteTable;
use sockbridge::{BindEnforcementMode, LocalRouteTableSync, SockbridgeController};

use crate::support::{Ends, SCHED, events_until, trace};

const FABRIC: FabricId = FabricId([1; 5]);
const SESSION: [u8; 16] = [0x5e; 16];
const SERVICE: EntityId = EntityId([0xaa; 32]);
const CALLER: EntityId = EntityId([0xbb; 32]);
const TUNNEL: &str = "wg-lan0";

struct Host {
    id: HostId,
    table: HostRouteTable,
    binds: SockbridgeController<HostRouteTable>,
}

impl Host {
    fn new(id: u8) -> Self {
        let table = HostRouteTable::new(Arc::new(LocalRouteTableSync::default()));
        let mode = BindEnforcementMode::BpfLsmSocketBind;
        let id = HostId([id; 32]);
        let binds = SockbridgeController::new(SESSION, id, MemberId(id.0), table.clone(), mode);
        Self { id, table, binds }
    }

    fn bind(&self, cookie: u64, entity: EntityId, port: u16) -> FabricResult<()> {
        let at = EndpointTuple::Ip { ip: IpAddr::V4(Ipv4Addr::LOCALHOST), port, protocol: "tcp".into(), v6only: false };
        self.binds.bind_and_listen_tcp(cookie, entity, at, false, LoopbackScope::MeshShared).map(|_| ())
    }
}

/// The controller of a host with a tunnel to each of `peers`, and the address of each at the end of it.
fn tunnels<const N: usize>(host: HostId, peers: [HostId; N]) -> (OverwireController, [Ipv6Addr; N]) {
    let controller = OverwireController::new(FABRIC, host, "eth0");
    let ends = peers.map(|peer| controller.bind_underlay_peer(peer, "lan0", TUNNEL, 1420, 1280).unwrap().peer_underlay_ula);
    (controller, ends)
}

fn admit(controller: &OverwireController, tunnel_end: Ipv6Addr, src: Ipv6Addr, dst: Ipv6Addr) -> FabricResult<TunnelAdmitVerdict> {
    let packet = IngressPacket {
        ingress_iface: TUNNEL,
        ip_proto: IPPROTO_IPV6_ENCAP,
        outer_src_ula: tunnel_end,
        inner_src_wg_vip: src,
        inner_dst_wg_vip: dst,
    };
    controller.evaluate_ingress(&packet, 0)
}

/// A replica of the route table goes over a stream of the mesh. After that the port is taken on the other host too, and the packets of the listener come out of the tunnel there.
#[tokio::test]
async fn a_listener_is_known_and_reached_on_the_host_that_heard_of_it() {
    let (here, there) = (Host::new(1), Host::new(2));
    here.bind(1, SERVICE, 21021).unwrap();
    assert_eq!(here.binds.replicate().await.unwrap(), []);
    let nothing_new = ListenerUpdate { version: ListenerContractVersion::V1, session_id: SESSION, listeners: Vec::new() };
    let replica = here.table.replicate_listeners(nothing_new).await.unwrap();

    let ends = Ends::new().await;
    let stream = ends.open(QosClass::P1InteractiveRpc, SCHED, trace(5)).await.unwrap();
    ends.client.send_stream_data(stream.stream_id, minicbor::to_vec(&replica).unwrap(), true).await.unwrap();
    let events = events_until(&ends.server, |event| matches!(event, TransportEvent::StreamData { .. })).await;
    let received = events.iter().find_map(|event| match event {
        TransportEvent::StreamData { payload, .. } => Some(payload),
        _ => None,
    });
    there.table.replicate_listeners(minicbor::decode(received.unwrap()).unwrap()).await.unwrap();
    assert_eq!(there.binds.replicate().await.unwrap(), []);

    let taken = there.bind(2, CALLER, 21021);
    assert!(matches!(taken, Err(FabricError::AddrInUse(_))), "{taken:?}");

    let (overlay, [tunnel_end]) = tunnels(there.id, [here.id]);
    let remote = there.binds.remote_listeners(&overlay, FABRIC).unwrap();
    let [service] = &remote[..] else { panic!("{remote:?}") };
    assert_eq!((service.listener.entity_id, service.listener.host_id), (SERVICE, here.id));
    assert_eq!(service.wg_vip, derive_wg_vip(FABRIC, &SERVICE));
    let caller = overlay.allocate_vip(FABRIC, CALLER);
    assert!(admit(&overlay, tunnel_end, service.wg_vip, caller).is_err());
    overlay.associate_vip(tunnel_end, service.wg_vip).unwrap();
    assert_eq!(admit(&overlay, tunnel_end, service.wg_vip, caller).unwrap(), TunnelAdmitVerdict::DirectSrcMatch);
}

/// The hosts agree on an epoch before an address moves, so a minority moves nothing, and a message about an older move changes nothing.
#[tokio::test]
async fn an_address_moves_only_with_an_epoch_of_the_quorum() {
    let voters: Vec<(HostId, SigningKey)> = (1..=5)
        .map(|seed| {
            let key = SigningKey::from_bytes(&[seed; 32]);
            (HostId(key.verifying_key().to_bytes()), key)
        })
        .collect();
    let ids: Vec<HostId> = voters.iter().map(|(id, _)| *id).collect();
    let keys = voters.iter().map(|(id, key)| (*id, key.verifying_key())).collect();
    let quorum = ControlQuorum::new(ids[0], ids.clone(), keys);
    let [old, new, watcher] = [ids[0], ids[1], ids[2]];

    let (overlay, [old_end, new_end]) = tunnels(watcher, [old, new]);
    let vip = overlay.allocate_vip(FABRIC, SERVICE);
    let watcher_vip = overlay.allocate_vip(FABRIC, CALLER);
    for (host_id, state) in [(old, EndpointState::Active), (new, EndpointState::Dormant)] {
        let fault_domain = FaultDomainTuple {
            site: "site".into(),
            host: format!("host-{}", host_id.0[0]),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        };
        let member_id = MemberId([7; 32]);
        let record = EndpointRecord { wg_vip: vip.octets(), host_id, member_id, state, epoch: 1, weight: 1, fault_domain };
        overlay.bind_vip(record).await.unwrap();
    }
    overlay.associate_vip(old_end, vip).unwrap();
    let from = |end| admit(&overlay, end, vip, watcher_vip).is_ok();
    let move_to = async |host, epoch| {
        quorum.advance_ownership_epoch(MemberId([7; 32]), epoch).await?;
        overlay.handoff_vip(SERVICE, host, epoch).await
    };

    for voter in &ids[..3] {
        quorum.set_voter_offline(*voter, true);
    }
    assert!(move_to(new, 2).await.is_err());
    assert!(from(old_end) && !from(new_end));

    quorum.set_voter_offline(ids[2], false);
    move_to(new, 2).await.unwrap();
    assert!(!from(old_end) && from(new_end));

    for stale in [1, 2] {
        assert!(move_to(old, stale).await.is_err());
        // Nor by a message that did not ask the quorum.
        assert!(overlay.handoff_vip(SERVICE, old, stale).await.is_err());
        assert!(!from(old_end) && from(new_end));
    }
}
