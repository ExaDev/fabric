//! Binds of the hosts of a session against the route table of the control plane: every overlap is taken, and the listener with the lowest `member_id` keeps the route.

use std::collections::BTreeMap;
use std::slice::from_ref;

use async_trait::async_trait;
use fabric_control::ControlQuorum;
use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{
    ListenerConflict, ListenerContractVersion, ListenerRecord, ListenerReplica, ListenerUpdate,
};
use fabric_schema::SchemaError;
use fabric_traits::{
    EndpointTuple, FabricError, FabricResult, ListenerState, LoopbackScope, RouteTableSync,
};

const SESSION: [u8; 16] = [7; 16];

/// Members whose hosts vote.
const VOTERS: [u8; 3] = [1, 2, 3];

/// Host and entity ids are in the reverse order of the member ids, so that a mix-up shows.
fn host_id(member: u8) -> HostId {
    HostId([!member; 32])
}

fn entity(member: u8) -> EntityId {
    EntityId([!member; 32])
}

fn control_plane() -> ControlQuorum {
    ControlQuorum::new(host_id(1), VOTERS.map(host_id).to_vec(), BTreeMap::new())
}

/// The control plane on the host of `member`, which reaches no other voter.
fn cut_off(member: u8) -> ControlQuorum {
    let table = control_plane();
    for voter in VOTERS {
        table.set_voter_offline(host_id(voter), voter != member);
    }
    table
}

fn heal(table: &ControlQuorum) {
    for voter in VOTERS {
        table.set_voter_offline(host_id(voter), false);
    }
}

fn ip(ip: &str, port: u16, v6only: bool) -> EndpointTuple {
    EndpointTuple::Ip {
        ip: ip.parse().unwrap(),
        port,
        protocol: "tcp".into(),
        v6only,
    }
}

fn tcp(address: &str, port: u16) -> EndpointTuple {
    ip(address, port, false)
}

fn listener(member: u8, endpoint: &EndpointTuple) -> ListenerRecord {
    ListenerRecord {
        entity_id: entity(member),
        endpoint: endpoint.clone(),
        member_id: MemberId([member; 32]),
        host_id: host_id(member),
        seq: 1,
        so_reuseport: false,
        loopback_scope: LoopbackScope::MeshShared,
        listen_refcount: 1,
    }
}

fn reuseport(member: u8, endpoint: &EndpointTuple) -> ListenerRecord {
    ListenerRecord {
        so_reuseport: true,
        ..listener(member, endpoint)
    }
}

fn update(session_id: [u8; 16], listeners: Vec<ListenerRecord>) -> ListenerUpdate {
    ListenerUpdate {
        version: ListenerContractVersion::V1,
        session_id,
        listeners,
    }
}

/// Sends `listeners` and returns what the table then holds.
async fn send(table: &ControlQuorum, listeners: Vec<ListenerRecord>) -> ListenerReplica {
    let held = table
        .replicate_listeners(update(SESSION, listeners))
        .await
        .unwrap();
    let mut replica = ListenerReplica::default();
    replica.join(held.listeners).unwrap();
    replica
}

/// Members that have the route to their address.
fn routed(replica: &ListenerReplica) -> Vec<u8> {
    let routes = replica.routes();
    routes.routed.iter().map(|r| r.member_id.0[0]).collect()
}

/// `(winner, loser)` of each conflict.
fn conflicts(replica: &ListenerReplica) -> Vec<(u8, u8)> {
    let routes = replica.routes();
    let members = |c: &ListenerConflict<'_>| {
        (c.winner.member_id.0[0], c.loser.member_id.0[0])
    };
    routes.conflicts.iter().map(members).collect()
}

/// Endpoints under which the table gives the entity of `member` a route.
async fn endpoints(table: &ControlQuorum, member: u8) -> Vec<EndpointTuple> {
    let states = table.query_endpoint(entity(member)).await.unwrap();
    states.into_iter().map(|state| state.endpoint).collect()
}

#[tokio::test]
async fn hosts_that_bound_one_address_while_partitioned_agree_on_the_lowest_member_once_healed() {
    let address = tcp("127.0.0.1", 8080);
    // Which host sends its replica first must not matter.
    for (first, second) in [(1, 2), (2, 1)] {
        let (a, b) = (cut_off(first), cut_off(second));
        for table in [&a, &b] {
            let reserved = table
                .publish_bind(entity(3), tcp("127.0.0.3", 9), false)
                .await;
            assert!(
                matches!(&reserved, Err(FabricError::InvalidState(why)) if why.contains("quorum lost")),
                "the hosts must have no quorum: {reserved:?}"
            );
        }
        // Each host routes to its own listener and asks nobody.
        let on_a = send(&a, vec![listener(first, &address)]).await;
        let on_b = send(&b, vec![listener(second, &address)]).await;
        assert_eq!((routed(&on_a), routed(&on_b)), (vec![first], vec![second]));

        heal(&a);
        heal(&b);
        let from_a = a.replicate_listeners(update(SESSION, vec![])).await;
        let joined = b.replicate_listeners(from_a.unwrap()).await.unwrap();
        a.replicate_listeners(joined).await.unwrap();
        for table in [&a, &b] {
            let replica = send(table, vec![]).await;
            assert_eq!(routed(&replica), [1]);
            assert_eq!(conflicts(&replica), [(1, 2)]);
            assert_eq!(endpoints(table, 1).await, from_ref(&address));
            assert_eq!(endpoints(table, 2).await, []);
        }

        // The loser stays bound, so it has the route once the winner leaves.
        let left = ListenerRecord {
            seq: 2,
            ..listener(1, &address).withdrawn()
        };
        assert_eq!(routed(&send(&b, vec![left]).await), [2]);
        assert_eq!(endpoints(&b, 2).await, from_ref(&address));
        // A late copy of the first description does not bring the winner back.
        let late = send(&b, vec![listener(1, &address)]).await;
        assert_eq!(routed(&late), [2]);
    }
}

#[tokio::test]
async fn hosts_that_all_set_so_reuseport_share_an_address() {
    let address = tcp("127.0.0.1", 8080);
    let table = control_plane();
    send(&table, vec![reuseport(2, &address)]).await;
    let both = send(&table, vec![reuseport(1, &address)]).await;
    assert_eq!(routed(&both), [1, 2]);
    assert_eq!(conflicts(&both), []);

    let with_a_third = send(&table, vec![listener(3, &address)]).await;
    assert_eq!(routed(&with_a_third), [1, 2]);
    assert_eq!(conflicts(&with_a_third), [(1, 3)]);
}

#[tokio::test]
async fn replicas_of_one_entity_share_an_address_and_leave_it_one_by_one() {
    let address = tcp("127.0.0.1", 8080);
    let table = control_plane();
    let of_one_entity = |member| ListenerRecord {
        entity_id: entity(9),
        ..reuseport(member, &address)
    };
    let both = send(&table, vec![of_one_entity(1), of_one_entity(2)]).await;
    assert_eq!(routed(&both), [1, 2]);

    let left = ListenerRecord {
        seq: 2,
        ..of_one_entity(1).withdrawn()
    };
    assert_eq!(routed(&send(&table, vec![left]).await), [2]);
    // A peer whose first packet to the other is rejected withdraws that one.
    let rejected = send(&table, vec![of_one_entity(2).withdrawn()]).await;
    assert_eq!(routed(&rejected), []);
    // Its holder answers that it still listens.
    let again = ListenerRecord {
        seq: 2,
        ..of_one_entity(2)
    };
    assert_eq!(routed(&send(&table, vec![again]).await), [2]);
}

#[tokio::test]
async fn an_overlap_is_resolved_and_not_refused_unless_both_set_so_reuseport() {
    let v4 = tcp("127.0.0.1", 80);
    let any_v4 = tcp("0.0.0.0", 80);
    let any = tcp("::", 80);
    let any_v6 = ip("::", 80, true);
    let mapped = tcp("::ffff:127.0.0.1", 80);
    let unix = EndpointTuple::Unix {
        sun_path: "app.sock".into(),
        abstract_ns: true,
    };
    let contested = [
        ("the same address", listener(1, &v4), listener(2, &v4)),
        ("set by the winner", reuseport(1, &v4), listener(2, &v4)),
        ("set by the loser", listener(1, &v4), reuseport(2, &v4)),
        ("a wildcard", listener(1, &v4), listener(2, &any_v4)),
        ("a dual-stack wildcard", listener(1, &any), listener(2, &v4)),
        ("a mapped address", listener(1, &mapped), listener(2, &v4)),
        ("an AF_UNIX name", reuseport(1, &unix), reuseport(2, &unix)),
    ];
    for (name, low, high) in contested {
        let table = control_plane();
        send(&table, vec![high]).await;
        let replica = send(&table, vec![low]).await;
        assert_eq!(routed(&replica), [1], "{name}");
        assert_eq!(conflicts(&replica), [(1, 2)], "{name}");
    }

    for apart in [any_v6, tcp("127.0.0.2", 80), tcp("127.0.0.1", 81)] {
        let table = control_plane();
        send(&table, vec![listener(2, &apart)]).await;
        let replica = send(&table, vec![listener(1, &v4)]).await;
        assert_eq!(routed(&replica), [1, 2], "{apart:?}");
    }

    // 0.0.0.0 lost its route to 127.0.0.1, so it does not take the one of 127.0.0.2.
    let replica = send(
        &control_plane(),
        vec![
            listener(3, &tcp("127.0.0.2", 80)),
            listener(2, &any_v4),
            listener(1, &v4),
        ],
    )
    .await;
    assert_eq!(routed(&replica), [1, 3]);
    assert_eq!(conflicts(&replica), [(1, 2)]);
}

#[tokio::test]
async fn a_private_listener_and_one_of_another_session_contest_nothing() {
    let address = tcp("127.0.0.1", 80);
    let table = control_plane();
    let private = ListenerRecord {
        loopback_scope: LoopbackScope::Isolated,
        ..listener(1, &address)
    };
    let replica = send(&table, vec![private, listener(2, &address)]).await;
    assert_eq!(routed(&replica), [1, 2]);

    let elsewhere = update([8; 16], vec![listener(3, &address)]);
    let other = table.replicate_listeners(elsewhere.clone()).await;
    assert_eq!(other, Ok(elsewhere));
    assert_eq!(send(&table, vec![]).await, replica);
}

#[tokio::test]
async fn an_update_with_a_port_that_was_never_assigned_is_refused_whole() {
    let table = control_plane();
    let assigned = listener(1, &tcp("127.0.0.1", 80));
    let unassigned = listener(2, &tcp("127.0.0.1", 0));
    let refused = table
        .replicate_listeners(update(SESSION, vec![assigned, unassigned]))
        .await;
    let expected = FabricError::Schema(SchemaError::UnresolvedListenerPort);
    assert_eq!(refused, Err(expected));
    assert_eq!(send(&table, vec![]).await, ListenerReplica::default());
}

#[tokio::test]
async fn a_reservation_and_a_listener_do_not_end_each_other() {
    let address = tcp("0.0.0.0", 8443);
    let table = control_plane();
    // A container listens on the port that was published for it.
    table
        .publish_bind(entity(1), address.clone(), false)
        .await
        .unwrap();
    send(&table, vec![listener(1, &address)]).await;
    let both = [address.clone(), address.clone()];
    assert_eq!(endpoints(&table, 1).await, both);

    table
        .invalidate_rejected(entity(1), address.clone())
        .await
        .unwrap();
    let ended = ListenerState {
        entity_id: entity(1),
        endpoint: address.clone(),
        listen_refcount: 0,
        is_registered_listener: false,
        loopback_scope: LoopbackScope::MeshShared,
    };
    table.set_listen_refcount(ended).await.unwrap();
    assert_eq!(endpoints(&table, 1).await, from_ref(&address));

    // An address that another entity listens on is not free to reserve until that listener leaves.
    let narrower = tcp("127.0.0.1", 8443);
    assert!(matches!(
        table.publish_bind(entity(2), narrower.clone(), false).await,
        Err(FabricError::AddrInUse(_))
    ));
    send(&table, vec![listener(1, &address).withdrawn()]).await;
    let reserved = table.publish_bind(entity(2), narrower.clone(), false).await;
    assert_eq!(reserved, Ok(narrower));
}

#[tokio::test]
async fn a_reservation_of_port_zero_skips_the_ports_that_are_taken() {
    let table = control_plane();
    let any_port = tcp("127.0.0.1", 0);
    let first = table
        .publish_bind(entity(1), any_port.clone(), true)
        .await
        .unwrap();
    let EndpointTuple::Ip { port, .. } = first else {
        panic!("not an IP endpoint: {first:?}");
    };
    send(&table, vec![listener(2, &tcp("127.0.0.1", port + 1))]).await;
    table
        .publish_bind(entity(1), tcp("0.0.0.0", port + 2), false)
        .await
        .unwrap();
    let next = table.publish_bind(entity(1), any_port, true).await;
    assert_eq!(next, Ok(tcp("127.0.0.1", port + 3)));
}

/// A table from before listeners were replicated, with all it was asked to store.
#[derive(Debug, Default)]
struct OlderTable(tokio::sync::Mutex<Vec<EndpointTuple>>);

#[async_trait]
impl RouteTableSync for OlderTable {
    async fn publish_bind(
        &self,
        _: EntityId,
        tuple: EndpointTuple,
        _: bool,
    ) -> FabricResult<EndpointTuple> {
        self.0.lock().await.push(tuple.clone());
        Ok(tuple)
    }

    async fn set_listen_refcount(&self, state: ListenerState) -> FabricResult<()> {
        self.0.lock().await.push(state.endpoint);
        Ok(())
    }

    async fn query_endpoint(&self, _: EntityId) -> FabricResult<Vec<ListenerState>> {
        Ok(vec![])
    }

    async fn invalidate_rejected(&self, _: EntityId, _: EndpointTuple) -> FabricResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn an_older_table_refuses_listeners_and_takes_none() {
    let table = OlderTable::default();
    let sent = update(SESSION, vec![reuseport(1, &tcp("127.0.0.1", 80))]);
    let refused = table.replicate_listeners(sent).await;
    assert!(
        matches!(refused, Err(FabricError::Unsupported(_))),
        "{refused:?}"
    );
    assert_eq!(*table.0.lock().await, []);
}
