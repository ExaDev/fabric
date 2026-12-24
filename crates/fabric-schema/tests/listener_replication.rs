//! Wire form of the listeners that hosts exchange, and the join of their replicas.

use fabric_schema::identity::{EntityId, HostId, MemberId};
use fabric_schema::route::{
    EndpointTuple, ListenerContractVersion, ListenerRecord, ListenerReplica, ListenerUpdate,
    LoopbackScope,
};
use minicbor::{Decoder, Encoder};

fn record(member: u8) -> ListenerRecord {
    ListenerRecord {
        entity_id: EntityId([!member; 32]),
        endpoint: EndpointTuple::Ip {
            ip: "127.0.0.1".parse().expect("address"),
            port: 8080,
            protocol: "tcp".into(),
            v6only: false,
        },
        member_id: MemberId([member; 32]),
        host_id: HostId([!member; 32]),
        seq: 1,
        so_reuseport: false,
        loopback_scope: LoopbackScope::MeshShared,
        listen_refcount: 1,
    }
}

fn update() -> ListenerUpdate {
    let unix = EndpointTuple::Unix { sun_path: "app.sock".into(), abstract_ns: true };
    ListenerUpdate {
        version: ListenerContractVersion::V1,
        session_id: [7; 16],
        listeners: vec![record(1), ListenerRecord { endpoint: unix, so_reuseport: true, ..record(2) }],
    }
}

/// `update()` as a peer that speaks `version` sends it, with a further field in each record when `extended` is set.
fn encoded_by_hand(version: u8, extended: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = Encoder::new(&mut out);
    let update = update();
    e.map(3).unwrap().u8(1).unwrap().u8(version).unwrap();
    e.u8(2).unwrap().bytes(&update.session_id).unwrap();
    e.u8(3).unwrap().array(2).unwrap();
    for listener in update.listeners {
        e.map(8 + u64::from(extended)).unwrap();
        e.u8(1).unwrap().bytes(&listener.entity_id.0).unwrap();
        e.u8(2).unwrap().array(2).unwrap();
        match listener.endpoint {
            EndpointTuple::Ip { port, protocol, v6only, .. } => {
                e.u8(0).unwrap().array(4).unwrap();
                e.array(2).unwrap().u8(0).unwrap().bytes(&[127, 0, 0, 1]).unwrap();
                e.u16(port).unwrap().str(&protocol).unwrap().bool(v6only).unwrap();
            }
            EndpointTuple::Unix { sun_path, abstract_ns } => {
                e.u8(1).unwrap().array(2).unwrap();
                e.str(&sun_path).unwrap().bool(abstract_ns).unwrap();
            }
        }
        e.u8(3).unwrap().bytes(&listener.member_id.0).unwrap();
        e.u8(4).unwrap().bytes(&listener.host_id.0).unwrap();
        e.u8(5).unwrap().u64(listener.seq).unwrap();
        e.u8(6).unwrap().bool(listener.so_reuseport).unwrap();
        e.u8(7).unwrap().u8(1).unwrap();
        e.u8(8).unwrap().u32(listener.listen_refcount).unwrap();
        if extended {
            e.u8(9).unwrap().bool(true).unwrap();
        }
    }
    out
}

/// A failure means that the contract changed: add a version, so that a peer of the old one refuses the update.
#[test]
fn version_1_has_exactly_these_fields() {
    assert_eq!(minicbor::to_vec(update()).expect("encode"), encoded_by_hand(1, false));
    let decoded: ListenerUpdate = minicbor::decode(&encoded_by_hand(1, false)).expect("decode");
    assert_eq!(decoded, update());
}

#[test]
fn an_update_of_another_version_is_refused() {
    for version in [0, 2] {
        for extended in [false, true] {
            let refused = minicbor::decode::<ListenerUpdate>(&encoded_by_hand(version, extended));
            assert!(refused.is_err(), "version {version}: {refused:?}");
        }
    }
    let whole = encoded_by_hand(1, false);
    let mut d = Decoder::new(&whole);
    d.map().and_then(|_| d.skip()).and_then(|()| d.skip()).expect("version entry");
    let unversioned = [&[0xa2], &whole[d.position()..]].concat();
    assert!(minicbor::decode::<ListenerUpdate>(&unversioned).is_err());
}

/// A field that somebody adds without a new version must not get lost on the way.
#[test]
fn a_field_that_version_1_does_not_have_is_refused() {
    let in_records = minicbor::decode::<ListenerUpdate>(&encoded_by_hand(1, true));
    assert!(in_records.is_err(), "{in_records:?}");

    let known = encoded_by_hand(1, false);
    let mut in_update = known.clone();
    assert_eq!(in_update[0], 0xa3, "a map of three fields");
    in_update[0] = 0xa4;
    in_update.extend([0x04, 0xf5]);
    let refused = minicbor::decode::<ListenerUpdate>(&in_update);
    assert!(refused.is_err(), "{refused:?}");

    // The AF_UNIX endpoint ends in its name and `abstract_ns`; a third element follows.
    let name = b"\x68app.sock\xf5";
    let at = known.windows(name.len()).position(|part| part == name).expect("name");
    assert_eq!(known[at - 1], 0x82, "an array of two elements");
    let mut in_endpoint = known;
    in_endpoint[at - 1] = 0x83;
    in_endpoint.insert(at + name.len(), 0xf5);
    let refused = minicbor::decode::<ListenerUpdate>(&in_endpoint);
    assert!(refused.is_err(), "{refused:?}");
}

#[test]
fn the_serde_form_refuses_another_version_and_unknown_fields() {
    let json = serde_json::to_value(update()).expect("encode");
    let decode = |json: serde_json::Value| serde_json::from_value::<ListenerUpdate>(json);
    assert_eq!(decode(json.clone()).expect("decode"), update());

    let mut newer = json.clone();
    newer["version"] = "V2".into();
    assert!(decode(newer).is_err());
    let mut extended = json;
    extended["listeners"][0]["so_reuseaddr"] = true.into();
    assert!(decode(extended).is_err());
}

#[test]
fn replicas_agree_whatever_the_order_and_number_of_updates() {
    // From the fourth on, each listener is described in more than one way under one `seq`.
    let updates = [
        record(1),
        record(2),
        ListenerRecord { seq: 2, listen_refcount: 2, ..record(2) },
        ListenerRecord { seq: 3, so_reuseport: true, ..record(2) },
        ListenerRecord { seq: 3, ..record(2) },
        ListenerRecord { seq: 3, ..record(2).withdrawn() },
        ListenerRecord { so_reuseport: true, ..record(3) },
        record(3),
    ];
    let mut expected = ListenerReplica::default();
    expected.join(updates.to_vec()).expect("join");
    let held: Vec<_> = expected.records().cloned().collect();
    assert_eq!(held.len(), 3);
    assert_eq!(held[..2], [updates[0].clone(), updates[5].clone()], "a withdrawal wins under one number");

    for start in 0..updates.len() {
        for backwards in [false, true] {
            let mut order = updates.to_vec();
            order.rotate_left(start);
            if backwards {
                order.reverse();
            }
            let mut replica = ListenerReplica::default();
            for update in order.iter().chain(&order) {
                replica.join(vec![update.clone()]).expect("join");
            }
            assert_eq!(replica, expected, "start {start}, backwards {backwards}");
        }
    }
}
