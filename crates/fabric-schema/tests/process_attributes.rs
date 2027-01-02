//! Wire form and validation of the process state a guest command starts with.

use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit, SignalState};
use fabric_schema::guest_rpc::{GuestAgentReq, GuestExecId};
use fabric_schema::identity::{EntityId, FabricId};
use fabric_schema::SchemaError;
use minicbor::Decoder;
use minicbor::data::Type;

const RLIMIT_NOFILE: u32 = 7;

fn attributes() -> ProcessAttributes {
    ProcessAttributes {
        uid: 1000,
        gid: 1001,
        groups: vec![10, 20],
        umask: 0o027,
        signals: SignalState { blocked: 1 << 9, ignored: 1 << 12 },
        rlimits: vec![ResourceLimit { resource: RLIMIT_NOFILE, soft: 256, hard: 512 }],
        dropped_caps: DroppedCapabilities { bounding: 1 << 21, inheritable: 1 << 22, ambient: 1 << 23 },
    }
}

#[test]
fn attributes_are_a_map_with_the_keys_one_to_seven() {
    let encoded = minicbor::to_vec(attributes()).unwrap();
    let mut decoder = Decoder::new(&encoded);
    assert_eq!(decoder.map().unwrap(), Some(7));
    for key in 1..=7 {
        assert_eq!(decoder.u32().unwrap(), key);
        decoder.skip().unwrap();
    }
    assert_eq!(minicbor::decode::<ProcessAttributes>(&encoded).unwrap(), attributes());
}

#[test]
fn a_command_id_is_a_byte_string() {
    let encoded = minicbor::to_vec(GuestExecId([7; 16])).unwrap();
    let mut decoder = Decoder::new(&encoded);
    assert_eq!(decoder.datatype().unwrap(), Type::Bytes);
    assert_eq!(decoder.bytes().unwrap(), [7; 16]);
}

#[test]
fn requests_with_process_state_have_their_own_indices() {
    let exec = GuestAgentReq::ExecProcess {
        argv: vec!["id".into()],
        cwd: None,
        env: Vec::new(),
        stdin: Vec::new(),
        exec_id: Some(GuestExecId([1; 16])),
        process: Some(attributes()),
    };
    let shell = GuestAgentReq::ShellStartProcess {
        argv: vec!["sh".into()],
        cwd: Some("/".into()),
        tty: Some(true),
        rows: Some(24),
        cols: Some(80),
        env: vec![("K".into(), "V".into())],
        exec_id: None,
        process: None,
    };
    let signal = GuestAgentReq::Signal { exec_id: GuestExecId([1; 16]), signal: 15, all: true };
    for (index, request) in [(10, exec), (11, shell), (12, signal)] {
        let encoded = minicbor::to_vec(&request).unwrap();
        let mut decoder = Decoder::new(&encoded);
        decoder.array().unwrap();
        assert_eq!(decoder.u32().unwrap(), index);
        assert_eq!(minicbor::decode::<GuestAgentReq>(&encoded).unwrap(), request);
    }
}

#[test]
fn the_request_for_a_new_identity_has_its_own_index() {
    for workload_group in [None, Some(EntityId([3; 32]))] {
        let request = GuestAgentReq::RotateIdentity {
            fabric_id: FabricId([1; 5]),
            hw_pubkey: vec![2; 32],
            session_id: b"clone".to_vec(),
            workload_group,
        };
        let encoded = minicbor::to_vec(&request).unwrap();
        let mut decoder = Decoder::new(&encoded);
        decoder.array().unwrap();
        assert_eq!(decoder.u32().unwrap(), 22);
        assert_eq!(minicbor::decode::<GuestAgentReq>(&encoded).unwrap(), request);
    }
}

#[test]
fn values_linux_would_refuse_or_misread_are_invalid() {
    ProcessAttributes::default().validate().unwrap();
    attributes().validate().unwrap();
    let unlimited = ResourceLimit { resource: RLIMIT_NOFILE, soft: u64::MAX, hard: u64::MAX };
    ProcessAttributes { rlimits: vec![unlimited], ..attributes() }.validate().unwrap();

    let edits: [fn(&mut ProcessAttributes); 11] = [
        |a| a.uid = u32::MAX,
        |a| a.gid = u32::MAX,
        |a| a.groups.push(u32::MAX),
        |a| a.umask = 0o1000,
        |a| a.signals.blocked = 1 << (9 - 1),
        |a| a.signals.blocked = 1 << (19 - 1),
        |a| a.signals.ignored = 1 << (9 - 1),
        |a| a.signals.ignored = 1 << (19 - 1),
        |a| a.rlimits[0].resource = 16,
        |a| a.rlimits[0].soft = 513,
        |a| a.rlimits.push(a.rlimits[0]),
    ];
    for (index, edit) in edits.iter().enumerate() {
        let mut edited = attributes();
        edit(&mut edited);
        assert!(
            matches!(edited.validate(), Err(SchemaError::InvalidProcessAttributes(_))),
            "edit {index} passed: {edited:?}"
        );
    }
}
