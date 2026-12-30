//! Canonical wire form of `fabric-schema` types, asserted on raw CBOR rather than by round-trip: a round-trip passes for any self-consistent encoding, including one no other implementation reads.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::{
    BorrowAllocation, BorrowDrainPlan, CapabilityToken, CoseSign1Envelope, CoseSignEnvelope, CoseSignatureEntry, HandleRecord,
    PeerAdvert, RevocationEntry,
};
use fabric_schema::guest_rpc::{
    GuestAgentReq, GuestAgentResp, GuestExecId, GuestFleetReq, compute_stream_resume_mac,
};
use fabric_schema::identity::{EntityId, FabricId, HostId, MachineOwnership, MemberId, PoolPath, PrincipalId};
use fabric_schema::lease::{
    Digest32, FencingToken, LeaseRecord, SecretHandlingPolicy, StackNodeSpec, TargetKind,
    VolumeRollbackPolicy,
};
use fabric_schema::ownership::{
    MachineAdminDelegation, MachineEnrolmentProof, MachineOwnershipCertificate,
    MachineBudget, MachinePools, MachineRevocation, PrincipalAuthority, PrincipalKeyset,
};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, BootPayloadSpec, LivenessAndIdleSource, MediaType,
    RuntimeCapabilities, RuntimeId,
};
use minicbor::data::Type;
use minicbor::{Decode, Decoder, Encode};

const BAG_KEY: &str = "ext.example/key";
const BAG_VALUE: [u8; 3] = [0xde, 0xad, 0xbf];

fn cbor<T: Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).expect("encode")
}

fn bstr(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    minicbor::Encoder::new(&mut out).bytes(bytes).expect("bstr");
    out
}

fn tstr(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    minicbor::Encoder::new(&mut out).str(text).expect("tstr");
    out
}

/// Integer keys of a CBOR map in wire order, with the raw bytes of each value.
fn map_entries(bytes: &[u8]) -> Vec<(i64, Vec<u8>)> {
    let mut d = Decoder::new(bytes);
    let len = d.map().expect("map").expect("definite length");
    let entries = (0..len)
        .map(|_| {
            let key = d.i64().expect("integer key");
            let start = d.position();
            d.skip().expect("value");
            (key, bytes[start..d.position()].to_vec())
        })
        .collect();
    assert_eq!(d.position(), bytes.len(), "trailing bytes after the map");
    entries
}

fn map_keys(bytes: &[u8]) -> Vec<i64> {
    map_entries(bytes).into_iter().map(|(key, _)| key).collect()
}

fn value_at(bytes: &[u8], key: i64) -> Vec<u8> {
    map_entries(bytes)
        .into_iter()
        .find_map(|(k, v)| (k == key).then_some(v))
        .expect("key present")
}

fn bag() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([(BAG_KEY.to_string(), BAG_VALUE.to_vec())])
}

/// `{ BAG_KEY: h'deadbf' }`, built without the types under test.
fn canonical_bag() -> Vec<u8> {
    let mut out = vec![0xa1];
    out.extend(tstr(BAG_KEY));
    out.extend(bstr(&BAG_VALUE));
    out
}

fn boot_payload() -> BootPayloadSpec {
    BootPayloadSpec {
        payload_kind: "linux".into(),
        kernel_digest: [1; 32],
        initrd_digest: Some([2; 32]),
        cmdline: vec!["console=ttyS0".into()],
        extra: bag(),
    }
}

fn artifact_root() -> ArtifactRoot {
    ArtifactRoot {
        root_hash: [3; 32],
        media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
        size_bytes: 1,
        manifest_cbor: vec![],
        boot_payload: None,
        extra: bag(),
    }
}

fn token() -> CapabilityToken {
    CapabilityToken {
        token_id: [4; 16],
        issuer_id: HostId([5; 32]),
        subject_id: HostId([6; 32]),
        capabilities: vec!["cas.read".into()],
        issued_at_ms: 1,
        not_before_ms: 1,
        expires_at_ms: 2,
        hop_count: 0,
        max_hops: 1,
        audience: "fabric/lease-fs".into(),
        residency_allow: vec![],
        parent_token_digest: Some(Digest32([7; 32])),
        charging_chain: vec![HostId([5; 32])],
        memoize_scope: Some("hermetic".into()),
        nonce: [8; 16],
        extra: bag(),
    }
}

#[test]
fn identifiers_are_bare_scalars() {
    assert_eq!(cbor(&FabricId([1; 5])), bstr(&[1; 5]));
    assert_eq!(cbor(&HostId([2; 32])), bstr(&[2; 32]));
    assert_eq!(cbor(&EntityId([3; 32])), bstr(&[3; 32]));
    assert_eq!(cbor(&MemberId([4; 32])), bstr(&[4; 32]));
    assert_eq!(cbor(&Digest32([5; 32])), bstr(&[5; 32]));
    let runtime_id = RuntimeId::new(RuntimeId::CORE_VMM).expect("runtime id");
    assert_eq!(cbor(&runtime_id), tstr(RuntimeId::CORE_VMM));
    let media_type = MediaType(MediaType::RAW_CAS_DIR.into());
    assert_eq!(cbor(&media_type), tstr(MediaType::RAW_CAS_DIR));
}

#[test]
fn extension_bags_hold_byte_strings() {
    let lease = LeaseRecord {
        lease_id: [1; 16],
        target_kind: TargetKind::Volume,
        owner_host_id: HostId([2; 32]),
        membership_epoch: 1,
        lease_ttl_ms: 1,
        fencing_token: FencingToken::new(1, 1),
        issued_at_boot: BootTime::from_millis(1),
        deadline_boot: BootTime::from_millis(2),
        local_epoch_e_expiry_ms: 2,
        extra: bag(),
    };
    let node = StackNodeSpec {
        node_id: "db".into(),
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).expect("runtime id"),
        artifact_root: artifact_root(),
        replicas: 1,
        volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
        secret_policy: SecretHandlingPolicy::ForkStrip,
        extra: bag(),
    };
    let caps = RuntimeCapabilities {
        runtime_id: RuntimeId::new(RuntimeId::CORE_VMM).expect("runtime id"),
        supported_media_types: vec![],
        state_presenters: vec![],
        liveness_and_idle_source: LivenessAndIdleSource::RuntimeReported,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        max_concurrent_claims: 1,
        extra: bag(),
    };
    for (name, encoded, key) in [
        ("LeaseRecord", cbor(&lease), 10),
        ("StackNodeSpec", cbor(&node), 7),
        ("BootPayloadSpec", cbor(&boot_payload()), 5),
        ("ArtifactRoot", cbor(&artifact_root()), 6),
        ("RuntimeCapabilities", cbor(&caps), 7),
        ("CapabilityToken", cbor(&token()), 16),
    ] {
        assert_eq!(value_at(&encoded, key), canonical_bag(), "{name}.extra");
    }

    let decoded: CapabilityToken = minicbor::decode(&cbor(&token())).expect("decode");
    assert_eq!(decoded, token());
}

#[test]
fn unprotected_headers_hold_byte_strings() {
    let unprotected = BTreeMap::from([(-70_001_i64, BAG_VALUE.to_vec())]);
    let mut expected = vec![0xa1];
    expected.extend(cbor(&-70_001_i64));
    expected.extend(bstr(&BAG_VALUE));

    let entry = CoseSignatureEntry {
        protected_bytes: vec![],
        unprotected: unprotected.clone(),
        signature: vec![],
    };
    let sign1 = CoseSign1Envelope {
        protected_bytes: vec![],
        unprotected: unprotected.clone(),
        payload: vec![],
        signature: vec![],
    };
    let sign = CoseSignEnvelope {
        protected_bytes: vec![],
        unprotected,
        payload: vec![],
        signatures: vec![],
    };
    for (name, encoded) in [
        ("CoseSignatureEntry", cbor(&entry)),
        ("CoseSign1Envelope", cbor(&sign1)),
        ("CoseSignEnvelope", cbor(&sign)),
    ] {
        let mut d = Decoder::new(&encoded);
        d.array().expect("array");
        d.skip().expect("protected");
        let start = d.position();
        d.skip().expect("unprotected");
        assert_eq!(encoded[start..d.position()], expected, "{name}");
    }
}

#[test]
fn initrd_digest_is_a_byte_string() {
    assert_eq!(value_at(&cbor(&boot_payload()), 3), bstr(&[2; 32]));
    let without = BootPayloadSpec {
        initrd_digest: None,
        ..boot_payload()
    };
    let decoded: BootPayloadSpec = minicbor::decode(&cbor(&without)).expect("decode");
    assert_eq!(decoded, without);
}

#[test]
fn cose_sign1_uses_the_canonical_key_map() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let kid = HostId(key.verifying_key().to_bytes());
    let envelope = CoseSign1Envelope::sign_ed25519(&key, kid, Some("application/x"), vec![1], b"")
        .expect("sign");
    // RFC 9052 Section 3.1: `crit` (label 2) holds at least one label when present, so a header with no critical label omits it.
    assert_eq!(map_keys(&envelope.protected_bytes), [1, 3, 4]);
    assert_eq!(value_at(&envelope.protected_bytes, 1), cbor(&-8_i64));
    assert_eq!(value_at(&envelope.protected_bytes, 4), bstr(&kid.0));
    envelope
        .verify_ed25519(&key.verifying_key(), b"")
        .expect("verify");

    assert_eq!(map_keys(&cbor(&token())), (1..=16).collect::<Vec<_>>());
    let advert = PeerAdvert {
        host_id: kid,
        epoch: 1,
        underlays: vec![],
        wg_vip: [1; 16],
        capabilities_digest: Digest32([2; 32]),
        published_at_ms: 1,
        ttl_ms: 1,
    };
    assert_eq!(map_keys(&cbor(&advert)), (1..=7).collect::<Vec<_>>());
    assert_eq!(value_at(&cbor(&advert), 1), bstr(&kid.0));
    let handle = HandleRecord {
        handle_id: [1; 16],
        target_kind: TargetKind::Volume,
        cas_root: Digest32([2; 32]),
        owner_host_id: kid,
        epoch: 1,
        expires_at_ms: 1,
    };
    assert_eq!(map_keys(&cbor(&handle)), (1..=6).collect::<Vec<_>>());
    assert_eq!(value_at(&cbor(&handle), 4), bstr(&kid.0));
    let revocation = RevocationEntry {
        token_id: [1; 16],
        revoked_by: kid,
        revoked_at_ms: 1,
        epoch: 1,
        reason: "rotated".into(),
    };
    assert_eq!(map_keys(&cbor(&revocation)), (1..=5).collect::<Vec<_>>());
    assert_eq!(value_at(&cbor(&revocation), 2), bstr(&kid.0));
}

#[test]
fn charging_chain_is_an_array_of_byte_strings() {
    let chain = value_at(&cbor(&token()), 13);
    let mut d = Decoder::new(&chain);
    assert_eq!(d.array().expect("array"), Some(1));
    assert_eq!(d.datatype().expect("type"), Type::Bytes);
}

#[test]
fn stream_resume_mac_uses_the_wire_mesh_domain() {
    let (key, stream_id, ack_seq) = ([1; 32], [2; 16], 0x0102_0304_u64);
    let mut input = b"wire-mesh/stream-resume/v1".to_vec();
    input.extend(stream_id);
    input.extend(ack_seq.to_le_bytes());
    assert_eq!(
        compute_stream_resume_mac(&key, &stream_id, ack_seq),
        *blake3::keyed_hash(&key, &input).as_bytes()
    );
}

#[test]
fn borrow_drain_plan_is_a_key_map_that_new_fields_extend() {
    let (drainer, lender) = (HostId([1; 32]), HostId([2; 32]));
    let plan = BorrowDrainPlan {
        draining_host: drainer,
        total_borrowed: 50,
        allocations: vec![BorrowAllocation {
            lender_host_id: lender,
            borrow_units: 50,
        }],
    };
    let bytes = cbor(&plan);
    assert_eq!(map_keys(&bytes), [1, 2, 3]);
    assert_eq!(value_at(&bytes, 1), bstr(&drainer.0));
    assert_eq!(value_at(&bytes, 2), cbor(&50_i64));

    let allocations = value_at(&bytes, 3);
    let mut d = Decoder::new(&allocations);
    assert_eq!(d.array().expect("array"), Some(1));
    let entry = &allocations[d.position()..];
    assert_eq!(map_keys(entry), [1, 2]);
    assert_eq!(value_at(entry, 1), bstr(&lender.0));
    assert_eq!(value_at(entry, 2), cbor(&50_i64));

    let decoded: BorrowDrainPlan = minicbor::decode(&bytes).expect("decode");
    assert_eq!(decoded, plan);
}

#[test]
fn machine_ownership_is_a_key_map_that_new_fields_extend() {
    let host = HostId([1; 32]);
    let ownership = MachineOwnership {
        host_id: host,
        owner_principal: PrincipalId("org/lab".into()),
        ownership_epoch: MachineOwnership::DAY0_EPOCH,
    };
    let bytes = cbor(&ownership);
    assert_eq!(map_keys(&bytes), [1, 2, 3]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), tstr("org/lab"));
    assert_eq!(value_at(&bytes, 3), cbor(&1_u64));

    // The same record from a later version, with a field that this one does not know.
    let mut later = Vec::new();
    minicbor::Encoder::new(&mut later).map(4).expect("map");
    later.extend_from_slice(&bytes[1..]);
    minicbor::Encoder::new(&mut later).u32(4).expect("key").bytes(b"certificate").expect("value");
    let decoded: MachineOwnership = minicbor::decode(&later).expect("decode");
    assert_eq!(decoded, ownership);
}

#[test]
fn machine_ownership_statements_are_key_maps() {
    let host = HostId([1; 32]);
    let owner = || PrincipalId("org/lab".into());

    let bytes = cbor(&MachineEnrolmentProof { host_id: host, owner_principal: owner(), challenge: [2; 32] });
    assert_eq!(map_keys(&bytes), [1, 2, 3]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), tstr("org/lab"));
    assert_eq!(value_at(&bytes, 3), bstr(&[2; 32]));

    let bytes = cbor(&MachineOwnershipCertificate {
        host_id: host,
        owner_principal: owner(),
        ownership_epoch: 7,
        follows: Digest32([3; 32]),
        signer_keyset_epoch: 8,
    });
    assert_eq!(map_keys(&bytes), [1, 2, 3, 4, 5]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), tstr("org/lab"));
    assert_eq!(value_at(&bytes, 3), cbor(&7_u64));
    assert_eq!(value_at(&bytes, 4), bstr(&[3; 32]));
    assert_eq!(value_at(&bytes, 5), cbor(&8_u64));

    let bytes = cbor(&MachineAdminDelegation {
        host_id: host,
        follows: Digest32([3; 32]),
        delegate: owner(),
        signer_keyset_epoch: 8,
        expires_at_ms: 9,
        further_hops: 2,
    });
    assert_eq!(map_keys(&bytes), [1, 2, 3, 4, 5, 6]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), bstr(&[3; 32]));
    assert_eq!(value_at(&bytes, 3), tstr("org/lab"));
    assert_eq!(value_at(&bytes, 4), cbor(&8_u64));
    assert_eq!(value_at(&bytes, 5), cbor(&9_u64));
    assert_eq!(value_at(&bytes, 6), cbor(&2_u32));

    let bytes = cbor(&MachineRevocation {
        host_id: host,
        follows: Digest32([3; 32]),
        signer_keyset_epoch: 8,
    });
    assert_eq!(map_keys(&bytes), [1, 2, 3]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), bstr(&[3; 32]));
    assert_eq!(value_at(&bytes, 3), cbor(&8_u64));

    let bytes = cbor(&MachinePools {
        host_id: host,
        follows: Digest32([3; 32]),
        revision: 4,
        pools: vec![PoolPath("pool/org".into())],
        signer_keyset_epoch: 8,
    });
    assert_eq!(map_keys(&bytes), [1, 2, 3, 4, 5]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), bstr(&[3; 32]));
    assert_eq!(value_at(&bytes, 3), cbor(&4_u64));
    assert_eq!(value_at(&bytes, 4), [vec![0x81], tstr("pool/org")].concat());
    assert_eq!(value_at(&bytes, 5), cbor(&8_u64));

    let budget = |cpu_millis| MachineBudget {
        host_id: host,
        follows: Digest32([3; 32]),
        revision: 4,
        cpu_millis,
        mem_bytes: Some(6),
        owner_preempt: true,
        signer_keyset_epoch: 8,
    };
    let bytes = cbor(&budget(Some(5)));
    assert_eq!(map_keys(&bytes), [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(value_at(&bytes, 1), bstr(&host.0));
    assert_eq!(value_at(&bytes, 2), bstr(&[3; 32]));
    assert_eq!(value_at(&bytes, 3), cbor(&4_u64));
    assert_eq!(value_at(&bytes, 4), cbor(&5_u64));
    assert_eq!(value_at(&bytes, 5), cbor(&6_u64));
    assert_eq!(value_at(&bytes, 6), cbor(&true));
    assert_eq!(value_at(&bytes, 7), cbor(&8_u64));
    // A dimension without a limit has no entry.
    assert_eq!(map_keys(&cbor(&budget(None))), [1, 2, 3, 5, 6, 7]);

    let bytes = cbor(&PrincipalKeyset {
        principal: owner(),
        keyset_epoch: 9,
        authority: PrincipalAuthority::User { device_keys: vec![host] },
    });
    assert_eq!(map_keys(&bytes), [1, 2, 3]);
    assert_eq!(value_at(&bytes, 1), tstr("org/lab"));
    assert_eq!(value_at(&bytes, 2), cbor(&9_u64));
    // `[0, { 1: [host] }]`
    let mut user = vec![0x82, 0x00, 0xa1, 0x01, 0x81];
    user.extend(bstr(&host.0));
    assert_eq!(value_at(&bytes, 3), user);

    let bytes = cbor(&PrincipalAuthority::Group { threshold: 1, members: vec![owner()] });
    // `[1, { 1: 1, 2: ["org/lab"] }]`
    let mut group = vec![0x82, 0x01, 0xa2, 0x01, 0x01, 0x02, 0x81];
    group.extend(tstr("org/lab"));
    assert_eq!(bytes, group);
}

#[test]
fn a_principal_has_one_accepted_spelling() {
    let check = |name: &str| PrincipalId(name.into()).validate();
    for name in ["alice", "org/dept/team", "alice@example.com", "ed25519:0a1b", "org-1/lab_2"] {
        assert_eq!(check(name), Ok(()), "{name}");
    }
    for name in ["", " alice", "alice ", "Alice", "al ice", "alice\n", "/alice", "alice/", "org//lab", "al\u{0456}ce"] {
        assert!(check(name).is_err(), "{name:?} is accepted");
    }
}

#[test]
fn a_machine_group_has_one_accepted_spelling_and_contains_the_groups_below_it() {
    let pool = |path: &str| PoolPath(path.into());
    for path in ["pool/org", "pool/org/lab/tier-1"] {
        assert_eq!(pool(path).validate(), Ok(()), "{path}");
    }
    for path in ["", "pool", "pool/", "org/lab", "pools/org", "pool//lab", "pool/org/", "pool/Org"] {
        assert!(pool(path).validate().is_err(), "{path:?} is accepted");
    }
    let lab = pool("pool/org/lab");
    for (path, contained) in [
        ("pool/org/lab", true),
        ("pool/org/lab/tier", true),
        ("pool/org", false),
        ("pool/org/lab2", false),
        ("pool/other/lab", false),
    ] {
        assert_eq!(lab.contains(&pool(path)), contained, "{path}");
    }
}

/// A guest agent from before `InRoot`, `InPidNamespace` and `JoinPidNamespace`, as far as this request goes.
#[derive(Debug, Decode)]
enum OlderAgentReq {
    #[n(10)]
    ExecProcess {
        #[n(0)]
        _argv: Vec<String>,
    },
}

/// It would skip a field and run the command in its own root.
#[test]
fn an_older_guest_agent_refuses_a_command_with_surroundings() {
    let command = GuestAgentReq::ExecProcess {
        argv: vec!["id".into()],
        cwd: None,
        env: Vec::new(),
        stdin: Vec::new(),
        exec_id: None,
        process: None,
    };
    let known = cbor(&command);
    assert!(minicbor::decode::<OlderAgentReq>(&known).is_ok());
    let rooted = GuestAgentReq::InRoot { root: "/srv/image".into(), request: Box::new(command) };
    let refused = minicbor::decode::<OlderAgentReq>(&cbor(&rooted)).unwrap_err();
    assert!(refused.is_unknown_variant(), "{refused}");

    let [mut expected, root] = [vec![0x82, 14, 0x82], tstr("/srv/image")];
    expected.extend([root, known].concat());
    assert_eq!(cbor(&rooted), expected);

    let contained = GuestAgentReq::InPidNamespace { request: Box::new(rooted.clone()) };
    let refused = minicbor::decode::<OlderAgentReq>(&cbor(&contained)).unwrap_err();
    assert!(refused.is_unknown_variant(), "{refused}");
    assert_eq!(cbor(&contained), [vec![0x82, 15, 0x81], expected.clone()].concat());

    let exec_id = GuestExecId([9; 16]);
    let joining = GuestAgentReq::JoinPidNamespace { exec_id, request: Box::new(rooted) };
    let refused = minicbor::decode::<OlderAgentReq>(&cbor(&joining)).unwrap_err();
    assert!(refused.is_unknown_variant(), "{refused}");
    assert_eq!(cbor(&joining), [vec![0x82, 16, 0x82], bstr(&exec_id.0), expected].concat());
}

/// An agent that does not know of the locks is not taken for one whose guest holds none.
#[test]
fn telemetry_of_an_older_agent_does_not_say_what_locks_its_guest_holds() {
    let older: [u8; 11] = [0x82, 5, 0x88, 1, 1, 0, 0, 0, 0, 0, 0];
    let GuestAgentResp::Telemetry { online_vcpus, posix_locks, .. } = minicbor::decode(&older).unwrap() else {
        panic!("not telemetry");
    };
    assert_eq!((online_vcpus, posix_locks), (1, None));
}

/// A guest agent without the barrier refuses to advance, so that its host does not take the root file system for a later one.
#[test]
fn a_snapshot_is_offered_in_requests_that_an_older_side_refuses() {
    let digest = Digest32([3; 32]);
    let advance = GuestAgentReq::AdvanceRootfs { epoch: 5, digest };
    let refused = minicbor::decode::<OlderAgentReq>(&cbor(&advance)).unwrap_err();
    assert!(refused.is_unknown_variant(), "{refused}");
    assert_eq!(cbor(&advance), [vec![0x82, 21, 0x82, 5], cbor(&digest)].concat());
    assert_eq!(cbor(&GuestAgentResp::RootfsAdvanced { epoch: 5 }), [0x82, 8, 0x81, 5]);
    assert_eq!(cbor(&GuestFleetReq::RootfsImage { epoch: 5 }), [0x82, 0x18, 27, 0x81, 5]);
}

/// A host that knows nothing of grants asks for the fabric alone, and an agent that does not either still joins that.
#[test]
fn the_granted_addresses_are_left_out_by_an_older_side() {
    #[derive(Debug, PartialEq, Encode, Decode)]
    enum Older {
        #[n(25)]
        JoinFabric {
            #[cbor(n(0), with = "minicbor::bytes")]
            address: [u8; 16],
            #[n(1)]
            mtu: u16,
        },
    }
    let older = Older::JoinFabric { address: [7; 16], mtu: 1380 };
    let request = |granted| GuestAgentReq::JoinFabric { address: [7; 16], mtu: 1380, granted };
    assert_eq!(minicbor::decode::<GuestAgentReq>(&cbor(&older)).unwrap(), request(vec![]));
    let granted = vec!["fd00:0:2::7".parse().unwrap()];
    let bytes = cbor(&request(granted.clone()));
    assert_eq!(minicbor::decode::<Older>(&bytes).unwrap(), older);
    assert_eq!(minicbor::decode::<GuestAgentReq>(&bytes).unwrap(), request(granted));
}
