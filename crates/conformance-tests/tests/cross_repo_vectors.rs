#![forbid(unsafe_code)]
//! The envelopes and the resume code that this workspace and the pinned wire-mesh exchange are the same bytes and get the same verdict on both sides. The vectors of each side are read from the revision that `Cargo.lock` pins, so a new pin is tested against its own vectors.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use conformance_tests::{CoseEnvelopeVectors, conformance_dir, decode_32, decode_hex_vec};
use ed25519_dalek::VerifyingKey;
use fabric_schema::cose::{
    CapabilityVerifier as FabricVerifier, CoseAlgorithm, CoseProtectedHeader, CoseSign1Envelope,
    HandleRecord, PeerAdvert, RevocationEntry, VerificationContext,
};
use fabric_schema::guest_rpc::compute_stream_resume_mac;
use fabric_schema::identity::HostId;
use minicbor::{Decode, Encode};
use wire_mesh_kernel::cose::{
    CapabilityVerifier as MeshVerifier, CoseSign1, NodeId, PublicKey, VerificationParams,
};
use wire_mesh_kernel::frame::FramePayload;
use wire_mesh_kernel::state::compute_resume_mac;

/// What wire-mesh binds its vectors to as external data.
const MESH_AAD: &[u8] = b"wm-v1";

/// The vectors that the pinned wire-mesh publishes. Cargo checks a Git dependency out whole, so they are beside its crates.
fn mesh_vectors() -> serde_json::Value {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--locked", "--offline"])
        // Cargo downloads only what its own platform needs, and metadata of every platform asks for the rest.
        .args(["--filter-platform", &host()])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manifest = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|package| package["name"] == "wire-mesh-kernel")
        .and_then(|package| package["manifest_path"].as_str())
        .map(PathBuf::from)
        .unwrap();
    let vectors = manifest
        .ancestors()
        .map(|dir| dir.join("conformance").join("kernel-vectors.json"))
        .find(|vectors| vectors.is_file())
        .unwrap_or_else(|| panic!("no kernel-vectors.json above {}", manifest.display()));
    serde_json::from_slice(&fs::read(vectors).unwrap()).unwrap()
}

/// The platform of this build, as Cargo names it.
fn host() -> String {
    let output = Command::new("rustc").arg("-vV").output().unwrap();
    let version = String::from_utf8(output.stdout).unwrap();
    version.lines().find_map(|line| line.strip_prefix("host: ")).unwrap().to_owned()
}

fn hex(vectors: &serde_json::Value, name: &str) -> Vec<u8> {
    decode_hex_vec(vectors[name].as_str().unwrap_or_else(|| panic!("no vector {name}")))
}

fn fabric_vectors() -> CoseEnvelopeVectors {
    let text = fs::read(conformance_dir().join("cose_envelopes.json")).unwrap();
    serde_json::from_slice(&text).unwrap()
}

/// Read `bytes` as a `T`, which has to write the same ones.
fn same_bytes<T>(what: &str, bytes: &[u8]) -> T
where
    T: Encode<()> + for<'b> Decode<'b, ()>,
{
    let value: T = minicbor::decode(bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(minicbor::to_vec(&value).unwrap(), bytes, "{what}");
    value
}

/// What the presenter of a chain is checked against.
#[derive(Clone)]
struct Check {
    chain: Vec<Vec<u8>>,
    trusted: BTreeMap<[u8; 32], VerifyingKey>,
    now_ms: u64,
    audience: &'static str,
    presenter: [u8; 32],
    region: &'static str,
    revoked: BTreeSet<[u8; 16]>,
    aad: &'static [u8],
}

/// The obligation that the refusal names, or the text of an error that names none.
fn obligation(refusal: &str) -> String {
    let after = refusal.to_lowercase();
    let after = after.split("obligation").nth(1).unwrap_or(refusal);
    let digits: String =
        after.chars().skip_while(|c| !c.is_ascii_digit()).take_while(char::is_ascii_digit).collect();
    if digits.is_empty() { refusal.to_owned() } else { digits }
}

impl Check {
    /// The charging chain of the last token when this workspace admits it.
    fn by_fabric(&self) -> Result<Vec<[u8; 32]>, String> {
        let chain: Vec<CoseSign1Envelope> =
            self.chain.iter().map(|raw| minicbor::decode(raw).unwrap()).collect();
        let trusted = self.trusted.iter().map(|(id, key)| (HostId(*id), *key)).collect();
        FabricVerifier::new()
            .verify_chain(
                &chain.iter().collect::<Vec<_>>(),
                &VerificationContext {
                    now_ms: self.now_ms,
                    max_clock_skew_ms: 0,
                    expected_audience: self.audience,
                    presenter_id: HostId(self.presenter),
                    target_region: Some(self.region),
                    trusted_keys: &trusted,
                    revoked_token_ids: &self.revoked,
                    external_aad: self.aad,
                },
            )
            .map(|token| token.charging_chain.iter().map(|host| host.0).collect())
            .map_err(|e| e.to_string())
    }

    /// The same of the kernel of wire-mesh.
    fn by_mesh(&self) -> Result<Vec<[u8; 32]>, String> {
        let chain: Vec<CoseSign1> =
            self.chain.iter().map(|raw| minicbor::decode(raw).unwrap()).collect();
        let trusted = self.trusted.iter().map(|(id, key)| (*id, PublicKey::from(*key))).collect();
        MeshVerifier::new()
            .verify_chain(
                &chain.iter().collect::<Vec<_>>(),
                &VerificationParams {
                    now_ms: self.now_ms,
                    max_clock_skew_ms: 0,
                    expected_audience: self.audience,
                    presenter_id: self.presenter,
                    target_region: Some(self.region),
                    trusted_keys: &trusted,
                    revoked_ids: &self.revoked,
                    external_aad: self.aad,
                },
            )
            .map(|token| token.charging_chain.iter().map(|NodeId(host)| *host).collect())
            .map_err(|e| e.to_string())
    }

    /// Require both to admit the chain and to charge the same hosts, and to refuse it for the same obligation once anything about it is changed.
    fn same_verdicts(&self, charged: &[[u8; 32]], ids: &[[u8; 16]], expires_at_ms: u64) {
        assert_eq!(self.by_fabric().as_deref(), Ok(charged));
        assert_eq!(self.by_mesh().as_deref(), Ok(charged));

        let mut altered = vec![
            ("audience", "6", Self { audience: "fabric/another", ..self.clone() }),
            ("presenter", "6", Self { presenter: [0xee; 32], ..self.clone() }),
            ("region", "6", Self { region: "us-nyc", ..self.clone() }),
            ("time before", "2", Self { now_ms: 0, ..self.clone() }),
            ("time after", "2", Self { now_ms: expires_at_ms, ..self.clone() }),
            ("trust", "3", Self { trusted: BTreeMap::new(), ..self.clone() }),
        ];
        for id in ids {
            altered.push(("revocation", "4", Self { revoked: [*id].into(), ..self.clone() }));
        }
        if self.chain.len() > 1 {
            let without_root = Self { chain: self.chain[1..].to_vec(), ..self.clone() };
            altered.push(("root", "7", without_root));
            let mut reversed = self.clone();
            reversed.chain.reverse();
            altered.push(("order", "7", reversed));
        }
        for (what, expected, check) in altered {
            for refusal in [check.by_fabric(), check.by_mesh()] {
                let refusal = refusal.expect_err(what);
                assert_eq!(obligation(&refusal), expected, "{what}: {refusal}");
            }
        }

        // A signature refusal is worded by each side, so here only the refusal is common.
        let other_domain = Self { aad: b"another domain", ..self.clone() };
        let mut forged = self.clone();
        let last = forged.chain.last_mut().unwrap();
        *last.last_mut().unwrap() ^= 1;
        for check in [other_domain, forged] {
            check.by_fabric().unwrap_err();
            check.by_mesh().unwrap_err();
        }
    }
}

#[test]
fn both_sides_give_the_delegated_token_of_fabric_the_same_verdicts() {
    let vectors = fabric_vectors();
    let [root, mid, leaf] =
        [&vectors.root_host_hex, &vectors.mid_host_hex, &vectors.leaf_host_hex].map(|id| decode_32(id));
    let key = |raw: &str| VerifyingKey::from_bytes(&decode_32(raw)).unwrap();
    let chain: Vec<Vec<u8>> = [&vectors.root_cap_cose1_cbor_hex, &vectors.child_cap_cose1_cbor_hex]
        .map(|raw| decode_hex_vec(raw))
        .into();
    let tokens: Vec<fabric_schema::cose::CapabilityToken> = chain
        .iter()
        .map(|raw| {
            let envelope: CoseSign1 = same_bytes("a capability of fabric", raw);
            let _: wire_mesh_kernel::cose::CapabilityToken =
                same_bytes("the token of fabric", &envelope.payload);
            minicbor::decode(&envelope.payload).unwrap()
        })
        .collect();
    let check = Check {
        chain,
        trusted: BTreeMap::from([
            (root, key(&vectors.root_verifying_key_hex)),
            (mid, key(&vectors.mid_verifying_key_hex)),
        ]),
        now_ms: 10_000,
        audience: "fabric/lease-fs",
        presenter: leaf,
        region: "uk-lon",
        revoked: BTreeSet::new(),
        aad: b"fabric-track0",
    };
    let ids: Vec<[u8; 16]> = tokens.iter().map(|token| token.token_id).collect();
    check.same_verdicts(&[root, mid], &ids, tokens[0].expires_at_ms);
}

#[test]
fn both_sides_give_the_token_of_wire_mesh_the_same_verdicts() {
    let vectors = mesh_vectors();
    let raw = hex(&vectors, "capability_cose1_cbor_hex");
    let envelope: CoseSign1Envelope = same_bytes("the capability of wire-mesh", &raw);
    let _: CoseProtectedHeader = same_bytes("its header", &envelope.protected_bytes);
    let token: fabric_schema::cose::CapabilityToken = same_bytes("its token", &envelope.payload);
    let issuer = token.issuer_id.0;
    let key: [u8; 32] = hex(&vectors, "issuer_verifying_key_hex").try_into().unwrap();
    let check = Check {
        chain: vec![raw],
        trusted: BTreeMap::from([(issuer, VerifyingKey::from_bytes(&key).unwrap())]),
        now_ms: token.not_before_ms,
        audience: "fabric/l3-tunnel",
        presenter: token.subject_id.0,
        region: "uk-lon",
        revoked: BTreeSet::new(),
        aad: MESH_AAD,
    };
    check.same_verdicts(&[issuer], &[token.token_id], token.expires_at_ms);
}

/// Fabric has no ES256 verifier, so it has to refuse the token of wire-mesh that is signed with one, not to read it as Ed25519.
#[test]
fn a_token_signed_with_es256_is_read_and_refused() {
    let vectors = mesh_vectors();
    let envelope: CoseSign1Envelope =
        same_bytes("the ES256 capability", &hex(&vectors, "capability_es256_cose1_cbor_hex"));
    let header: CoseProtectedHeader = same_bytes("its header", &envelope.protected_bytes);
    assert_eq!(header.alg, CoseAlgorithm::Es256);
    let key: [u8; 32] = hex(&vectors, "issuer_verifying_key_hex").try_into().unwrap();
    let refusal = envelope
        .verify_ed25519(&VerifyingKey::from_bytes(&key).unwrap(), MESH_AAD)
        .unwrap_err();
    // A signature that does not match is refused for the same obligation, so the reason has to name the algorithm.
    assert!(refusal.to_string().contains("expected EdDSA (-8), found Es256"), "{refusal}");
}

#[test]
fn both_sides_read_and_write_the_other_envelopes_alike() {
    let mesh = mesh_vectors();
    let _: PeerAdvert = same_bytes("advert", &hex(&mesh, "peer_advert_cbor_hex"));
    let _: RevocationEntry = same_bytes("revocation", &hex(&mesh, "revocation_cbor_hex"));
    let _: HandleRecord = same_bytes("handle", &hex(&mesh, "handle_record_cbor_hex"));

    let fabric = fabric_vectors();
    let _: wire_mesh_kernel::cose::PeerAdvert =
        same_bytes("advert", &decode_hex_vec(&fabric.peer_advert_cbor_hex));
    let _: wire_mesh_kernel::cose::RevocationEntry =
        same_bytes("revocation", &decode_hex_vec(&fabric.revocation_cbor_hex));
    let _: wire_mesh_kernel::cose::HandleRecord =
        same_bytes("handle", &decode_hex_vec(&fabric.handle_record_cbor_hex));
}

#[test]
fn both_sides_compute_the_code_of_the_golden_resume_frame() {
    let vectors = mesh_vectors();
    let key: [u8; 32] = hex(&vectors, "stream_resume_key_hex").try_into().unwrap();
    let resumes: Vec<([u8; 16], [u8; 32], u64)> = vectors["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|frame| FramePayload::decode_frame(&hex(frame, "frame_hex")).unwrap().0)
        .filter_map(|frame| match frame {
            FramePayload::StreamResume { stream_id, resume_mac, ack_seq } => {
                Some((stream_id, resume_mac, ack_seq))
            }
            _ => None,
        })
        .collect();
    let [(stream_id, resume_mac, ack_seq)] = resumes[..] else {
        panic!("not one STREAM_RESUME frame: {resumes:?}");
    };
    assert_eq!(compute_stream_resume_mac(&key, &stream_id, ack_seq), resume_mac);
    assert_eq!(compute_resume_mac(&key, &stream_id, ack_seq), resume_mac);

    // The number is more than one byte long, so its byte order counts.
    let ack_seq = 0x0102_0304_0506_0708;
    let code = compute_stream_resume_mac(&key, &stream_id, ack_seq);
    assert_eq!(code, compute_resume_mac(&key, &stream_id, ack_seq));
    for other in [
        compute_resume_mac(&[0; 32], &stream_id, ack_seq),
        compute_resume_mac(&key, &[0; 16], ack_seq),
        compute_resume_mac(&key, &stream_id, ack_seq + 1),
    ] {
        assert_ne!(code, other);
    }
}
