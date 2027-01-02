//! Which sessions a fleet takes, by the confidential posture in its signed invitation.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use fabric_node::roaming::{
    FleetInvite, FleetPolicy, JoinPolicy, RoamingPhase, RoamingSessionManager, RoamingSessionState,
    TeeEvidence, TetherAdmission, TetherKeys, TetherReceipt, TetherStart,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{AttestationProfile, ConfidentialPosture};
use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::confidential::{
    CollateralRecord, HardwareTeeQuote, OfflinePccsCrlCache, PCCS_COLLATERAL_AAD, PCCS_CRL_AAD,
    SignedCrlPayload, TeeFeatures, TeeKind,
};

const HOME: FabricId = FabricId([1; 5]);
const FLEET: FabricId = FabricId([2; 5]);
const SESSION: [u8; 16] = [7; 16];
const HERE: HostId = HostId([3; 32]);
const NONCE: [u8; 32] = [4; 32];
const HOME_KEY: [u8; 32] = [5; 32];
const FLEET_KEY: [u8; 32] = [6; 32];
const DEK: [u8; 32] = [8; 32];
const TTL_MS: u64 = 1_000;
const LEFT_AT: BootTime = BootTime::from_millis(10_000);
const WITHIN_TTL: BootTime = BootTime::from_millis(10_500);
const PAST_TTL: BootTime = BootTime::from_millis(12_000);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn signed(by: &SigningKey, payload: Vec<u8>, aad: &[u8]) -> CoseSign1Envelope {
    let signer = HostId(by.verifying_key().to_bytes());
    CoseSign1Envelope::sign_ed25519(by, signer, None, payload, aad).unwrap()
}

/// A maker of TEEs, and one TEE of it whose key software has in place of silicon.
struct Tee {
    kind: TeeKind,
    leaf: SigningKey,
    collateral: OfflinePccsCrlCache,
}

impl Tee {
    fn new(kind: TeeKind) -> Self {
        let (maker, leaf) = (key(40), key(41));
        let expires_at_boot = BootTime::from_millis(1_000_000);
        let mut collateral = OfflinePccsCrlCache::new(maker.verifying_key());
        let record = CollateralRecord {
            tee_kind: kind,
            cert_serial: "leaf".into(),
            vcek_or_cert_digest: Digest32([0; 32]),
            min_tcb_version: 1,
            verifying_key: leaf.verifying_key().to_bytes(),
            expires_at_boot,
        };
        let record = signed(&maker, minicbor::to_vec(&record).unwrap(), PCCS_COLLATERAL_AAD);
        collateral.insert_signed_collateral(record).unwrap();
        let crl = SignedCrlPayload {
            revoked_serials: BTreeSet::new(),
            issued_at_boot: BootTime::from_millis(0),
            expires_at_boot,
        };
        collateral
            .set_signed_crl(signed(&maker, minicbor::to_vec(&crl).unwrap(), PCCS_CRL_AAD))
            .unwrap();
        Self { kind, leaf, collateral }
    }

    fn quote(&self, nonce: [u8; 32]) -> CoseSign1Envelope {
        let measurement = Digest32([9; 32]);
        HardwareTeeQuote {
            tee_kind: self.kind,
            nonce,
            measurement,
            report_data: HardwareTeeQuote::compute_report_data(&nonce, &measurement, 1),
            tcb_version: 1,
            cert_serial: "leaf".into(),
            features: TeeFeatures {
                sev_secure_tsc: true,
                sev_pmc_virt: true,
                spdm_tdisp_session_id: Some(1),
                ..TeeFeatures::default()
            },
            issued_at_boot: BootTime::from_millis(0),
        }
        .sign_quote(&self.leaf, HostId(self.leaf.verifying_key().to_bytes()))
        .unwrap()
    }
}

/// A session that left its fleet, or that never could because it is in a confidential VM.
fn away(confidential: bool) -> RoamingSessionManager {
    let manager = RoamingSessionManager::default();
    let profile = if confidential {
        AttestationProfile::HardwareTeeQuote { tee_kind: "sev-snp".into() }
    } else {
        AttestationProfile::SignedArtifactOnly
    };
    let files = BTreeMap::from([("doc".to_string(), b"base".to_vec())]);
    manager
        .register_session(
            SESSION, b"hw", HOME, JoinPolicy::Manual, profile, false, true, false, &HOME_KEY, &DEK, files,
        )
        .unwrap();
    manager.set_offline_retention_ttl(SESSION, TTL_MS).unwrap();
    if !confidential {
        manager.untether(SESSION, LEFT_AT).unwrap();
    }
    manager
}

#[derive(Clone, Copy)]
struct Join<'a> {
    posture: ConfidentialPosture,
    start: TetherStart,
    quote: Option<(&'a Tee, &'a CoseSign1Envelope)>,
    owned: bool,
    at: BootTime,
}

impl Join<'_> {
    fn with<T>(&self, then: impl FnOnce(&TetherAdmission<'_>) -> T) -> T {
        let fleet = key(42);
        let policy = FleetPolicy { confidential: self.posture, signed_digest_only: false };
        let owned_hosts = if self.owned { BTreeSet::from([HERE]) } else { BTreeSet::new() };
        then(&TetherAdmission {
            session_id: SESSION,
            target_fabric_id: FLEET,
            explicit_user_approval: true,
            fleet_invite: &policy.invite(FLEET).sign(&fleet).unwrap(),
            fleet_verifying_key: &fleet.verifying_key(),
            host: HERE,
            owned_hosts: &owned_hosts,
            start: self.start,
            evidence: self.quote.map(|(tee, quote)| TeeEvidence {
                quote,
                nonce: &NONCE,
                collateral: &tee.collateral,
            }),
            now_boot: self.at,
        })
    }

    fn tether(&self, manager: &RoamingSessionManager) -> FabricResult<TetherReceipt> {
        let keys = TetherKeys { standalone_kek: &HOME_KEY, fleet_kek: &FLEET_KEY };
        self.with(|admission| manager.tether(admission, &keys))
    }
}

/// What a refusal could have changed.
fn state(manager: &RoamingSessionManager) -> impl PartialEq + std::fmt::Debug + use<> {
    let RoamingSessionState {
        phase, attestation_profile, active_wg_vip, dek_envelope, base_snapshot, local_overlay, fleet_updates, ..
    } = manager.get_session(SESSION).unwrap();
    (phase, attestation_profile, active_wg_vip, dek_envelope, base_snapshot, local_overlay, fleet_updates)
}

fn assert_refused(join: &Join<'_>, manager: &RoamingSessionManager) {
    let before = state(manager);
    assert!(matches!(join.with(|admission| manager.admit(admission)), Err(FabricError::Denied(_))));
    assert!(matches!(join.tether(manager), Err(FabricError::Denied(_))));
    assert_eq!(state(manager), before);
}

#[test]
fn each_posture_takes_the_sessions_that_it_is_for() {
    use ConfidentialPosture::{Opportunistic, Required, Standard};
    use TetherStart::{ColdBoot, Live};

    let tee = Tee::new(TeeKind::SevSnp);
    let quote = tee.quote(NONCE);
    // Whether the session was in a confidential VM, how it starts, whether it is in an attested one then, and whether the host is of its owner; then the postures that take it.
    let cases: [(bool, TetherStart, bool, bool, &[ConfidentialPosture]); 14] = [
        (false, Live, false, false, &[Standard]),
        (false, Live, false, true, &[Standard, Opportunistic]),
        (false, Live, true, false, &[]),
        (false, Live, true, true, &[]),
        (false, ColdBoot, false, false, &[Standard]),
        (false, ColdBoot, false, true, &[Standard, Opportunistic]),
        (false, ColdBoot, true, false, &[Standard, Opportunistic, Required]),
        (true, Live, false, false, &[]),
        (true, Live, false, true, &[]),
        (true, Live, true, false, &[Standard, Opportunistic, Required]),
        (true, ColdBoot, false, false, &[Standard]),
        (true, ColdBoot, false, true, &[Standard, Opportunistic]),
        (true, ColdBoot, true, false, &[Standard, Opportunistic, Required]),
        (true, ColdBoot, true, true, &[Standard, Opportunistic, Required]),
    ];
    for (was_confidential, start, attested, owned, takes) in cases {
        for posture in [Standard, Opportunistic, Required] {
            let manager = away(was_confidential);
            let join = Join {
                posture,
                start,
                quote: attested.then_some((&tee, &quote)),
                owned,
                at: WITHIN_TTL,
            };
            let case = format!("{posture:?}: {was_confidential} {start:?} {attested} {owned}");
            if !takes.contains(&posture) {
                assert_refused(&join, &manager);
                continue;
            }
            let receipt = join.tether(&manager).unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(receipt.phase, RoamingPhase::TetheredToFleet, "{case}");
            let now = manager.get_session(SESSION).unwrap().attestation_profile;
            assert_eq!(matches!(now, AttestationProfile::HardwareTeeQuote { .. }), attested, "{case}");
        }
    }
}

#[test]
fn a_session_past_its_ttl_enters_a_confidential_fleet_by_an_attested_cold_boot_on_the_merged_files() {
    let tee = Tee::new(TeeKind::SevSnp);
    let quote = tee.quote(NONCE);
    let manager = away(false);
    manager.record_offline_edit(SESSION, "doc", b"offline".to_vec()).unwrap();
    manager.record_offline_edit(SESSION, "only-here", b"new".to_vec()).unwrap();
    // The fleet did not change the file, so a merge with the base would take the offline one without a conflict. The base may be gone, so it does not.
    let live = Join {
        posture: ConfidentialPosture::Required,
        start: TetherStart::Live,
        quote: None,
        owned: true,
        at: PAST_TTL,
    };
    assert_refused(&live, &manager);
    assert_refused(&Join { start: TetherStart::ColdBoot, ..live }, &manager);

    let cold = Join { start: TetherStart::ColdBoot, quote: Some((&tee, &quote)), ..live };
    let report = cold.tether(&manager).unwrap().sync_report;
    assert!(report.used_two_way_post_ttl_fallback);
    assert_eq!(report.conflict_paths, ["doc"]);
    let session = manager.get_session(SESSION).unwrap();
    let file = |name: &str| session.local_overlay.get(name).map(Vec::as_slice);
    assert_eq!(file("doc"), Some(&b"offline"[..]));
    assert_eq!(file("doc.offline-conflict"), Some(&b"base"[..]));
    assert_eq!(file("only-here"), Some(&b"new"[..]));
    assert_eq!(*session.dek_envelope.open(&FLEET_KEY, SESSION).unwrap(), DEK);
    assert!(matches!(manager.untether(SESSION, PAST_TTL), Err(FabricError::Denied(_))));
}

#[test]
fn only_a_fresh_quote_of_a_confidential_vm_is_evidence() {
    let tee = Tee::new(TeeKind::SevSnp);
    let device = Tee::new(TeeKind::GpuSpdm);
    let of_other_maker = Tee { leaf: key(50), ..Tee::new(TeeKind::SevSnp) };
    let stale = tee.quote([0; 32]);
    let of_device = device.quote(NONCE);
    let forged = of_other_maker.quote(NONCE);
    for quote in [(&tee, &stale), (&device, &of_device), (&of_other_maker, &forged)] {
        for posture in [ConfidentialPosture::Required, ConfidentialPosture::Standard] {
            let manager = away(false);
            let start = TetherStart::ColdBoot;
            let join = Join { posture, start, quote: Some(quote), owned: true, at: WITHIN_TTL };
            let before = state(&manager);
            assert!(join.tether(&manager).is_err());
            assert_eq!(state(&manager), before);
        }
    }
}

#[test]
fn the_rules_are_those_that_the_fleet_signed() {
    let manager = away(false);
    let (fleet, other) = (key(42), key(43));
    let invite = FleetPolicy::default().invite(FLEET);
    let elsewhere = FleetInvite { fabric_id: HOME, ..invite };
    let owned_hosts = BTreeSet::new();
    for envelope in [invite.sign(&other).unwrap(), elsewhere.sign(&fleet).unwrap()] {
        let admission = TetherAdmission {
            session_id: SESSION,
            target_fabric_id: FLEET,
            explicit_user_approval: true,
            fleet_invite: &envelope,
            fleet_verifying_key: &fleet.verifying_key(),
            host: HERE,
            owned_hosts: &owned_hosts,
            start: TetherStart::Live,
            evidence: None,
            now_boot: WITHIN_TTL,
        };
        assert!(manager.admit(&admission).is_err());
    }
}

#[test]
fn a_fleet_of_signed_digests_takes_a_session_with_one_and_no_other() {
    for artifact_signed in [true, false] {
        let manager = RoamingSessionManager::default();
        let profile = AttestationProfile::SignedArtifactOnly;
        manager
            .register_session(
                SESSION, b"hw", HOME, JoinPolicy::Manual, profile, false, artifact_signed, false, &HOME_KEY,
                &DEK, BTreeMap::new(),
            )
            .unwrap();
        let fleet = key(42);
        let policy = FleetPolicy { signed_digest_only: true, ..FleetPolicy::default() };
        let admission = TetherAdmission {
            session_id: SESSION,
            target_fabric_id: FLEET,
            explicit_user_approval: true,
            fleet_invite: &policy.invite(FLEET).sign(&fleet).unwrap(),
            fleet_verifying_key: &fleet.verifying_key(),
            host: HERE,
            owned_hosts: &BTreeSet::new(),
            start: TetherStart::Live,
            evidence: None,
            now_boot: WITHIN_TTL,
        };
        assert_eq!(manager.admit(&admission).is_ok(), artifact_signed);
    }
}

#[test]
fn a_refused_session_keeps_its_files_though_those_on_the_disk_changed() {
    let manager = away(false);
    let disk = tempfile::tempdir().unwrap();
    std::fs::write(disk.path().join("doc"), b"from disk").unwrap();
    let before = state(&manager);
    let refused = Join {
        posture: ConfidentialPosture::Required,
        start: TetherStart::Live,
        quote: None,
        owned: true,
        at: WITHIN_TTL,
    };
    let keys = TetherKeys { standalone_kek: &HOME_KEY, fleet_kek: &FLEET_KEY };
    assert!(refused.with(|admission| manager.tether_from_disk(disk.path(), admission, &keys)).is_err());
    assert_eq!(state(&manager), before);

    // The same with a key that does not open the key of the session.
    let admitted = Join { posture: ConfidentialPosture::Standard, ..refused };
    let wrong = TetherKeys { standalone_kek: &FLEET_KEY, ..keys };
    assert!(admitted.with(|admission| manager.tether_from_disk(disk.path(), admission, &wrong)).is_err());
    assert_eq!(state(&manager), before);

    admitted.with(|admission| manager.tether_from_disk(disk.path(), admission, &keys)).unwrap();
    let files = manager.get_session(SESSION).unwrap().local_overlay;
    assert_eq!(files["doc"], b"from disk");
}
