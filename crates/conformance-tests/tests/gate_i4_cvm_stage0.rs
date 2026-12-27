//! Gate `I4`: how a confidential VM goes on after a snapshot, on the machine that it ran on and on another one.
//!
//! Software plays the firmware of the TEE. Its quotes are real `COSE_Sign1` envelopes that go through the check of `fabric-vmm`.

use ed25519_dalek::SigningKey;
use fabric_guest_init::cvm_restore::{
    AttestedTee, CheckpointKey, ColdBootReason, CvmPlatform, CvmRestoreSite, CvmRestoreSupport,
    CvmRestored, ImportFirmware, NtsTier,
};
use fabric_guest_init::{GuestInitError, GuestLifecycleMachine, GuestPowerState};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::MeteringSource;
use fabric_vmm::confidential::{HardwareTeeQuote, TeeFeatures, TeeKind};

const KEY: [u8; 32] = [0x5a; 32];

const FULL_SUPPORT: CvmRestoreSupport = CvmRestoreSupport {
    zeroization_verified: true,
    silicon_reseed_verified: true,
    import_firmware: Some(ImportFirmware::Svsm),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Attest,
    ReleaseKey,
    Import(ImportFirmware),
}

struct Firmware {
    support: CvmRestoreSupport,
    kind: TeeKind,
    features: TeeFeatures,
    /// The attestations that come after this many answer an old challenge.
    fresh_quotes: usize,
    import_works: bool,
    calls: Vec<Call>,
}

impl Firmware {
    fn new(support: CvmRestoreSupport) -> Self {
        Self {
            support,
            kind: TeeKind::SevSnp,
            features: TeeFeatures { sev_secure_tsc: true, sev_pmc_virt: true, ..TeeFeatures::default() },
            fresh_quotes: usize::MAX,
            import_works: true,
            calls: Vec::new(),
        }
    }
}

fn verified_quote(kind: TeeKind, features: TeeFeatures, answers: [u8; 32], challenge: [u8; 32]) -> Result<HardwareTeeQuote, String> {
    let leaf = SigningKey::from_bytes(&[1; 32]);
    let measurement = Digest32([2; 32]);
    let quote = HardwareTeeQuote {
        tee_kind: kind,
        nonce: answers,
        measurement,
        report_data: HardwareTeeQuote::compute_report_data(&answers, &measurement, 1),
        tcb_version: 1,
        cert_serial: "leaf".into(),
        features,
        issued_at_boot: BootTime::from_millis(0),
    };
    let envelope = quote.sign_quote(&leaf, HostId(leaf.verifying_key().to_bytes())).unwrap();
    HardwareTeeQuote::verify_quote(&envelope, &leaf.verifying_key(), &challenge).map_err(|e| e.to_string())
}

impl CvmPlatform for Firmware {
    fn support(&self) -> CvmRestoreSupport {
        self.support
    }

    fn attest(&mut self) -> Result<AttestedTee, GuestInitError> {
        let earlier = self.calls.iter().filter(|call| **call == Call::Attest).count();
        self.calls.push(Call::Attest);
        let challenge = [u8::try_from(earlier).unwrap() + 1; 32];
        let answers = if earlier < self.fresh_quotes { challenge } else { [0; 32] };
        let quote = verified_quote(self.kind, self.features.clone(), answers, challenge)
            .map_err(GuestInitError::NotAttested)?;
        Ok(AttestedTee { trusted_clock: quote.attests_clock() })
    }

    fn release_checkpoint_key(&mut self, _tee: &AttestedTee) -> Result<CheckpointKey, GuestInitError> {
        self.calls.push(Call::ReleaseKey);
        Ok(CheckpointKey::new(KEY))
    }

    fn import_private_memory(&mut self, firmware: ImportFirmware, key: CheckpointKey) -> Result<(), GuestInitError> {
        self.calls.push(Call::Import(firmware));
        assert_eq!(key.as_bytes(), &KEY);
        if self.import_works { Ok(()) } else { Err(GuestInitError::MemoryNotImported("bad tag".into())) }
    }
}

fn quiesced() -> GuestLifecycleMachine {
    let mut guest = GuestLifecycleMachine::new(true);
    assert!(guest.prepare_snapshot().unwrap().keys_zeroized);
    guest
}

fn stages(steps: &[&str]) -> Vec<char> {
    steps.iter().filter_map(|step| step.strip_prefix("stage")?.chars().next()).collect()
}

#[test]
fn a_target_is_attested_before_it_gets_the_key_and_the_memory_and_again_before_it_gets_secrets() {
    let mut guest = quiesced();
    let mut firmware = Firmware::new(FULL_SUPPORT);
    let CvmRestored::Running { steps, nts } =
        guest.restore_cvm(CvmRestoreSite::Target, &mut firmware).unwrap()
    else {
        panic!("it has everything that a restore needs");
    };
    assert_eq!(
        firmware.calls,
        [Call::Attest, Call::ReleaseKey, Call::Import(ImportFirmware::Svsm), Call::Attest]
    );
    assert_eq!(stages(&steps), ['0', '0', '0', '1', '2']);
    assert_eq!(nts, NtsTier::BoundedByTeeClock);
    assert_eq!(guest.state, GuestPowerState::Running);
    assert!(guest.keys_present && guest.wg_up);
}

#[test]
fn the_source_goes_on_in_place_without_a_key_of_the_checkpoint() {
    // It imports nothing, so a machine without the firmware does as well.
    let mut firmware = Firmware::new(CvmRestoreSupport { import_firmware: None, ..FULL_SUPPORT });
    let mut guest = quiesced();
    let CvmRestored::Running { steps, .. } =
        guest.restore_cvm(CvmRestoreSite::SourceInPlace, &mut firmware).unwrap()
    else {
        panic!("its memory never left it");
    };
    assert_eq!(firmware.calls, [Call::Attest]);
    assert_eq!(stages(&steps), ['1', '2']);
}

#[test]
fn a_checkpoint_that_may_not_be_imported_is_given_up_for_an_attested_cold_boot() {
    let cases = [
        (CvmRestoreSupport { zeroization_verified: false, ..FULL_SUPPORT }, ColdBootReason::ZeroizationNotVerified),
        (CvmRestoreSupport { silicon_reseed_verified: false, ..FULL_SUPPORT }, ColdBootReason::SiliconReseedNotVerified),
        (CvmRestoreSupport { import_firmware: None, ..FULL_SUPPORT }, ColdBootReason::NoImportFirmware),
    ];
    for (support, reason) in cases {
        let mut guest = quiesced();
        let mut firmware = Firmware::new(support);
        // ARM CCA has no such firmware on any host.
        if reason == ColdBootReason::NoImportFirmware {
            firmware.kind = TeeKind::ArmCca;
            firmware.features = TeeFeatures { cca_cntvct_el0: true, ..TeeFeatures::default() };
        }
        let restored = guest.restore_cvm(CvmRestoreSite::Target, &mut firmware).unwrap();
        assert_eq!(restored, CvmRestored::NeedsColdBoot(reason));
        assert!(firmware.calls.is_empty(), "{reason:?}: nothing is released to a machine that cannot use it");
        assert!(!guest.keys_present && !guest.wg_up);
        assert!(guest.restore_cvm(CvmRestoreSite::Target, &mut firmware).is_err());

        let (steps, _) = guest.cold_boot(&mut firmware).unwrap();
        assert_eq!(firmware.calls, [Call::Attest], "{reason:?}");
        assert_eq!(stages(&steps), ['1', '2']);
        assert_eq!(guest.state, GuestPowerState::Running);
    }
}

#[test]
fn a_target_that_is_not_attested_gets_no_key_and_one_that_fails_later_no_secrets() {
    let mut guest = quiesced();
    let mut stale = Firmware { fresh_quotes: 0, ..Firmware::new(FULL_SUPPORT) };
    assert!(matches!(
        guest.restore_cvm(CvmRestoreSite::Target, &mut stale),
        Err(GuestInitError::NotAttested(_))
    ));
    assert_eq!(stale.calls, [Call::Attest]);
    // Nothing was used up, so another target can still take the checkpoint.
    assert_eq!(guest.state, GuestPowerState::Quiesced);

    let mut later = Firmware { fresh_quotes: 1, ..Firmware::new(FULL_SUPPORT) };
    assert!(guest.restore_cvm(CvmRestoreSite::Target, &mut later).is_err());
    assert!(!guest.keys_present && !guest.wg_up);
    assert_ne!(guest.state, GuestPowerState::Running);
}

#[test]
fn a_key_is_used_up_by_an_import_that_fails() {
    let mut guest = quiesced();
    let mut firmware = Firmware { import_works: false, ..Firmware::new(FULL_SUPPORT) };
    assert!(matches!(
        guest.restore_cvm(CvmRestoreSite::Target, &mut firmware),
        Err(GuestInitError::MemoryNotImported(_))
    ));
    assert_eq!(guest.state, GuestPowerState::AwaitingColdBoot);
    firmware.calls.clear();
    guest.cold_boot(&mut firmware).unwrap();
    assert_eq!(firmware.calls, [Call::Attest]);
}

#[test]
fn a_source_that_would_take_the_random_numbers_of_the_host_does_not_go_on() {
    let mut guest = quiesced();
    let mut firmware = Firmware::new(CvmRestoreSupport { silicon_reseed_verified: false, ..FULL_SUPPORT });
    assert_eq!(
        guest.restore_cvm(CvmRestoreSite::SourceInPlace, &mut firmware),
        Err(GuestInitError::UntrustedHostEntropyInCvm)
    );
    assert!(!guest.keys_present);
}

#[test]
fn sev_snp_without_secure_tsc_is_confidential_but_has_no_bounded_time_and_no_attested_meter() {
    let without = TeeFeatures { sev_pmc_virt: true, ..TeeFeatures::default() };
    let mut guest = quiesced();
    let mut firmware = Firmware { features: without.clone(), ..Firmware::new(FULL_SUPPORT) };
    let CvmRestored::Running { steps, nts } =
        guest.restore_cvm(CvmRestoreSite::Target, &mut firmware).unwrap()
    else {
        panic!("a clock is not needed for an import");
    };
    assert_eq!(nts, NtsTier::Excluded);
    assert!(!steps.iter().any(|step| step.contains("nts")));

    let quote = |kind, features| verified_quote(kind, features, [3; 32], [3; 32]).unwrap();
    let excluded = quote(TeeKind::SevSnp, without);
    assert_eq!(excluded.metering_source(), MeteringSource::WallClockSlotCap);
    assert!(!excluded.attests_cycles(), "cycles count against the clock that is missing");

    let clock_only = quote(TeeKind::SevSnp, TeeFeatures { sev_secure_tsc: true, ..TeeFeatures::default() });
    assert_eq!(clock_only.metering_source(), MeteringSource::TeeSecureClock);
    assert!(!clock_only.attests_cycles());
    let cca = quote(TeeKind::ArmCca, TeeFeatures { cca_cntvct_el0: true, ..TeeFeatures::default() });
    assert_eq!(cca.metering_source(), MeteringSource::TeeSecureClock);
    assert!(!cca.attests_cycles());
}
