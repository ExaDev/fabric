//! Typed entries of `RuntimeCapabilities::extra`: names, wire values and absence.

use std::collections::BTreeMap;
use std::fmt::Debug;

use fabric_schema::runtime::{
    AttestationProfile, GuestIntegrationLevel, IsolationClass, LivenessAndIdleSource,
    MeteringSource, RuntimeCapabilities, RuntimeId, VcpuElasticityMode,
};
use fabric_schema::SchemaError;

fn base() -> RuntimeCapabilities {
    RuntimeCapabilities {
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        supported_media_types: Vec::new(),
        state_presenters: Vec::new(),
        liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        max_concurrent_claims: 1,
        extra: BTreeMap::new(),
    }
}

/// Check one entry: absent by default, stored under `key` as `wire`, read back after a CBOR round trip, and refused when malformed.
fn check<T: PartialEq + Debug>(
    key: &str,
    caps: RuntimeCapabilities,
    wire: &[u8],
    value: T,
    read: impl Fn(&RuntimeCapabilities) -> Result<Option<T>, SchemaError>,
) {
    assert_eq!(read(&base()), Ok(None), "{key} absent");
    assert_eq!(caps.extra.len(), 1, "{key} adds one entry");
    assert_eq!(caps.extra[key], wire, "{key} wire value");
    let decoded: RuntimeCapabilities = minicbor::decode(&minicbor::to_vec(&caps).unwrap()).unwrap();
    assert_eq!(read(&decoded), Ok(Some(value)), "{key} round trip");
    let mut malformed = base();
    malformed.extra.insert(key.into(), vec![0x18, 0x63]);
    assert!(matches!(read(&malformed), Err(SchemaError::CborDecode(_))), "{key} malformed");
}

#[test]
fn every_vcpu_elasticity_mode_is_carried() {
    use VcpuElasticityMode::*;
    for (wire, mode) in [(0, Fixed), (1, PsciHotplug), (2, AcpiHotplug), (3, OriginMaxVcpusCpuset)] {
        let caps = base().with_vcpu_elasticity_mode(mode);
        check("vcpu_elasticity_mode", caps, &[wire], mode, RuntimeCapabilities::vcpu_elasticity_mode);
    }
}

#[test]
fn restore_scope_is_a_cbor_bool() {
    for (wire, only) in [(0xf4, false), (0xf5, true)] {
        let caps = base().with_same_host_restore_only(only);
        check("same_host_restore_only", caps, &[wire], only, RuntimeCapabilities::same_host_restore_only);
    }
}

#[test]
fn isolation_integration_and_metering_are_carried() {
    use IsolationClass::*;
    for (wire, class) in [(0, ProcessSandbox), (1, HardwareVm), (2, ConfidentialVm)] {
        let caps = base().with_isolation_class(class);
        check("isolation_class", caps, &[wire], class, RuntimeCapabilities::isolation_class);
    }
    use GuestIntegrationLevel::*;
    for (wire, level) in [(0, BlackBox), (1, CooperativeVsock), (2, FullAgent)] {
        let caps = base().with_guest_integration_level(level);
        check("guest_integration_level", caps, &[wire], level, RuntimeCapabilities::guest_integration_level);
    }
    use MeteringSource::*;
    for (wire, source) in [(0, WallClockSlotCap), (1, HardwareCounter), (2, TeeSecureClock)] {
        let caps = base().with_metering_source(source);
        check("metering_source", caps, &[wire], source, RuntimeCapabilities::metering_source);
    }
}

#[test]
fn extra_attestation_profiles_leave_the_primary_one_alone() {
    let profiles = vec![
        AttestationProfile::SignedWorkerQuote,
        AttestationProfile::HardwareTeeQuote { tee_kind: "sev-snp".into() },
    ];
    let caps = base().with_attestation_profiles(&profiles);
    assert_eq!(caps.attestation_profile, AttestationProfile::SignedArtifactOnly);
    let wire = minicbor::to_vec(&profiles).unwrap();
    check("attestation_profiles", caps, &wire, profiles, RuntimeCapabilities::attestation_profiles);
}
