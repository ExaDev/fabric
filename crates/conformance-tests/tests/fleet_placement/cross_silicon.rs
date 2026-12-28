//! A running guest goes on on other processors only where its boot prepared it for them, and only among owners and tenants that trust each other (Architecture Layer 3, "Cross-Silicon ARM64 Elastic vCPU Scaling Contract").
//!
//! Each guest here boots as the daemon boots one: the pool decides its topology, addresses, cache coherence and elasticity. A move has to pass the scheduler and the check of the pair of hosts.

use fabric_sched::SynchronicityClass::ElasticBatch;
use fabric_sched::admission::PlacementScope;
use fabric_sched::silicon_gate::MovingGuest;
use fabric_sched::{FabricScheduler, HostCapacityProfile, ScheduledWorkload};
use fabric_schema::arm64_state::{
    Arm64CacheGeometry, Arm64FeatureBaseline, CoreVmmHostProfile, GuestTimerSource, validate_core_vmm_migration_pair,
};
use fabric_schema::cpu_abi::{
    Arm64GuestCpu, Arm64HostCpu, CTR_IDC, GuestOrigin, LateIdRegs, PoolVmLimits, UntrappedFeatures, choose_vcpu_elasticity,
    clidr_without_idc, hvf_maskable_id_regs, silicon_of_midrs,
};
use fabric_schema::runtime::{AttestationProfile, GuestIntegrationLevel, VcpuElasticityMode};
use fabric_traits::{FabricError, FabricResult};

use crate::support::{ALICE, BOB, Records, START, entity, machine, profile, refused, scheduler, workload};

const CTR_DIC: u64 = 1 << 29;
/// Lines of 64 bytes.
const CTR_LINES: u64 = 0x8444_c004;
const PAGE_4K: u64 = 4_096;
const PAGE_16K: u64 = 16_384;
const PAGE_64K: u64 = 65_536;

const BOOT_VCPUS: u32 = 2;
/// What an elastic guest wants to grow to.
const WANTED_VCPUS: u32 = 100;

/// A Linux host with these processors. It can hide every late register and `SSBS`.
fn linux(midr: u64) -> Arm64HostCpu {
    Arm64HostCpu {
        silicon: silicon_of_midrs([midr]),
        os_version: "linux".into(),
        ctr_el0: CTR_LINES | CTR_IDC | CTR_DIC,
        // One level of cache, which does not say by itself that data needs no cleaning.
        clidr_el1: clidr_without_idc(CTR_LINES),
        max_ipa_bits: 48,
        max_vcpus: 64,
        midr_writable: false,
        present: UntrappedFeatures { ssbs: 2, late: Some(LateIdRegs::default()) },
        visible: UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) },
    }
}

fn server() -> Arm64HostCpu {
    linux(0x410f_d4f1)
}

fn other_server() -> Arm64HostCpu {
    linux(0x410f_d831)
}

/// A Mac of the generation `chip` on this release, which hides the late registers if the release lets it.
fn mac(chip: u8, release: &str) -> Arm64HostCpu {
    let late = hvf_maskable_id_regs(release).unwrap().late.then(LateIdRegs::default);
    Arm64HostCpu {
        silicon: format!("apple:{chip}"),
        os_version: release.into(),
        present: UntrappedFeatures { ssbs: 1, late },
        visible: UntrappedFeatures { ssbs: 0, late },
        ..server()
    }
}

/// A host with these processors, alike in all else.
fn host(cpu: Arm64HostCpu) -> CoreVmmHostProfile {
    CoreVmmHostProfile {
        os: "linux".into(),
        arch: "aarch64".into(),
        host_page_size: PAGE_4K,
        ipa_granule_bytes: PAGE_4K,
        cntfrq_hz: 1_000_000_000,
        cache_geometry: Arm64CacheGeometry::from_ctr_and_dczid(CTR_LINES, 4),
        host_dax_enabled: false,
        supported: true,
        id_aa64: Arm64FeatureBaseline::default(),
        host_cpu: Some(cpu),
        guest_cpu: None,
    }
}

/// A guest that runs since its boot.
struct Guest {
    origin: GuestOrigin,
    cpu: Arm64GuestCpu,
}

/// Boot a guest on `here`, which may move to `peers`.
fn boot(level: GuestIntegrationLevel, here: &Arm64HostCpu, peers: &[Arm64HostCpu], limits_time: bool) -> Guest {
    let pool = PoolVmLimits::of(peers.iter().chain([here])).unwrap();
    let wanted = if level == GuestIntegrationLevel::BlackBox { BOOT_VCPUS } else { WANTED_VCPUS };
    let hidden = pool.hidden_coherence(here);
    let ctr_el0 = here.ctr_el0 & !hidden;
    let clidr_el1 = if hidden & CTR_IDC == 0 { here.clidr_el1 } else { clidr_without_idc(ctr_el0) };
    Guest {
        origin: GuestOrigin {
            silicon: here.silicon.clone(),
            elasticity: choose_vcpu_elasticity(level, BOOT_VCPUS, wanted, here, peers, limits_time),
            level,
            attestation: AttestationProfile::SignedArtifactOnly,
        },
        cpu: Arm64GuestCpu {
            ctr_el0,
            clidr_el1,
            ..here.guest(pool.cap_vcpus(BOOT_VCPUS, wanted), pool.max_ipa_bits)
        },
    }
}

impl Guest {
    fn scope(&self) -> PlacementScope {
        PlacementScope {
            moving: Some(MovingGuest { from: machine(1), origin: self.origin.clone() }),
            ..PlacementScope::default()
        }
    }

    /// Whether the guest, which runs on machine 1, may go on on a machine of the same owner with the processors `to`.
    fn moves_to(&self, to: &Arm64HostCpu) -> FabricResult<()> {
        let mut records = Records::owned_by_alice(&[1, 2]);
        let mut sched = scheduler(&[1]);
        sched.upsert_host(with_silicon(2, Some(&to.silicon)));
        records.publish(&mut sched);
        sched.check(&guest_on(2), &self.scope(), START)?;
        let running = CoreVmmHostProfile { guest_cpu: Some(self.cpu.clone()), ..host(server()) };
        validate_core_vmm_migration_pair(&running, &host(to.clone()), GuestTimerSource::ArchitecturalCounter)
            .map_err(FabricError::Denied)
    }
}

fn with_silicon(seed: u8, silicon: Option<&str>) -> HostCapacityProfile {
    HostCapacityProfile { silicon: silicon.map(str::to_owned), ..profile(seed) }
}

/// The guest that moves, on the machine `seed`.
fn guest_on(seed: u8) -> ScheduledWorkload {
    workload(1, seed, ElasticBatch, 1, 1)
}

/// The same with a tenant that nobody here trusts.
fn stranger_on(seed: u8) -> ScheduledWorkload {
    ScheduledWorkload { tenant_id: "stranger".into(), entity_id: entity(2), ..guest_on(seed) }
}

#[test]
fn a_guest_crosses_to_other_processors_only_as_its_boot_prepared_it() {
    use GuestIntegrationLevel::{BlackBox, FullAgent};
    use VcpuElasticityMode::{Fixed, OriginMaxVcpusCpuset, PsciHotplug};
    let alike = [server()];
    let mixed = [server(), other_server()];
    let shows_ssbs = Arm64HostCpu { visible: server().present, ..server() };
    let cases = [
        // In a pool of the same processors the kernel brings its vCPUs up when it needs them, and other processors that join later do not take it.
        ("an agent, alike", boot(FullAgent, &server(), &alike, true), PsciHotplug, false),
        ("an agent, mixed", boot(FullAgent, &server(), &mixed, true), OriginMaxVcpusCpuset, true),
        // Without either of these the guest cannot have all its vCPUs online on other processors.
        ("an agent, mixed, time without a limit", boot(FullAgent, &server(), &mixed, false), PsciHotplug, false),
        ("an agent, mixed, SSBS in sight", boot(FullAgent, &shows_ssbs, &mixed, true), PsciHotplug, false),
        // Nothing changes the vCPUs of a black box, so none of them is offline.
        ("a black box, alike", boot(BlackBox, &server(), &alike, true), Fixed, true),
        ("a black box, mixed", boot(BlackBox, &server(), &mixed, false), Fixed, true),
    ];
    for (case, guest, elasticity, crosses) in cases {
        assert_eq!(guest.origin.elasticity, elasticity, "{case}");
        assert_eq!(guest.moves_to(&server()), Ok(()), "{case}");
        let outcome = guest.moves_to(&other_server());
        assert_eq!(outcome.is_ok(), crosses, "{case}: {outcome:?}");
    }
}

#[test]
fn a_guest_crosses_only_where_owners_and_tenants_trust_each_other() {
    let guest = boot(GuestIntegrationLevel::FullAgent, &server(), &[server(), other_server()], true);
    let scope = guest.scope();
    let mut records = Records::owned_by_alice(&[1, 2]);
    let mut sched = FabricScheduler::new();
    sched.upsert_host(with_silicon(1, Some(&server().silicon)));
    sched.upsert_host(with_silicon(2, Some(&other_server().silicon)));
    records.publish(&mut sched);
    assert_eq!(sched.check(&guest_on(2), &scope, START), Ok(()));

    // The machine goes to another owner, and then that of the guest follows.
    records.transfer(2, BOB, ALICE).unwrap();
    records.publish(&mut sched);
    assert!(refused(sched.check(&guest_on(2), &scope, START)).contains("another owner"));
    records.transfer(1, BOB, ALICE).unwrap();
    records.publish(&mut sched);
    assert_eq!(sched.check(&guest_on(2), &scope, START), Ok(()));

    // The kernel lacks the workarounds of these processors, so no other tenant is there before it or after it.
    let boots = PlacementScope::default();
    sched.admit(stranger_on(2), &boots, START).unwrap();
    assert!(refused(sched.check(&guest_on(2), &scope, START)).contains("another tenant"));
    sched.finish(entity(2)).unwrap();
    sched.admit(guest_on(2), &scope, START).unwrap();
    assert!(refused(sched.check(&stranger_on(2), &boots, START)).contains("another tenant"));
    assert_eq!(sched.check(&stranger_on(1), &boots, START), Ok(()));
    sched.finish(entity(1)).unwrap();

    // A machine that does not name its processors may have any.
    sched.upsert_host(with_silicon(2, None));
    refused(sched.check(&guest_on(2), &scope, START));
}

#[test]
fn a_guest_with_a_quote_of_its_hardware_stays_on_the_same_processors() {
    let quotes = [AttestationProfile::HardwareTeeQuote { tee_kind: "cca".into() }, AttestationProfile::SignedWorkerQuote];
    for attestation in quotes {
        let mut guest = boot(GuestIntegrationLevel::BlackBox, &server(), &[server(), other_server()], true);
        guest.origin.attestation = attestation;
        assert_eq!(guest.moves_to(&server()), Ok(()));
        assert!(refused(guest.moves_to(&other_server())).contains("attestation"));
    }
}

/// Contract 4: `CLIDR_EL1`, `CTR_EL0`, the addresses and the vCPUs of a guest are those that every host of its pool has.
#[test]
fn every_host_of_the_pool_takes_a_guest_that_booted_on_any_of_them() {
    let weaker = [
        ("48-bit", Arm64HostCpu { max_ipa_bits: 36, ..other_server() }),
        ("vCPUs", Arm64HostCpu { max_vcpus: 8, ..other_server() }),
        ("IDC", Arm64HostCpu { ctr_el0: CTR_LINES | CTR_DIC, ..other_server() }),
        ("DIC", Arm64HostCpu { ctr_el0: CTR_LINES | CTR_IDC, ..other_server() }),
    ];
    let level = GuestIntegrationLevel::FullAgent;
    let mut pool = vec![server()];
    pool.extend(weaker.iter().map(|(_, cpu)| cpu.clone()));
    for here in &pool {
        let guest = boot(level, here, &pool, true);
        for to in &pool {
            assert_eq!(guest.moves_to(to), Ok(()), "from {here:?} to {to:?}");
        }
    }
    // One that booted before such a host joined has more than it, and does not go there.
    let before = boot(level, &server(), &[other_server()], true);
    for (too_much, cpu) in &weaker {
        let why = refused(before.moves_to(cpu));
        assert!(why.contains(too_much), "{too_much}: {why}");
    }
}

/// Contract 3: before macOS 27.0 a VMM cannot tell what a guest sees of the late registers, so only a host with the same processors and release takes the guest.
#[test]
fn a_guest_of_a_mac_that_cannot_hide_late_features_stays_on_its_like() {
    for (release, hides) in [
        ("15.0", false),
        ("15.2", false),
        ("15.7.1", false),
        ("26.0", false),
        ("26.5", false),
        ("27.0", true),
        ("27.1", true),
    ] {
        let here = mac(1, release);
        let others = [mac(2, release), mac(1, "27.2"), server()];
        let guest = boot(GuestIntegrationLevel::FullAgent, &here, &others, true);
        assert_eq!(guest.moves_to(&here), Ok(()), "{release}");
        for to in &others {
            let outcome = guest.moves_to(to);
            assert_eq!(outcome.is_ok(), hides, "from {release} to {} {}: {outcome:?}", to.silicon, to.os_version);
        }
    }
}

/// Contract 3: a kernel that found a late feature at its boot goes on only where the same feature is.
#[test]
fn a_guest_keeps_every_late_feature_that_it_found_at_its_boot() {
    let with = |cpu: Arm64HostCpu, id_aa64isar2_el1| {
        let late = Some(LateIdRegs { id_aa64isar2_el1, ..LateIdRegs::default() });
        Arm64HostCpu {
            present: UntrappedFeatures { late, ..cpu.present },
            visible: UntrappedFeatures { late, ..cpu.visible },
            ..cpu
        }
    };
    let here = with(server(), 0x21);
    for (offered, enough) in [(0x21, true), (0x321, true), (0, false), (0x20, false), (0x11, false), (0x31, false)] {
        let to = with(other_server(), offered);
        let outcome = boot(GuestIntegrationLevel::FullAgent, &here, std::slice::from_ref(&to), true).moves_to(&to);
        assert_eq!(outcome.is_ok(), enough, "0x{offered:x}: {outcome:?}");
    }
}

/// Contract 2: a guest counts time and pages as the host of its boot does.
#[test]
fn a_pair_of_hosts_has_the_same_counter_and_pages_that_go_together() {
    const FAST: u64 = 1_000_000_000;
    const SLOW: u64 = 24_000_000;
    let hosts = [("linux", PAGE_4K), ("linux", PAGE_16K), ("linux", PAGE_64K), ("macos", PAGE_16K)];
    let together = |from, to| match (from, to) {
        (("linux", a), ("linux", b)) => a == b && a <= PAGE_16K,
        (("linux", page), ("macos", _)) | (("macos", _), ("linux", page)) => page == PAGE_4K,
        _ => true,
    };
    let of = |(os, page): (&str, u64), dax, cntfrq_hz| CoreVmmHostProfile {
        os: os.into(),
        host_page_size: page,
        host_dax_enabled: dax,
        cntfrq_hz,
        guest_cpu: Some(server().guest(BOOT_VCPUS, 36)),
        ..host(server())
    };
    for from in hosts {
        for to in hosts {
            for (dax_from, dax_to) in [(false, false), (true, false), (false, true)] {
                for (hz_from, hz_to) in [(FAST, FAST), (FAST, SLOW), (SLOW, FAST)] {
                    let pages = together(from, to) && (from.1 == to.1 || !(dax_from || dax_to));
                    let (source, target) = (of(from, dax_from, hz_from), of(to, dax_to, hz_to));
                    let moves = |timer| validate_core_vmm_migration_pair(&source, &target, timer).is_ok();
                    let case = format!("{from:?} to {to:?}, dax {dax_from} {dax_to}, {hz_from} Hz to {hz_to} Hz");
                    assert_eq!(moves(GuestTimerSource::ArchitecturalCounter), pages && hz_from == hz_to, "{case}");
                    assert_eq!(moves(GuestTimerSource::ParavirtualTimer), pages, "{case}, own timer");
                }
            }
        }
    }
}
