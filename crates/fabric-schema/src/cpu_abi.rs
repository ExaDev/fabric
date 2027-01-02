//! What an ARM64 guest was given of a processor at its boot, what a host has to offer, and whether the one fits the other (`core.vmm`).
//!
//! A guest reads the identification registers once, at its boot, and patches its kernel by them. It therefore keeps the ABI of the host it booted on, its origin, through every later move, and each destination is compared with that ABI and never with the last host in between.

use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::runtime::{AttestationProfile, GuestIntegrationLevel, VcpuElasticityMode};

/// `CTR_EL0.IDC`: instructions need no cleaning of the data cache before them.
pub const CTR_IDC: u64 = 1 << 28;
const CTR_DIC: u64 = 1 << 29;

/// The identification registers that Hypervisor.framework lets a VMM read and write only from macOS 27.0 on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct LateIdRegs {
    #[n(0)]
    pub id_aa64isar2_el1: u64,
    #[n(1)]
    pub id_aa64pfr2_el1: u64,
    #[n(2)]
    pub id_aa64mmfr3_el1: u64,
    #[n(3)]
    pub id_aa64mmfr4_el1: u64,
}

impl LateIdRegs {
    /// Each register with its architectural name.
    pub const fn named(&self) -> [(&'static str, u64); 4] {
        [
            ("ID_AA64ISAR2_EL1", self.id_aa64isar2_el1),
            ("ID_AA64PFR2_EL1", self.id_aa64pfr2_el1),
            ("ID_AA64MMFR3_EL1", self.id_aa64mmfr3_el1),
            ("ID_AA64MMFR4_EL1", self.id_aa64mmfr4_el1),
        ]
    }
}

/// Features whose instructions a hypervisor does not trap. A kernel that found one at its boot stops at an undefined instruction where the processor has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct UntrappedFeatures {
    /// `ID_AA64PFR1_EL1.SSBS`.
    #[n(0)]
    pub ssbs: u8,
    /// `None` where the hypervisor does not tell.
    #[n(1)]
    pub late: Option<LateIdRegs>,
}

impl UntrappedFeatures {
    pub const fn new(id_aa64pfr1_el1: u64, late: Option<LateIdRegs>) -> Self {
        Self { ssbs: ((id_aa64pfr1_el1 >> 4) & 0xf) as u8, late }
    }
}

/// What the processors and the hypervisor of a host offer to a guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Arm64HostCpu {
    /// Equal on two hosts only if they have the same processors, down to the revision. See [`silicon_of_midrs`].
    #[n(0)]
    pub silicon: String,
    /// The release of the system whose hypervisor chooses what a guest sees of the registers that the VMM cannot reach.
    #[n(1)]
    pub os_version: String,
    #[n(2)]
    pub ctr_el0: u64,
    #[n(3)]
    pub clidr_el1: u64,
    /// The widest intermediate physical address of a VM.
    #[n(4)]
    pub max_ipa_bits: u32,
    /// The most vCPUs that the hypervisor gives to one VM.
    #[n(5)]
    pub max_vcpus: u32,
    /// The hypervisor accepted a changed `MIDR_EL1` for a vCPU. Otherwise a guest sees that of the host.
    #[n(6)]
    pub midr_writable: bool,
    /// What the processors have.
    #[n(7)]
    pub present: UntrappedFeatures,
    /// What a guest that boots here sees of it.
    #[n(8)]
    pub visible: UntrappedFeatures,
}

/// What a guest was given at its boot. It stays the same wherever the guest moves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct Arm64GuestCpu {
    /// [`Arm64HostCpu::silicon`] of the origin.
    #[n(0)]
    pub origin_silicon: String,
    /// [`Arm64HostCpu::os_version`] of the origin.
    #[n(1)]
    pub origin_os_version: String,
    #[n(2)]
    pub ctr_el0: u64,
    #[n(3)]
    pub clidr_el1: u64,
    #[n(4)]
    pub ipa_bits: u32,
    /// All vCPUs of the VM, online or not.
    #[n(5)]
    pub vcpus: u32,
    #[n(6)]
    pub visible: UntrappedFeatures,
}

/// What decides where a running guest may go, besides [`Arm64GuestCpu`]. It stays the same wherever the guest moves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestOrigin {
    /// [`Arm64HostCpu::silicon`] of the host that the guest booted on.
    #[n(0)]
    pub silicon: String,
    #[n(1)]
    pub elasticity: VcpuElasticityMode,
    #[n(2)]
    pub level: GuestIntegrationLevel,
    #[n(3)]
    pub attestation: AttestationProfile,
}

/// How a guest that boots on `here` with `vcpus` of `max_vcpus` changes how many of them run, when it may move to the hosts with the processors `peers`. `limits_time` says that `here` can hold it to the time of fewer vCPUs than it has online.
///
/// A guest that no agent runs in keeps the vCPUs of its boot. One with an agent has the rest offline and brings them up later, but a pool with different processors needs all of them online from the boot on, as [`VcpuElasticityMode::OriginMaxVcpusCpuset`] says. That is so too for processors whose `MIDR_EL1` the hypervisor could change, because nothing changes it. A host that cannot limit the time of a guest, or cannot hide `SSBS` from it, boots one that stays on the same processors.
pub fn choose_vcpu_elasticity<'a>(
    level: GuestIntegrationLevel,
    vcpus: u32,
    max_vcpus: u32,
    here: &Arm64HostCpu,
    peers: impl IntoIterator<Item = &'a Arm64HostCpu>,
    limits_time: bool,
) -> VcpuElasticityMode {
    if level != GuestIntegrationLevel::FullAgent || max_vcpus <= vcpus {
        return VcpuElasticityMode::Fixed;
    }
    let differs = peers.into_iter().any(|peer| peer.silicon != here.silicon);
    if differs && limits_time && here.visible.ssbs == 0 {
        VcpuElasticityMode::OriginMaxVcpusCpuset
    } else {
        VcpuElasticityMode::PsciHotplug
    }
}

impl Arm64HostCpu {
    /// What a guest with `vcpus` and `ipa_bits` is given when it boots here.
    pub fn guest(&self, vcpus: u32, ipa_bits: u32) -> Arm64GuestCpu {
        Arm64GuestCpu {
            origin_silicon: self.silicon.clone(),
            origin_os_version: self.os_version.clone(),
            ctr_el0: self.ctr_el0,
            clidr_el1: self.clidr_el1,
            ipa_bits,
            vcpus,
            visible: self.visible,
        }
    }
}

/// The identity of a set of processors with these values of `MIDR_EL1`, one for each processor. A host with two kinds of core has both in it, whichever of them asks.
pub fn silicon_of_midrs(midrs: impl IntoIterator<Item = u64>) -> String {
    let distinct: std::collections::BTreeSet<u64> = midrs.into_iter().collect();
    let names: Vec<String> = distinct.iter().map(|midr| format!("{midr:08x}")).collect();
    format!("midr:{}", names.join("+"))
}

/// Whether a kernel leaves out cleaning the data cache to the point of unification. `CLIDR_EL1` says so too on a processor that does not set `CTR_EL0.IDC`.
///
/// Other levels of `CLIDR_EL1` do not limit where a guest moves: maintenance by address reaches the point that the processor has, and a hypervisor traps maintenance by set and way.
const fn skips_data_clean(ctr_el0: u64, clidr_el1: u64) -> bool {
    let louis = (clidr_el1 >> 21) & 7;
    let loc = (clidr_el1 >> 24) & 7;
    let louu = (clidr_el1 >> 27) & 7;
    ctr_el0 & CTR_IDC != 0 || loc == 0 || (louis == 0 && louu == 0)
}

/// Whether `guest` runs correctly on `host`. The error names the first thing that `host` lacks.
pub fn validate_cpu_abi(guest: &Arm64GuestCpu, host: &Arm64HostCpu) -> Result<(), String> {
    if guest.vcpus > host.max_vcpus {
        return Err(format!("the guest has {} vCPUs and the host allows {}", guest.vcpus, host.max_vcpus));
    }
    if guest.ipa_bits > host.max_ipa_bits {
        return Err(format!(
            "the guest has {}-bit physical addresses and the host allows {} bits",
            guest.ipa_bits, host.max_ipa_bits
        ));
    }
    if skips_data_clean(guest.ctr_el0, guest.clidr_el1) && !skips_data_clean(host.ctr_el0, host.clidr_el1) {
        return Err("the guest relies on CTR_EL0.IDC, which the host does not have".into());
    }
    if guest.ctr_el0 & CTR_DIC != 0 && host.ctr_el0 & CTR_DIC == 0 {
        return Err("the guest relies on CTR_EL0.DIC, which the host does not have".into());
    }
    if guest.origin_silicon == host.silicon && guest.origin_os_version == host.os_version {
        return Ok(());
    }
    if guest.visible.ssbs > host.present.ssbs {
        return Err("the guest sees a level of ID_AA64PFR1_EL1.SSBS that the host does not have".into());
    }
    let Some(seen) = guest.visible.late else {
        return Err(format!(
            "system {} of the origin does not tell which features the guest sees in ID_AA64ISAR2_EL1, ID_AA64PFR2_EL1, ID_AA64MMFR3_EL1 and ID_AA64MMFR4_EL1, so only a host with the same processors and system takes it",
            guest.origin_os_version
        ));
    };
    let offered = host.present.late.unwrap_or_default();
    for ((name, seen), (_, offered)) in seen.named().into_iter().zip(offered.named()) {
        for shift in (0..64).step_by(4) {
            let field = (seen >> shift) & 0xf;
            if field != 0 && field != (offered >> shift) & 0xf {
                return Err(format!("the guest sees a feature in {name}[{}:{shift}] that the host is not known to have", shift + 3));
            }
        }
    }
    Ok(())
}

/// `CTR_EL0.IDC` and `CTR_EL0.DIC` as a kernel acts on them, in their places in the register.
const fn coherence(ctr_el0: u64, clidr_el1: u64) -> u64 {
    let idc = if skips_data_clean(ctr_el0, clidr_el1) { CTR_IDC } else { 0 };
    idc | (ctr_el0 & CTR_DIC)
}

/// `CLIDR_EL1` for a guest whose `CTR_EL0` does not have `IDC`: one level of cache, where the data is cleaned and, without `DIC`, instructions are invalidated.
pub const fn clidr_without_idc(ctr_el0: u64) -> u64 {
    const DATA: u64 = 2;
    const SEPARATE: u64 = 3;
    let ctype1 = if ctr_el0 & CTR_DIC != 0 { DATA } else { SEPARATE };
    1 << 27 | 1 << 24 | 1 << 21 | ctype1
}

/// What every host of a pool can give to one VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PoolVmLimits {
    #[n(0)]
    pub max_ipa_bits: u32,
    #[n(1)]
    pub max_vcpus: u32,
    /// The bits `IDC` and `DIC` of `CTR_EL0` that hold on each of them.
    #[n(2)]
    pub coherence: u64,
}

impl PoolVmLimits {
    /// The least of each limit, or `None` for a pool without hosts.
    pub fn of<'a>(hosts: impl IntoIterator<Item = &'a Arm64HostCpu>) -> Option<Self> {
        hosts
            .into_iter()
            .map(|host| Self {
                max_ipa_bits: host.max_ipa_bits,
                max_vcpus: host.max_vcpus,
                coherence: coherence(host.ctr_el0, host.clidr_el1),
            })
            .reduce(|a, b| Self {
                max_ipa_bits: a.max_ipa_bits.min(b.max_ipa_bits),
                max_vcpus: a.max_vcpus.min(b.max_vcpus),
                coherence: a.coherence & b.coherence,
            })
    }

    /// The bits of `CTR_EL0` that a guest which boots on `host` must not see, because another host of the pool lacks them.
    pub const fn hidden_coherence(&self, host: &Arm64HostCpu) -> u64 {
        coherence(host.ctr_el0, host.clidr_el1) & !self.coherence
    }

    /// The topology of a VM that boots with `vcpus` and wants to grow to `max_vcpus`. One that boots with more than the pool allows keeps them, and then no host with fewer takes it.
    pub fn cap_vcpus(&self, vcpus: u32, max_vcpus: u32) -> u32 {
        max_vcpus.min(self.max_vcpus).max(vcpus)
    }
}

/// The least width of an address that reaches everything below `end`.
pub const fn address_bits(end: u64) -> u32 {
    u64::BITS - end.saturating_sub(1).leading_zeros()
}

/// Where the memory of a VM lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestMemoryMap {
    /// The first address after the base memory.
    pub ram_end: u64,
    pub hotplug_base: u64,
    pub hotplug_len: u64,
    /// `hotplug_len` is a multiple of this.
    pub hotplug_step: u64,
    /// The length of what follows the hotplug memory.
    pub above_hotplug_len: u64,
}

impl GuestMemoryMap {
    /// The most hotplug memory that addresses of `ipa_bits` reach along with what follows it, which is none if the base memory lies where it would be. Fails if they do not reach all of the base memory.
    pub fn cap_hotplug(&self, ipa_bits: u32) -> Result<u64, String> {
        let end = 1u64 << ipa_bits;
        if self.ram_end > end {
            return Err(format!("{ipa_bits}-bit physical addresses do not reach the end of the memory at 0x{:x}", self.ram_end));
        }
        if self.ram_end > self.hotplug_base {
            return Ok(0);
        }
        let reachable = end.saturating_sub(self.hotplug_base + self.above_hotplug_len) / self.hotplug_step * self.hotplug_step;
        Ok(self.hotplug_len.min(reachable))
    }
}

/// `ID_AA64MMFR0_EL1` with `PARange` lowered to what addresses of `ipa_bits` need.
pub const fn cap_pa_range(id_aa64mmfr0_el1: u64, ipa_bits: u32) -> u64 {
    let cap = match ipa_bits {
        0..=32 => 0,
        33..=36 => 1,
        37..=40 => 2,
        41..=42 => 3,
        43..=44 => 4,
        45..=48 => 5,
        _ => 6,
    };
    let range = id_aa64mmfr0_el1 & 0xf;
    (id_aa64mmfr0_el1 & !0xf) | if range < cap { range } else { cap }
}

/// The identification registers that a VMM on this `version` of macOS, such as `15.2.1`, can write in a vCPU beyond those of every release that has `hv_gic_create`.
pub fn hvf_maskable_id_regs(version: &str) -> Result<HvfMaskableIdRegs, String> {
    let mut parts = version.split('.');
    let mut number = || parts.next().unwrap_or("0").parse::<u32>().map_err(|e| format!("macOS version {version:?}: {e}"));
    let (major, minor) = (number()?, number()?);
    Ok(HvfMaskableIdRegs {
        sve_and_sme: major > 15 || (major == 15 && minor >= 2),
        late: major >= 27,
    })
}

/// See [`hvf_maskable_id_regs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HvfMaskableIdRegs {
    /// `ID_AA64ZFR0_EL1` and `ID_AA64SMFR0_EL1`.
    pub sve_and_sme: bool,
    /// Those of [`LateIdRegs`].
    pub late: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LoUIS, LoC and LoUU in the places of `CLIDR_EL1`.
    const fn clidr(louis: u64, loc: u64, louu: u64) -> u64 {
        louis << 21 | loc << 24 | louu << 27
    }

    fn linux() -> Arm64HostCpu {
        Arm64HostCpu {
            silicon: silicon_of_midrs([0x410f_d4f1]),
            os_version: "linux".into(),
            ctr_el0: 0x8444_c004 | CTR_IDC | CTR_DIC,
            clidr_el1: clidr(1, 2, 1),
            max_ipa_bits: 48,
            max_vcpus: 512,
            midr_writable: false,
            present: UntrappedFeatures { ssbs: 2, late: Some(LateIdRegs { id_aa64isar2_el1: 0x21, ..LateIdRegs::default() }) },
            visible: UntrappedFeatures { ssbs: 0, late: Some(LateIdRegs::default()) },
        }
    }

    /// A Mac whose hypervisor does not tell what guests see of the late registers.
    fn mac_26() -> Arm64HostCpu {
        Arm64HostCpu {
            silicon: "apple:1".into(),
            os_version: "26.1".into(),
            max_ipa_bits: 40,
            max_vcpus: 64,
            present: UntrappedFeatures { ssbs: 1, late: None },
            visible: UntrappedFeatures::default(),
            ..linux()
        }
    }

    fn refusal(guest: &Arm64GuestCpu, host: &Arm64HostCpu) -> String {
        validate_cpu_abi(guest, host).unwrap_err()
    }

    #[test]
    fn a_guest_moves_to_other_silicon_that_has_all_it_was_given() {
        let guest = linux().guest(8, 40);
        assert_eq!(validate_cpu_abi(&guest, &linux()), Ok(()));
        assert_eq!(validate_cpu_abi(&guest, &mac_26()), Ok(()), "a masked origin gives nothing to miss");
    }

    #[test]
    fn a_guest_of_a_mac_that_cannot_mask_stays_on_the_same_silicon_and_system() {
        let guest = mac_26().guest(8, 36);
        assert_eq!(validate_cpu_abi(&guest, &mac_26()), Ok(()));
        assert!(refusal(&guest, &linux()).contains("ID_AA64MMFR4_EL1"));
        for other in [
            Arm64HostCpu { silicon: "apple:2".into(), ..mac_26() },
            Arm64HostCpu { os_version: "26.2".into(), ..mac_26() },
        ] {
            assert!(refusal(&guest, &other).contains("26.1"));
        }
    }

    #[test]
    fn every_late_feature_that_a_guest_sees_has_to_be_on_the_host() {
        let registers = [
            LateIdRegs { id_aa64isar2_el1: 0x30, ..LateIdRegs::default() },
            LateIdRegs { id_aa64pfr2_el1: 0x30, ..LateIdRegs::default() },
            LateIdRegs { id_aa64mmfr3_el1: 0x30, ..LateIdRegs::default() },
            LateIdRegs { id_aa64mmfr4_el1: 0x30, ..LateIdRegs::default() },
        ];
        for (index, seen) in registers.into_iter().enumerate() {
            let guest = Arm64GuestCpu { visible: UntrappedFeatures { ssbs: 0, late: Some(seen) }, ..linux().guest(1, 40) };
            let host = |late| Arm64HostCpu { silicon: "other".into(), present: UntrappedFeatures { ssbs: 0, late }, ..linux() };
            assert_eq!(validate_cpu_abi(&guest, &host(Some(seen))), Ok(()));
            let (name, _) = seen.named()[index];
            for lacking in [None, Some(LateIdRegs::default())] {
                assert!(refusal(&guest, &host(lacking)).contains(&format!("{name}[7:4]")));
            }
        }
    }

    #[test]
    fn a_guest_that_sees_ssbs_needs_a_host_with_it() {
        assert_eq!(UntrappedFeatures::new(0x1f2f, None).ssbs, 2);
        let sees = |ssbs| Arm64GuestCpu { visible: UntrappedFeatures { ssbs, ..linux().visible }, ..linux().guest(1, 40) };
        assert_eq!(validate_cpu_abi(&sees(1), &mac_26()), Ok(()));
        assert!(refusal(&sees(2), &mac_26()).contains("SSBS"));
    }

    #[test]
    fn a_guest_never_loses_cache_coherence() {
        let strong = linux();
        let host = |ctr_el0, clidr_el1| Arm64HostCpu { ctr_el0, clidr_el1, ..linux() };
        let without = |bit: u64| host(strong.ctr_el0 & !bit, strong.clidr_el1);
        for (bit, name) in [(CTR_IDC, "IDC"), (CTR_DIC, "DIC")] {
            assert!(refusal(&strong.guest(1, 40), &without(bit)).contains(name));
            assert_eq!(validate_cpu_abi(&without(bit).guest(1, 40), &strong), Ok(()), "stronger is fine");
        }
        // Each of these stands for IDC, so the kernel of such a guest cleans nothing, and one that relies on IDC runs there.
        for levels in [clidr(0, 1, 0), clidr(1, 0, 1)] {
            let implied = host(strong.ctr_el0 & !CTR_IDC, levels);
            assert!(refusal(&implied.guest(1, 40), &without(CTR_IDC)).contains("IDC"));
            assert_eq!(validate_cpu_abi(&implied.guest(1, 40), &strong), Ok(()));
            assert_eq!(validate_cpu_abi(&strong.guest(1, 40), &implied), Ok(()));
        }
        // A level that is not zero does not.
        for levels in [clidr(1, 1, 0), clidr(0, 1, 1)] {
            assert_eq!(validate_cpu_abi(&host(strong.ctr_el0 & !CTR_IDC, levels).guest(1, 40), &without(CTR_IDC)), Ok(()));
        }
    }

    /// A guest that boots with what the pool hides is one that every host of the pool takes.
    #[test]
    fn a_pool_hides_the_coherence_that_one_of_its_hosts_lacks() {
        let strong = linux();
        for lacking in [CTR_IDC, CTR_DIC, CTR_IDC | CTR_DIC] {
            let weak = Arm64HostCpu { ctr_el0: strong.ctr_el0 & !lacking, ..linux() };
            let pool = PoolVmLimits::of([&strong, &weak]).unwrap();
            assert_eq!(pool.hidden_coherence(&strong), lacking);
            assert_eq!(pool.hidden_coherence(&weak), 0);
            let ctr_el0 = strong.ctr_el0 & !lacking;
            let clidr_el1 = if lacking & CTR_IDC != 0 { clidr_without_idc(ctr_el0) } else { strong.clidr_el1 };
            let guest = Arm64GuestCpu { ctr_el0, clidr_el1, ..strong.guest(1, 40) };
            assert_eq!(validate_cpu_abi(&guest, &weak), Ok(()));
        }
        // On a processor that says IDC in CLIDR_EL1 too, clearing one of the two is not enough.
        let both = Arm64HostCpu { clidr_el1: clidr(0, 1, 0), ..linux() };
        let weak = Arm64HostCpu { ctr_el0: strong.ctr_el0 & !CTR_IDC, ..linux() };
        assert_eq!(PoolVmLimits::of([&both, &weak]).unwrap().hidden_coherence(&both), CTR_IDC);
        let half_hidden = Arm64GuestCpu { ctr_el0: weak.ctr_el0, ..both.guest(1, 40) };
        assert!(refusal(&half_hidden, &weak).contains("IDC"));
    }

    #[test]
    fn a_host_has_to_reach_the_addresses_and_vcpus_of_the_guest() {
        let host = Arm64HostCpu { max_ipa_bits: 36, max_vcpus: 8, ..linux() };
        assert_eq!(validate_cpu_abi(&linux().guest(8, 36), &host), Ok(()));
        assert!(refusal(&linux().guest(9, 36), &host).contains("9 vCPUs"));
        assert!(refusal(&linux().guest(8, 37), &host).contains("37-bit"));
    }

    #[test]
    fn only_a_guest_with_an_agent_in_a_pool_of_different_silicon_keeps_all_vcpus_online() {
        use GuestIntegrationLevel::{BlackBox, CooperativeVsock, FullAgent};
        use VcpuElasticityMode::{Fixed, OriginMaxVcpusCpuset, PsciHotplug};
        let here = linux();
        let (alike, mixed) = ([linux(), linux()], [linux(), mac_26()]);
        assert_eq!(choose_vcpu_elasticity(FullAgent, 2, 8, &here, &alike, true), PsciHotplug);
        assert_eq!(choose_vcpu_elasticity(FullAgent, 2, 8, &here, &mixed, true), OriginMaxVcpusCpuset);
        assert_eq!(choose_vcpu_elasticity(FullAgent, 2, 8, &here, &mixed, false), PsciHotplug);
        let shows_ssbs = Arm64HostCpu { visible: UntrappedFeatures { ssbs: 1, ..here.visible }, ..linux() };
        assert_eq!(choose_vcpu_elasticity(FullAgent, 2, 8, &shows_ssbs, &mixed, true), PsciHotplug);
        assert_eq!(choose_vcpu_elasticity(FullAgent, 8, 8, &here, &mixed, true), Fixed);
        for level in [BlackBox, CooperativeVsock] {
            assert_eq!(choose_vcpu_elasticity(level, 2, 8, &here, &mixed, true), Fixed);
        }
    }

    #[test]
    fn a_pool_gives_the_least_of_its_hosts() {
        assert_eq!(PoolVmLimits::of([]), None);
        let many_vcpus = Arm64HostCpu { max_ipa_bits: 36, ..linux() };
        let limits = PoolVmLimits::of([&many_vcpus, &mac_26()]).unwrap();
        assert_eq!(limits, PoolVmLimits { max_ipa_bits: 36, max_vcpus: 64, coherence: CTR_IDC | CTR_DIC });
        assert_eq!(limits.cap_vcpus(2, 100), 64);
        assert_eq!(limits.cap_vcpus(2, 8), 8);
        assert_eq!(limits.cap_vcpus(80, 100), 80);
    }

    #[test]
    fn hotplug_memory_ends_where_the_addresses_do() {
        const GIB: u64 = 1 << 30;
        let map = GuestMemoryMap { ram_end: 5 * GIB, hotplug_base: 16 * GIB, hotplug_len: 100 * GIB, hotplug_step: 128 << 20, above_hotplug_len: 0 };
        assert_eq!(map.cap_hotplug(36), Ok(48 * GIB));
        assert_eq!(map.cap_hotplug(40), Ok(100 * GIB));
        assert_eq!(map.cap_hotplug(33), Ok(0));
        assert_eq!(GuestMemoryMap { above_hotplug_len: 1, ..map }.cap_hotplug(36), Ok(48 * GIB - map.hotplug_step));
        assert!(map.cap_hotplug(32).is_err());
        assert_eq!(GuestMemoryMap { ram_end: 17 * GIB, ..map }.cap_hotplug(40), Ok(0));
    }

    #[test]
    fn an_address_has_as_many_bits_as_its_range_needs() {
        assert_eq!(address_bits(1 << 36), 36);
        assert_eq!(address_bits((1 << 36) + 1), 37);
    }

    #[test]
    fn the_guest_sees_no_wider_addresses_than_it_has() {
        for (bits, expected) in [(32, 0), (36, 1), (40, 2), (42, 3), (44, 4), (48, 5), (52, 6)] {
            assert_eq!(cap_pa_range(0x1126, bits), 0x1120 | expected);
        }
        assert_eq!(cap_pa_range(0x1121, 48), 0x1121, "the processor has no more");
    }

    #[test]
    fn macos_masks_by_release() {
        let maskable = |version| {
            let HvfMaskableIdRegs { sve_and_sme, late } = hvf_maskable_id_regs(version).unwrap();
            (sve_and_sme, late)
        };
        assert_eq!(maskable("15.0"), (false, false));
        assert_eq!(maskable("15.1.1"), (false, false));
        assert_eq!(maskable("15.2"), (true, false));
        assert_eq!(maskable("26.5"), (true, false));
        assert_eq!(maskable("27"), (true, true));
        assert!(hvf_maskable_id_regs("").is_err());
        assert!(hvf_maskable_id_regs("27.x").is_err());
    }

    #[test]
    fn silicon_is_the_set_of_its_cores() {
        assert_eq!(silicon_of_midrs([2, 1, 2]), silicon_of_midrs([1, 2]));
        assert_ne!(silicon_of_midrs([1, 2]), silicon_of_midrs([1]));
    }
}
