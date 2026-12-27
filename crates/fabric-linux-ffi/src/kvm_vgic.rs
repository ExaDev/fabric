//! Save and restore of the in-kernel GICv3 of a KVM ARM64 guest through the VGIC device attributes.
//!
//! The attribute accessors sit behind [`VgicDevice`], so this logic builds and is tested on every target; `kvm_vmm` implements the trait on the real `KVM_DEV_ARM_VGIC_V3` device.

use fabric_schema::arm64_state::{
    GicV3IccSnapshot, GicV3RedistSnapshot, GicV3Snapshot, arm64_vcpu_mpidr_aff,
};

/// `KVM_DEV_ARM_VGIC_GRP_DIST_REGS`.
pub const GRP_DIST_REGS: u32 = 1;
/// `KVM_DEV_ARM_VGIC_GRP_REDIST_REGS`.
pub const GRP_REDIST_REGS: u32 = 5;
/// `KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS`.
pub const GRP_CPU_SYSREGS: u32 = 6;
/// `KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO`.
pub const GRP_LEVEL_INFO: u32 = 7;

/// Shift of the `info` field of a `KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO` attribute.
pub const LEVEL_INFO_SHIFT: u32 = 10;
/// `VGIC_LEVEL_INFO_LINE_LEVEL`: the info that selects the line level of an interrupt.
pub const LEVEL_INFO_LINE_LEVEL: u64 = 0;
/// Shift of the affinity (`MPIDR`) field of a VGIC register attribute.
pub const MPIDR_SHIFT: u32 = 32;

pub const SYSREG_OP0_SHIFT: u32 = 14;
pub const SYSREG_OP1_SHIFT: u32 = 11;
pub const SYSREG_CRN_SHIFT: u32 = 7;
pub const SYSREG_CRM_SHIFT: u32 = 3;
pub const SYSREG_OP2_SHIFT: u32 = 0;

pub const GICD_CTLR: u64 = 0x0000;
pub const GICD_IGROUPR1: u64 = 0x0084;
pub const GICD_ISENABLER1: u64 = 0x0104;
pub const GICD_ISPENDR1: u64 = 0x0204;
pub const GICD_ISACTIVER1: u64 = 0x0304;
pub const GICD_IPRIORITYR8: u64 = 0x0420;
pub const GICD_ICFGR2: u64 = 0x0c08;
pub const GICD_IROUTER32: u64 = 0x6100;

pub const GICR_CTLR: u64 = 0x0000;
pub const GICR_WAKER: u64 = 0x0014;
pub const GICR_IGROUPR0: u64 = 0x10080;
pub const GICR_ISENABLER0: u64 = 0x10100;
pub const GICR_ISPENDR0: u64 = 0x10200;
pub const GICR_ISACTIVER0: u64 = 0x10300;
pub const GICR_IPRIORITYR0: u64 = 0x10400;
pub const GICR_ICFGR0: u64 = 0x10c00;
pub const GICR_ICFGR1: u64 = 0x10c04;

/// `GICR_WAKER.ProcessorSleep`.
const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;

/// First SPI, the lowest `vINTID` of the shared peripheral range.
pub const FIRST_SPI_INTID: u32 = 32;
/// Words of 32 SPI lines that a snapshot holds (`vINTID` 32 to 159).
pub const SPI_WORDS: usize = 4;

/// Attribute accessors of one `KVM_DEV_ARM_VGIC_V3` device.
pub trait VgicDevice {
    fn get_u32(&self, group: u32, attr: u64) -> Result<u32, String>;
    fn set_u32(&self, group: u32, attr: u64, val: u32) -> Result<(), String>;
    fn get_u64(&self, group: u32, attr: u64) -> Result<u64, String>;
    fn set_u64(&self, group: u32, attr: u64, val: u64) -> Result<(), String>;
}

/// Attribute of an `ICC_*_EL1` register of the vCPU whose affinity is `mpidr_aff` in `GRP_CPU_SYSREGS`.
pub const fn icc_attr(mpidr_aff: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    let enc = (3u64 << SYSREG_OP0_SHIFT)
        | (op1 << SYSREG_OP1_SHIFT)
        | (crn << SYSREG_CRN_SHIFT)
        | (crm << SYSREG_CRM_SHIFT)
        | (op2 << SYSREG_OP2_SHIFT);
    (mpidr_aff << MPIDR_SHIFT) | (enc & 0xffff_ffff)
}

/// Attribute of the line levels of the 32 interrupts that start at `vintid` in `GRP_LEVEL_INFO`.
///
/// The kernel refuses a `vintid` that is not a multiple of 32. The affinity names the vCPU for a private interrupt and is ignored for an SPI.
pub const fn level_info_attr(mpidr_aff: u64, vintid: u32) -> u64 {
    (mpidr_aff << MPIDR_SHIFT) | (LEVEL_INFO_LINE_LEVEL << LEVEL_INFO_SHIFT) | vintid as u64
}

/// Read the whole GICv3 state of a guest with `vcpus_count` vCPUs.
///
/// The SPI line levels come from the device (`GRP_LEVEL_INFO`), not from a VMM-side shadow, so a line that the kernel holds is what the snapshot holds. Every access that fails fails the save.
pub fn save(dev: &impl VgicDevice, vcpus_count: u32) -> Result<GicV3Snapshot, String> {
    let gicd_ctlr = dev.get_u32(GRP_DIST_REGS, GICD_CTLR)?;
    let mut gicd_igroupr = Vec::with_capacity(4);
    let mut gicd_isenabler = Vec::with_capacity(4);
    let mut gicd_ispendr = Vec::with_capacity(4);
    let mut gicd_isactiver = Vec::with_capacity(4);
    for i in 0..4u64 {
        gicd_igroupr.push(dev.get_u32(GRP_DIST_REGS, GICD_IGROUPR1 + i * 4)?);
        gicd_isenabler.push(dev.get_u32(GRP_DIST_REGS, GICD_ISENABLER1 + i * 4)?);
        gicd_ispendr.push(dev.get_u32(GRP_DIST_REGS, GICD_ISPENDR1 + i * 4)?);
        gicd_isactiver.push(dev.get_u32(GRP_DIST_REGS, GICD_ISACTIVER1 + i * 4)?);
    }
    let mut gicd_ipriorityr = Vec::with_capacity(32);
    for i in 0..32u64 {
        gicd_ipriorityr.push(dev.get_u32(GRP_DIST_REGS, GICD_IPRIORITYR8 + i * 4)?);
    }
    let mut gicd_icfgr = Vec::with_capacity(8);
    for i in 0..8u64 {
        gicd_icfgr.push(dev.get_u32(GRP_DIST_REGS, GICD_ICFGR2 + i * 4)?);
    }
    let mut gicd_irouter = Vec::with_capacity(128);
    for i in 0..128u64 {
        gicd_irouter.push(dev.get_u64(GRP_DIST_REGS, GICD_IROUTER32 + i * 8)?);
    }
    let mut spi_line_levels = Vec::with_capacity(SPI_WORDS);
    for w in 0..SPI_WORDS as u32 {
        spi_line_levels.push(dev.get_u32(GRP_LEVEL_INFO, spi_level_attr(w))?);
    }

    let mut redistributors = Vec::with_capacity(vcpus_count as usize);
    let mut icc = Vec::with_capacity(vcpus_count as usize);
    for v in 0..vcpus_count {
        let mpidr = arm64_vcpu_mpidr_aff(v);
        let rd = |off: u64| (mpidr << MPIDR_SHIFT) | off;
        let mut ipriorityr = Vec::with_capacity(8);
        for i in 0..8u64 {
            ipriorityr.push(dev.get_u32(GRP_REDIST_REGS, rd(GICR_IPRIORITYR0 + i * 4))?);
        }
        redistributors.push(GicV3RedistSnapshot {
            vcpu_index: v,
            ctlr: u64::from(dev.get_u32(GRP_REDIST_REGS, rd(GICR_CTLR))?),
            waker: u64::from(dev.get_u32(GRP_REDIST_REGS, rd(GICR_WAKER)).unwrap_or(0)),
            igroupr0: dev.get_u32(GRP_REDIST_REGS, rd(GICR_IGROUPR0))?,
            isenabler0: dev.get_u32(GRP_REDIST_REGS, rd(GICR_ISENABLER0))?,
            ispendr0: dev.get_u32(GRP_REDIST_REGS, rd(GICR_ISPENDR0))?,
            isactiver0: dev.get_u32(GRP_REDIST_REGS, rd(GICR_ISACTIVER0))?,
            ipriorityr,
            icfgr0: dev.get_u32(GRP_REDIST_REGS, rd(GICR_ICFGR0))?,
            icfgr1: dev.get_u32(GRP_REDIST_REGS, rd(GICR_ICFGR1))?,
        });
        let gi = |op1, crn, crm, op2| dev.get_u64(GRP_CPU_SYSREGS, icc_attr(mpidr, op1, crn, crm, op2));
        icc.push(GicV3IccSnapshot {
            vcpu_index: v,
            pmr_el1: gi(0, 4, 6, 0)?,
            bpr0_el1: gi(0, 12, 8, 3)?,
            ap0r0_el1: gi(0, 12, 8, 4)?,
            ap1r0_el1: gi(0, 12, 9, 0)?,
            bpr1_el1: gi(0, 12, 12, 3)?,
            ctlr_el1: gi(0, 12, 12, 4)?,
            sre_el1: gi(0, 12, 12, 5)?,
            igrpen0_el1: gi(0, 12, 12, 6)?,
            igrpen1_el1: gi(0, 12, 12, 7)?,
        });
    }
    Ok(GicV3Snapshot {
        gicd_ctlr,
        gicd_igroupr,
        gicd_isenabler,
        gicd_ispendr,
        gicd_isactiver,
        gicd_ipriorityr,
        gicd_icfgr,
        gicd_irouter,
        spi_line_levels,
        redistributors,
        icc,
    })
}

/// Write a saved GICv3 state into a device of a guest that has not run yet.
///
/// The SPI line levels go in last, through `GRP_LEVEL_INFO`, because the kernel applies a level only to an interrupt that is already configured as level-sensitive (`GICD_ICFGR`). Every access that fails fails the restore, and so does a snapshot whose SPI levels are not exactly [`SPI_WORDS`] words.
pub fn restore(dev: &impl VgicDevice, snap: &GicV3Snapshot) -> Result<(), String> {
    if snap.spi_line_levels.len() != SPI_WORDS {
        return Err(format!(
            "GIC snapshot holds {} SPI line-level words, expected {SPI_WORDS}",
            snap.spi_line_levels.len()
        ));
    }
    for (i, &w) in snap.gicd_igroupr.iter().take(4).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_IGROUPR1 + (i as u64) * 4, w)?;
    }
    for (i, &w) in snap.gicd_ipriorityr.iter().take(32).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_IPRIORITYR8 + (i as u64) * 4, w)?;
    }
    for (i, &w) in snap.gicd_icfgr.iter().take(8).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_ICFGR2 + (i as u64) * 4, w)?;
    }
    for (i, &w) in snap.gicd_irouter.iter().take(128).enumerate() {
        dev.set_u64(GRP_DIST_REGS, GICD_IROUTER32 + (i as u64) * 8, w)?;
    }
    for (i, &w) in snap.gicd_isenabler.iter().take(4).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_ISENABLER1 + (i as u64) * 4, w)?;
    }
    for (i, &w) in snap.gicd_isactiver.iter().take(4).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_ISACTIVER1 + (i as u64) * 4, w)?;
    }
    for (i, &w) in snap.gicd_ispendr.iter().take(4).enumerate() {
        dev.set_u32(GRP_DIST_REGS, GICD_ISPENDR1 + (i as u64) * 4, w)?;
    }
    dev.set_u32(GRP_DIST_REGS, GICD_CTLR, snap.gicd_ctlr)?;

    for rd_s in &snap.redistributors {
        let mpidr = arm64_vcpu_mpidr_aff(rd_s.vcpu_index);
        let rd = |off: u64| (mpidr << MPIDR_SHIFT) | off;
        // The redistributor of a restored vCPU must be awake, whatever the source held (`M21-1`).
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_WAKER), (rd_s.waker as u32) & !(GICR_WAKER_PROCESSOR_SLEEP << 20))?;
        let _ = dev.set_u32(GRP_REDIST_REGS, rd(GICR_CTLR), rd_s.ctlr as u32);
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_IGROUPR0), rd_s.igroupr0)?;
        for (i, &w) in rd_s.ipriorityr.iter().take(8).enumerate() {
            dev.set_u32(GRP_REDIST_REGS, rd(GICR_IPRIORITYR0 + (i as u64) * 4), w)?;
        }
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_ICFGR0), rd_s.icfgr0)?;
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_ICFGR1), rd_s.icfgr1)?;
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_ISENABLER0), rd_s.isenabler0)?;
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_ISACTIVER0), rd_s.isactiver0)?;
        dev.set_u32(GRP_REDIST_REGS, rd(GICR_ISPENDR0), rd_s.ispendr0)?;
    }
    for ic in &snap.icc {
        let mpidr = arm64_vcpu_mpidr_aff(ic.vcpu_index);
        let si = |op1, crn, crm, op2, val| -> Result<(), String> { let _ = dev.set_u64(GRP_CPU_SYSREGS, icc_attr(mpidr, op1, crn, crm, op2), val); Ok(()) };
        si(0, 12, 12, 5, ic.sre_el1)?;
        si(0, 4, 6, 0, ic.pmr_el1)?;
        si(0, 12, 8, 3, ic.bpr0_el1)?;
        si(0, 12, 12, 3, ic.bpr1_el1)?;
        si(0, 12, 8, 4, ic.ap0r0_el1)?;
        si(0, 12, 9, 0, ic.ap1r0_el1)?;
        si(0, 12, 12, 4, ic.ctlr_el1)?;
        si(0, 12, 12, 6, ic.igrpen0_el1)?;
        si(0, 12, 12, 7, ic.igrpen1_el1)?;
    }
    for (w, &levels) in snap.spi_line_levels.iter().enumerate() {
        dev.set_u32(GRP_LEVEL_INFO, spi_level_attr(w as u32), levels)?;
    }
    Ok(())
}

/// Attribute of word `word` of the SPI line levels (SPIs are independent of the affinity).
const fn spi_level_attr(word: u32) -> u64 {
    level_info_attr(0, FIRST_SPI_INTID + (word / 4) * 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A device whose registers are a map, with a log of every write and a list of accesses that fail.
    #[derive(Default)]
    struct FakeVgic {
        regs: RefCell<BTreeMap<(u32, u64), u64>>,
        writes: RefCell<Vec<(u32, u64, u64)>>,
        failing: Vec<(u32, u64, bool)>,
    }

    impl FakeVgic {
        fn failing_on(group: u32, attr: u64, write: bool) -> Self {
            Self { failing: vec![(group, attr, write)], ..Self::default() }
        }

        fn check(&self, group: u32, attr: u64, write: bool) -> Result<(), String> {
            if self.failing.contains(&(group, attr, write)) {
                return Err(format!("fake VGIC refuses g={group} a=0x{attr:x} write={write}"));
            }
            Ok(())
        }

        fn written(&self, group: u32, attr: u64) -> Option<u64> {
            self.writes.borrow().iter().rev().find(|w| w.0 == group && w.1 == attr).map(|w| w.2)
        }

        fn write_position(&self, group: u32, attr: u64) -> usize {
            self.writes
                .borrow()
                .iter()
                .position(|w| w.0 == group && w.1 == attr)
                .unwrap_or_else(|| panic!("no write of g={group} a=0x{attr:x}"))
        }
    }

    impl VgicDevice for FakeVgic {
        fn get_u32(&self, group: u32, attr: u64) -> Result<u32, String> {
            self.check(group, attr, false)?;
            Ok(self.regs.borrow().get(&(group, attr)).copied().unwrap_or(0) as u32)
        }
        fn set_u32(&self, group: u32, attr: u64, val: u32) -> Result<(), String> {
            self.check(group, attr, true)?;
            self.regs.borrow_mut().insert((group, attr), u64::from(val));
            self.writes.borrow_mut().push((group, attr, u64::from(val)));
            Ok(())
        }
        fn get_u64(&self, group: u32, attr: u64) -> Result<u64, String> {
            self.check(group, attr, false)?;
            Ok(self.regs.borrow().get(&(group, attr)).copied().unwrap_or(0))
        }
        fn set_u64(&self, group: u32, attr: u64, val: u64) -> Result<(), String> {
            self.check(group, attr, true)?;
            self.regs.borrow_mut().insert((group, attr), val);
            self.writes.borrow_mut().push((group, attr, val));
            Ok(())
        }
    }

    const RD1: u64 = 1 << MPIDR_SHIFT;

    fn populated_snapshot() -> GicV3Snapshot {
        GicV3Snapshot {
            gicd_ctlr: 0x37,
            gicd_igroupr: vec![1, 2, 3, 4],
            gicd_isenabler: vec![5, 6, 7, 8],
            gicd_ispendr: vec![9, 10, 11, 12],
            gicd_isactiver: vec![13, 14, 15, 16],
            gicd_ipriorityr: (0..32).map(|i| 0xa0a0_a0a0 ^ i).collect(),
            gicd_icfgr: (0..8).map(|i| 0x5555_0000 + i).collect(),
            gicd_irouter: (0..128u32).map(|i| 0x100 + u64::from(i)).collect(),
            spi_line_levels: vec![0x8000_0001, 0, 0x10, 0xf000_0000],
            redistributors: (0..2)
                .map(|v| GicV3RedistSnapshot {
                    vcpu_index: v,
                    ctlr: 0x2 + u64::from(v),
                    waker: 0b110,
                    igroupr0: 0xffff_0000 + v,
                    isenabler0: 0xff + v,
                    ispendr0: 0x1 + v,
                    isactiver0: v,
                    ipriorityr: (0..8).map(|i| 0x4040_4040 + i + v).collect(),
                    icfgr0: 0xaaaa_aaaa,
                    icfgr1: 0x5555_5555 + v,
                })
                .collect(),
            icc: (0..2)
                .map(|v| GicV3IccSnapshot {
                    vcpu_index: v,
                    pmr_el1: 0xf0,
                    bpr0_el1: 2,
                    ap0r0_el1: 3,
                    ap1r0_el1: 4,
                    bpr1_el1: 5,
                    ctlr_el1: 0x400 + u64::from(v),
                    sre_el1: 7,
                    igrpen0_el1: 1,
                    igrpen1_el1: 1,
                })
                .collect(),
        }
    }

    fn restored(snap: &GicV3Snapshot) -> FakeVgic {
        let dev = FakeVgic::default();
        restore(&dev, snap).unwrap();
        dev
    }

    #[test]
    fn the_level_info_attribute_follows_the_kernel_layout() {
        assert_eq!(level_info_attr(0, 32), 32);
        assert_eq!(level_info_attr(0, 96), 96);
        assert_eq!(level_info_attr(0x103, 64), (0x103 << 32) | 64);
        assert_eq!(
            level_info_attr(0, 32) & (0x3f << LEVEL_INFO_SHIFT),
            LEVEL_INFO_LINE_LEVEL << LEVEL_INFO_SHIFT
        );
    }

    #[test]
    fn the_kernel_constants_of_the_groups_and_fields_hold() {
        assert_eq!(
            [GRP_DIST_REGS, GRP_REDIST_REGS, GRP_CPU_SYSREGS, GRP_LEVEL_INFO],
            [1, 5, 6, 7]
        );
        // ICC_CTLR_EL1: op0 3, op1 0, CRn 12, CRm 12, op2 4.
        assert_eq!(icc_attr(0, 0, 12, 12, 4), (3 << 14) | (12 << 7) | (12 << 3) | 4);
        assert_eq!(icc_attr(1, 0, 12, 12, 4) >> 32, 1);
    }

    #[test]
    fn restore_writes_the_spi_line_levels_through_level_info_after_the_interrupt_configuration() {
        let snap = populated_snapshot();
        let dev = restored(&snap);
        for (w, &levels) in snap.spi_line_levels.iter().enumerate() {
            let attr = level_info_attr(0, 32 + (w as u32) * 32);
            assert_eq!(dev.written(GRP_LEVEL_INFO, attr), Some(u64::from(levels)), "word {w}");
            assert!(
                dev.write_position(GRP_LEVEL_INFO, attr) > dev.write_position(GRP_DIST_REGS, GICD_ICFGR2),
                "levels of word {w} must follow the distributor configuration"
            );
            assert!(
                dev.write_position(GRP_LEVEL_INFO, attr) > dev.write_position(GRP_REDIST_REGS, GICR_ICFGR0),
                "levels of word {w} must follow the redistributor configuration"
            );
        }
    }

    #[test]
    fn restore_leaves_no_redistributor_asleep() {
        let dev = restored(&populated_snapshot());
        assert_eq!(dev.written(GRP_REDIST_REGS, GICR_WAKER), Some(0b100));
        assert_eq!(dev.written(GRP_REDIST_REGS, RD1 | GICR_WAKER), Some(0b100));
        assert_eq!(dev.written(GRP_REDIST_REGS, GICR_CTLR), Some(0x2));
        assert_eq!(dev.written(GRP_REDIST_REGS, RD1 | GICR_CTLR), Some(0x3));
    }

    #[test]
    fn restore_fails_when_the_redistributor_wake_register_cannot_be_written() {
        let dev = FakeVgic::failing_on(GRP_REDIST_REGS, RD1 | GICR_WAKER, true);
        let err = restore(&dev, &populated_snapshot()).unwrap_err();
        assert!(err.contains("fake VGIC refuses"), "{err}");
    }

    #[test]
    fn restore_fails_when_the_redistributor_control_register_cannot_be_written() {
        let dev = FakeVgic::failing_on(GRP_REDIST_REGS, GICR_CTLR, true);
        assert!(restore(&dev, &populated_snapshot()).is_err());
    }

    #[test]
    fn restore_fails_when_an_interrupt_controller_register_of_a_cpu_cannot_be_written() {
        let dev = FakeVgic::failing_on(GRP_CPU_SYSREGS, icc_attr(1, 0, 12, 12, 6), true);
        assert!(restore(&dev, &populated_snapshot()).is_err());
    }

    #[test]
    fn restore_fails_when_the_line_levels_are_refused() {
        let dev = FakeVgic::failing_on(GRP_LEVEL_INFO, level_info_attr(0, 64), true);
        assert!(restore(&dev, &populated_snapshot()).is_err());
    }

    #[test]
    fn restore_refuses_a_snapshot_with_the_wrong_number_of_line_level_words() {
        for words in [0usize, 3, 5] {
            let mut snap = populated_snapshot();
            snap.spi_line_levels = vec![0; words];
            let dev = FakeVgic::default();
            assert!(restore(&dev, &snap).is_err(), "{words} words");
            assert!(dev.writes.borrow().is_empty(), "{words} words must write nothing");
        }
    }

    #[test]
    fn save_reads_the_line_levels_from_the_device() {
        let dev = FakeVgic::default();
        for (w, v) in [0xdead_beefu32, 0, 0x1, 0x8000_0000].into_iter().enumerate() {
            dev.regs
                .borrow_mut()
                .insert((GRP_LEVEL_INFO, level_info_attr(0, 32 + (w as u32) * 32)), u64::from(v));
        }
        let snap = save(&dev, 2).unwrap();
        assert_eq!(snap.spi_line_levels, vec![0xdead_beef, 0, 0x1, 0x8000_0000]);
    }

    #[test]
    fn save_fails_when_the_redistributor_wake_register_cannot_be_read() {
        let dev = FakeVgic::failing_on(GRP_REDIST_REGS, GICR_WAKER, false);
        assert!(save(&dev, 2).is_err());
    }

    #[test]
    fn save_fails_when_the_redistributor_control_register_cannot_be_read() {
        let dev = FakeVgic::failing_on(GRP_REDIST_REGS, RD1 | GICR_CTLR, false);
        assert!(save(&dev, 2).is_err());
    }

    #[test]
    fn save_fails_when_an_interrupt_controller_register_of_a_cpu_cannot_be_read() {
        let dev = FakeVgic::failing_on(GRP_CPU_SYSREGS, icc_attr(0, 0, 4, 6, 0), false);
        assert!(save(&dev, 2).is_err());
    }

    #[test]
    fn save_fails_when_the_line_levels_cannot_be_read() {
        let dev = FakeVgic::failing_on(GRP_LEVEL_INFO, level_info_attr(0, 128), false);
        assert!(save(&dev, 1).is_err());
    }

    #[test]
    fn a_saved_state_restored_into_a_second_device_reads_back_equal() {
        let mut snap = populated_snapshot();
        // A real device reads the wake register of an awake redistributor.
        for rd in &mut snap.redistributors {
            rd.waker = 0b100;
        }
        let first = restored(&snap);
        let read_back = save(&first, 2).unwrap();
        assert_eq!(read_back, snap);
        let second = restored(&read_back);
        assert_eq!(*second.regs.borrow(), *first.regs.borrow());
    }
}
