//! Contract 7: the interrupt controller of a KVM guest is saved and restored whole, or the save or the restore fails.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use fabric_linux_ffi::kvm_vgic::{
    GICD_ICFGR2, GICR_WAKER, GRP_DIST_REGS, GRP_LEVEL_INFO, GRP_REDIST_REGS, VgicDevice, restore, save,
};

const VCPUS: u32 = 2;
/// `GICR_WAKER.ProcessorSleep`.
const PROCESSOR_SLEEP: u64 = 1 << 1;

/// The controller of a guest. It takes a line level only for an interrupt that is configured, as KVM does.
#[derive(Default)]
struct Controller {
    registers: RefCell<BTreeMap<(u32, u64), u64>>,
    /// Whether a register that has not been written holds a value that no other has, and not zero.
    ran: bool,
    accesses: Cell<usize>,
    /// The access that fails.
    fails: Option<usize>,
}

impl Controller {
    fn access(&self) -> Result<(), String> {
        let access = self.accesses.replace(self.accesses.get() + 1);
        if self.fails == Some(access) { Err(format!("access {access}")) } else { Ok(()) }
    }

    fn read(&self, group: u32, register: u64) -> Result<u64, String> {
        self.access()?;
        if let Some(written) = self.registers.borrow().get(&(group, register)) {
            return Ok(*written);
        }
        let (vcpu, offset) = (register >> 32, register & 0xffff_ffff);
        Ok(if !self.ran {
            0
        } else if group == GRP_REDIST_REGS && offset == GICR_WAKER {
            PROCESSOR_SLEEP
        } else {
            (u64::from(group) << 28) | (vcpu << 24) | offset
        })
    }

    fn write(&self, group: u32, register: u64, value: u64) -> Result<(), String> {
        self.access()?;
        let mut registers = self.registers.borrow_mut();
        if group != GRP_LEVEL_INFO || registers.contains_key(&(GRP_DIST_REGS, GICD_ICFGR2)) {
            registers.insert((group, register), value);
        }
        Ok(())
    }
}

impl VgicDevice for Controller {
    fn get_u32(&self, group: u32, attr: u64) -> Result<u32, String> {
        self.read(group, attr).map(|value| value as u32)
    }

    fn set_u32(&self, group: u32, attr: u64, val: u32) -> Result<(), String> {
        self.write(group, attr, val.into())
    }

    fn get_u64(&self, group: u32, attr: u64) -> Result<u64, String> {
        self.read(group, attr)
    }

    fn set_u64(&self, group: u32, attr: u64, val: u64) -> Result<(), String> {
        self.write(group, attr, val)
    }
}

/// The controller of a guest that has run. Its vCPUs sleep.
fn ran() -> Controller {
    Controller { ran: true, ..Controller::default() }
}

#[test]
fn every_register_and_line_level_comes_back_and_no_vcpu_sleeps() {
    let mut saved = save(&ran(), VCPUS).unwrap();
    assert!(saved.spi_line_levels.iter().all(|levels| *levels != 0));
    let target = Controller::default();
    restore(&target, &saved).unwrap();
    for redistributor in &mut saved.redistributors {
        assert_eq!(redistributor.waker, PROCESSOR_SLEEP);
        redistributor.waker = 0;
    }
    assert_eq!(save(&target, VCPUS), Ok(saved));
}

#[test]
fn no_access_that_fails_is_passed_over() {
    let source = ran();
    let saved = save(&source, VCPUS).unwrap();
    for access in 0..source.accesses.get() {
        let source = Controller { fails: Some(access), ..ran() };
        assert_eq!(save(&source, VCPUS), Err(format!("access {access}")));
    }
    let target = Controller::default();
    restore(&target, &saved).unwrap();
    for access in 0..target.accesses.get() {
        let target = Controller { fails: Some(access), ..Controller::default() };
        assert_eq!(restore(&target, &saved), Err(format!("access {access}")));
    }
}
