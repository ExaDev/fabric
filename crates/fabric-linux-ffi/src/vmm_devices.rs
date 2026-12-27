//! The device files of a VMM. Its process opens them before it enters the jail, from which it reaches no path.

use std::fs::OpenOptions;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::OnceLock;

/// A device file that is opened once. Why it could not be is told to each caller that needs it.
struct Device {
    path: &'static str,
    opened: OnceLock<Result<OwnedFd, String>>,
}

impl Device {
    const fn new(path: &'static str) -> Self {
        Self { path, opened: OnceLock::new() }
    }

    fn get(&self) -> Result<BorrowedFd<'_>, String> {
        let opened = self.opened.get_or_init(|| match OpenOptions::new().read(true).write(true).open(self.path) {
            Ok(device) => Ok(device.into()),
            Err(e) => Err(format!("open {}: {e}", self.path)),
        });
        opened.as_ref().map(AsFd::as_fd).map_err(Clone::clone)
    }
}

static KVM: Device = Device::new("/dev/kvm");
static USERFAULTFD: Device = Device::new("/dev/userfaultfd");

/// Open the devices, and read what the files of the host tell about it. A process that lacks some of it still does what does not need it.
pub fn open() {
    for device in [&KVM, &USERFAULTFD] {
        // Whoever needs the device is told why it is absent.
        let _ = device.get();
    }
    // The same goes for the identity of the host.
    let _ = crate::host_identity::host_identity();
}

/// `/dev/kvm`.
///
/// # Errors
///
/// Why this process could not open it.
pub fn kvm() -> Result<BorrowedFd<'static>, String> {
    KVM.get()
}

/// `/dev/userfaultfd`, which gives whoever may open it a descriptor that sees the faults of the kernel too.
///
/// # Errors
///
/// Why this process could not open it.
pub fn userfaultfd() -> Result<BorrowedFd<'static>, String> {
    USERFAULTFD.get()
}
