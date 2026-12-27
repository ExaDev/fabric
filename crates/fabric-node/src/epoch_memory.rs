//! The memory and the state of a `core.kvm` VM under `shadow_live`, as they are at one moment.

use std::fs::File;
use std::io;

use fabric_traits::{FabricError, FabricResult};
use fabric_vmm::cloud_hypervisor::CloudHypervisorDriver;
use fabric_vmm::departing_vm::{DepartingVm, Page, Sent};
use fabric_vmm::written_pages::WrittenPages;

use crate::daemon_m20::RamPageEntry;
use crate::shadow_epoch::Unacknowledged;

/// The `config.json` and the `state.json` of a snapshot.
pub(crate) struct VmDocuments {
    pub config_json: Vec<u8>,
    pub state_json: Vec<u8>,
}

/// Which pages the shadow has. It starts with zeros for all of the memory.
#[derive(Default)]
pub(crate) struct EpochMemory {
    /// `None` before the first epoch, and after a failure that lost it.
    written: Option<WrittenPages>,
    /// Whether the shadow may have been sent something.
    has_begun: bool,
}

impl EpochMemory {
    /// Pause the VM, and add the pages that were written since the last call to `changes`. When none of the memory is known, most of it is read before the VM is paused.
    ///
    /// # Errors
    ///
    /// When the VMM or the kernel does not tell. The VM may run then, and the next call reads all of the memory.
    pub(crate) async fn capture(
        &mut self,
        driver: &CloudHypervisorDriver,
        vm_id: [u8; 16],
        changes: &mut Unacknowledged,
    ) -> FabricResult<VmDocuments> {
        let vmm = driver
            .child_pid(vm_id)
            .await?
            .ok_or_else(|| FabricError::InvalidState("a VM without its VMM".into()))?;
        let mut vm = driver.show_vm(vm_id).await?;
        match self.capture_from(&mut vm, vmm, changes).await {
            Ok(documents) => {
                driver.wait_until_paused(vm_id).await?;
                Ok(documents)
            }
            Err(e) => {
                // Without the connection, the VMM lets the VM run again.
                drop(vm);
                Err(driver.after_failed_departure(vm_id, e).await)
            }
        }
    }

    async fn capture_from(
        &mut self,
        vm: &mut DepartingVm,
        vmm: u32,
        changes: &mut Unacknowledged,
    ) -> FabricResult<VmDocuments> {
        let Sent::Config(config_json) = vm.next().await? else {
            return Err(FabricError::InvalidState("a VM without its configuration".into()));
        };
        let files = vm.take_files()?;
        let written = self.before_pause(vmm, files, changes).await?;
        vm.accept().await?;
        let Sent::State(state_json) = vm.next().await? else {
            return Err(FabricError::InvalidState("a VM without its state".into()));
        };
        self.written = Some(take(written, changes).await?);
        vm.accept().await?;
        let Sent::Complete = vm.next().await? else {
            return Err(FabricError::InvalidState("a VM that goes on after its state".into()));
        };
        vm.accept().await?;
        Ok(VmDocuments { config_json, state_json })
    }

    /// Get ready to read `files`, the memory of the guest of `vmm`, while that may still run. Memory of which something is known is not read here, because [`WrittenPages::take`] could miss a write to it for good.
    async fn before_pause(&mut self, vmm: u32, files: Vec<(u64, File)>, changes: &mut Unacknowledged) -> FabricResult<WrittenPages> {
        let known = self.written.take();
        let has_zeros = !std::mem::replace(&mut self.has_begun, true);
        match in_background(move || find_again(known, &files).map(|known| known.ok_or(files))).await? {
            Ok(known) => Ok(known),
            Err(files) => {
                let all = in_background(move || {
                    let mut all = WrittenPages::new(vmm, files)?;
                    if !has_zeros {
                        all.forget_receiver();
                    }
                    Ok(all)
                });
                take(all.await?, changes).await
            }
        }
    }
}

/// What is known of the memory, unless the VM has other memory than `files` by now.
fn find_again(known: Option<WrittenPages>, files: &[(u64, File)]) -> io::Result<Option<WrittenPages>> {
    let Some(mut written) = known else { return Ok(None) };
    if !written.is_of(files)? {
        return Ok(None);
    }
    written.find_processes()?;
    Ok(Some(written))
}

async fn take(mut written: WrittenPages, changes: &mut Unacknowledged) -> FabricResult<WrittenPages> {
    let (written, pages): (_, Vec<Page>) = in_background(move || {
        let pages = written.take()?;
        Ok((written, pages))
    })
    .await?;
    changes.add_ram_pages(pages.into_iter().map(|(page_index, data)| RamPageEntry { page_index, data }).collect());
    Ok(written)
}

async fn in_background<T: Send + 'static>(work: impl FnOnce() -> io::Result<T> + Send + 'static) -> FabricResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| FabricError::Transport(format!("join the reader of the memory of a VM: {e}")))?
        .map_err(|e| FabricError::Transport(format!("read the memory of a VM: {e}")))
}

/// Linux marks written pages on x86-64, and not on ARM64.
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::AsRawFd;
    use std::process::{Child, ChildStdout, Command, Stdio};

    use fabric_vmm::departing_vm::PAGE_BYTES;

    use super::*;

    /// Maps the file in its argument, and answers each line `<page> <byte>` once it has written that byte to that page.
    const VMM: &str = r#"
import mmap, sys
file = open(sys.argv[1], "r+b")
memory = mmap.mmap(file.fileno(), 0)
print("up", flush=True)
for line in sys.stdin:
    page, byte = map(int, line.split())
    memory[page * 4096] = byte
    print("written", flush=True)
"#;

    struct Vmm {
        process: Child,
        answers: BufReader<ChildStdout>,
        memory: File,
    }

    impl Vmm {
        fn new(pages: usize) -> Self {
            let memory = File::from(rustix::fs::memfd_create("guest", rustix::fs::MemfdFlags::CLOEXEC).unwrap());
            memory.set_len((pages * PAGE_BYTES) as u64).unwrap();
            let mut process = Command::new("python3")
                .args(["-c", VMM, &format!("/proc/{}/fd/{}", std::process::id(), memory.as_raw_fd())])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let answers = BufReader::new(process.stdout.take().unwrap());
            let mut vmm = Self { process, answers, memory };
            vmm.is_done();
            vmm
        }

        fn is_done(&mut self) {
            assert_ne!(self.answers.read_line(&mut String::new()).unwrap(), 0, "the process has ended");
        }

        fn write(&mut self, page: usize, byte: u8) {
            writeln!(self.process.stdin.as_mut().unwrap(), "{page} {byte}").unwrap();
            self.is_done();
        }

        fn files(&self) -> Vec<(u64, File)> {
            vec![(0, self.memory.try_clone().unwrap())]
        }
    }

    impl Drop for Vmm {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    /// The pages in `changes`, each with its first byte, which the shadow has from now on.
    fn sent(changes: &mut Unacknowledged) -> Vec<(u64, u8)> {
        let pages = changes.frames(usize::MAX).flat_map(|part| part.ram_pages).map(|page| (page.page_index, page.data[0])).collect();
        changes.acknowledge();
        pages
    }

    #[tokio::test]
    async fn memory_that_is_known_is_read_only_once_the_vm_is_paused() {
        let mut vmm = Vmm::new(3);
        let (mut memory, mut changes) = (EpochMemory::default(), Unacknowledged::default());
        vmm.write(1, 10);
        let written = memory.before_pause(vmm.process.id(), vmm.files(), &mut changes).await.unwrap();
        // Nothing was known, so most of the memory goes ahead of the pause.
        assert_eq!(sent(&mut changes), [(1, 10)]);
        vmm.write(2, 20);
        memory.written = Some(take(written, &mut changes).await.unwrap());
        assert_eq!(sent(&mut changes), [(2, 20)]);

        vmm.write(1, 11);
        let written = memory.before_pause(vmm.process.id(), vmm.files(), &mut changes).await.unwrap();
        assert!(sent(&mut changes).is_empty());
        take(written, &mut changes).await.unwrap();
        assert_eq!(sent(&mut changes), [(1, 11)]);
    }

    #[tokio::test]
    async fn after_a_failed_epoch_a_page_that_became_zero_is_sent() {
        let mut vmm = Vmm::new(2);
        let (mut memory, mut changes) = (EpochMemory::default(), Unacknowledged::default());
        vmm.write(1, 10);
        // The epoch goes no further than this, so what it knew is lost.
        drop(memory.before_pause(vmm.process.id(), vmm.files(), &mut changes).await.unwrap());
        assert_eq!(sent(&mut changes), [(1, 10)]);
        vmm.write(1, 0);
        memory.before_pause(vmm.process.id(), vmm.files(), &mut changes).await.unwrap();
        assert!(sent(&mut changes).contains(&(1, 0)));
    }
}
