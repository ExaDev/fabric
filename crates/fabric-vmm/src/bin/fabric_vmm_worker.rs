#![forbid(unsafe_code)]
//! Isolated per-VM `fabric-vmm-worker` process hosting one unified `core.vmm` ARM64 microVM
//! (`kvm` on Linux ARM64, `Hypervisor.framework` on macOS ARM64).

#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::process::ExitCode;

#[cfg(unix)]
use fabric_vmm::core_vmm::jail;
#[cfg(unix)]
use fabric_vmm::core_vmm::requests::{HostFile, HostFiles, receive_request, write_frame};
#[cfg(unix)]
use fabric_vmm::core_vmm::{CoreVmmInstance, CoreVmmWorkerReq, CoreVmmWorkerResp};

const USAGE: &str = "usage: fabric-vmm-worker <socket, where the standard input is one that takes requests> | --host-profile";

/// The socket on which `fabricd` sends requests. It is the standard input, so that this process binds no path.
#[cfg(unix)]
fn requests_socket() -> std::io::Result<UnixListener> {
    let listener = UnixListener::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    // Fails for what is no Unix socket.
    listener.local_addr()?;
    Ok(listener)
}

#[cfg(unix)]
fn handle_req(
    inst: &mut Option<CoreVmmInstance>,
    req: CoreVmmWorkerReq,
    mut files: HostFiles,
) -> (CoreVmmWorkerResp, bool) {
    match req {
        CoreVmmWorkerReq::Ping => (CoreVmmWorkerResp::Ack, false),
        CoreVmmWorkerReq::HostProfile => {
            let profile = match inst {
                Some(vm) => Ok(vm.host_profile().clone()),
                None => CoreVmmInstance::probe_host_profile(),
            };
            match profile {
                Ok(p) => (CoreVmmWorkerResp::HostProfile(Box::new(p)), false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            }
        }
        CoreVmmWorkerReq::Boot { spec } => match CoreVmmInstance::boot(&spec, files) {
            Ok(vm) => {
                *inst = Some(vm);
                (CoreVmmWorkerResp::Ack, false)
            }
            Err(e) => (CoreVmmWorkerResp::Error(e), false),
        },
        CoreVmmWorkerReq::Pause => match inst {
            Some(vm) => {
                let paused = vm.pause_checked();
                (paused.map_or_else(CoreVmmWorkerResp::Error, |()| CoreVmmWorkerResp::Ack), false)
            }
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::Resume => match inst {
            Some(vm) => {
                vm.resume();
                (CoreVmmWorkerResp::Ack, false)
            }
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::EnableDirtyLog => match inst {
            Some(vm) => match vm.enable_dirty_log() {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::TakeDirtyRamPages => match inst {
            Some(vm) => match vm.take_dirty_4kb_pages() {
                Ok(p) => (CoreVmmWorkerResp::DirtyPages(p), false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::Snapshot { .. } => match inst {
            Some(vm) => match vm.snapshot(files) {
                Ok((state_bytes, ram_bytes, snapshot)) => (
                    CoreVmmWorkerResp::SnapshotDone {
                        state_bytes,
                        ram_bytes,
                        snapshot: Box::new(snapshot),
                    },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::Restore { spec, resume, generation, .. } => match CoreVmmInstance::restore(&spec, files, resume, generation) {
            Ok(vm) => {
                *inst = Some(vm);
                (CoreVmmWorkerResp::Ack, false)
            }
            Err(e) => (CoreVmmWorkerResp::Error(e), false),
        },
        CoreVmmWorkerReq::TestLevel0Paging { offset_bytes } => match inst {
            Some(vm) => match vm.test_level0_paging(offset_bytes) {
                Ok((evicted, fault_ins, roundtrip_ok, detail)) => (
                    CoreVmmWorkerResp::PagingReport {
                        evicted,
                        fault_ins,
                        roundtrip_ok,
                        detail,
                    },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::SetShadowLiveActive { active } => match inst {
            Some(vm) => {
                vm.set_shadow_live_active(active);
                (CoreVmmWorkerResp::Ack, false)
            }
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::TakeWorkspaceChanges => match inst {
            Some(vm) => (CoreVmmWorkerResp::WorkspaceChanges(vm.workspace_log().take().into_paths()), false),
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::Shutdown => {
            if let Some(mut vm) = inst.take() {
                vm.shutdown();
            }
            (CoreVmmWorkerResp::Ack, true)
        }
        CoreVmmWorkerReq::DumpRamLive { .. } => match inst {
            Some(vm) => match vm.dump_ram_live(files) {
                Ok(free_page_bytes) => (CoreVmmWorkerResp::RamDumped { free_page_bytes }, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::TakeDirtyRamDelta { .. } => match inst {
            Some(vm) => match vm.take_dirty_ram_delta(files) {
                Ok((page_count, bytes)) => (
                    CoreVmmWorkerResp::DirtyDeltaDone { page_count, bytes },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::SnapshotDelta { resume_after, full_ram, .. } => match inst {
            Some(vm) => match vm.snapshot_delta(files, resume_after, full_ram) {
                Ok((state_bytes, ram_bytes, snapshot)) => (
                    CoreVmmWorkerResp::SnapshotDone {
                        state_bytes,
                        ram_bytes,
                        snapshot: Box::new(snapshot),
                    },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::ResizeMemory { target_memory_bytes } => match inst {
            Some(vm) => match vm.resize_memory(target_memory_bytes) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::SetBalloon { inflate_bytes } => match inst {
            Some(vm) => match vm.set_balloon_bytes(inflate_bytes) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::MemoryStatus => match inst {
            Some(vm) => match vm.memory_status() {
                Ok((base_bytes, plugged_bytes, requested_bytes, max_bytes, balloon_bytes)) => (
                    CoreVmmWorkerResp::MemoryStatus {
                        base_bytes,
                        plugged_bytes,
                        requested_bytes,
                        max_bytes,
                        balloon_bytes,
                    },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::AttachShare { name, read_only, .. } => match inst {
            Some(vm) => {
                let attached = files
                    .tree(HostFile::Share)
                    .and_then(|source| vm.shares().attach(&name, source, read_only));
                match attached {
                    Ok(()) => (CoreVmmWorkerResp::Ack, false),
                    Err(e) => (CoreVmmWorkerResp::Error(e), false),
                }
            }
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::HoldFrames { change } => match inst {
            Some(vm) => {
                vm.frames().change(change);
                (CoreVmmWorkerResp::Ack, false)
            }
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::DetachShare { name } => match inst {
            Some(vm) => match vm.shares().detach(&name) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::SetCpuBudget { active_vcpus } => match inst {
            Some(vm) => match vm.set_active_vcpus(active_vcpus) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if let Err(err) = fabric_macos_ffi::clock::register_continuous_clock() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.get(1).map(String::as_str), Some("--version" | "-V")) {
        println!("fabric-vmm-worker {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    // A diagnostic for the tests that check each binary's startup.
    if matches!(args.get(1).map(String::as_str), Some("--print-clock-source")) {
        println!("{}", fabric_schema::clock::clock_source_name());
        return ExitCode::SUCCESS;
    }
    if matches!(args.get(1).map(String::as_str), Some("--help" | "-h")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    // Writes the `core.vmm` profile of this host as CBOR to standard output, for the daemon that decides which hosts a microVM may move between. The worker is the process that touches the hypervisor, so it is the one that reads the profile.
    #[cfg(unix)]
    if matches!(args.get(1).map(String::as_str), Some("--host-profile")) {
        return match CoreVmmInstance::probe_host_profile()
            .and_then(|profile| minicbor::to_vec(&profile).map_err(|e| format!("encode host profile: {e}")))
        {
            Ok(bytes) => match std::io::stdout().write_all(&bytes) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("write host profile: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("host profile: {e}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(unix)]
    {
        let listener = match requests_socket() {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("{USAGE}: {e}");
                return ExitCode::from(2);
            }
        };
        // The guest is in a process that reaches nothing of the host but what it is given, or in none.
        if let Err(e) = jail::enter() {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
        let mut inst: Option<CoreVmmInstance> = None;
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            let (resp, stop) = match receive_request(&mut s) {
                Ok((req, files)) => handle_req(&mut inst, req, files),
                Err(e) => (CoreVmmWorkerResp::Error(format!("receive a request: {e}")), false),
            };
            // Fails if the sender has gone, which changes nothing for the VM.
            let _ = write_frame(&mut s, &resp);
            if stop {
                break;
            }
        }
        ExitCode::SUCCESS
    }
    #[cfg(not(unix))]
    {
        eprintln!("fabric-vmm-worker requires a Unix host (Linux KVM or macOS HVF)");
        ExitCode::FAILURE
    }
}
