#![forbid(unsafe_code)]
//! Isolated per-VM `fabric-vmm-worker` process hosting one unified `core.vmm` ARM64 microVM
//! (`kvm` on Linux ARM64, `Hypervisor.framework` on macOS ARM64).

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(unix)]
use fabric_vmm::core_vmm::{CoreVmmInstance, CoreVmmWorkerReq, CoreVmmWorkerResp};

#[cfg(unix)]
fn read_frame(s: &mut UnixStream) -> Option<Vec<u8>> {
    let mut len_b = [0u8; 4];
    s.read_exact(&mut len_b).ok()?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).ok()?;
    Some(buf)
}

#[cfg(unix)]
fn write_frame(s: &mut UnixStream, resp: &CoreVmmWorkerResp) {
    if let Ok(bytes) = minicbor::to_vec(resp) {
        let _ = s.write_all(&(bytes.len() as u32).to_le_bytes());
        let _ = s.write_all(&bytes);
        let _ = s.flush();
    }
}

#[cfg(unix)]
fn handle_req(inst: &mut Option<CoreVmmInstance>, req: CoreVmmWorkerReq) -> (CoreVmmWorkerResp, bool) {
    match req {
        CoreVmmWorkerReq::Ping => (CoreVmmWorkerResp::Ack, false),
        CoreVmmWorkerReq::HostProfile => match CoreVmmInstance::probe_host_profile() {
            Ok(p) => (CoreVmmWorkerResp::HostProfile(p), false),
            Err(e) => (CoreVmmWorkerResp::Error(e), false),
        },
        CoreVmmWorkerReq::Boot { spec } => match CoreVmmInstance::boot(&spec) {
            Ok(vm) => {
                *inst = Some(vm);
                (CoreVmmWorkerResp::Ack, false)
            }
            Err(e) => (CoreVmmWorkerResp::Error(e), false),
        },
        CoreVmmWorkerReq::Pause => match inst {
            Some(vm) => {
                vm.pause();
                (CoreVmmWorkerResp::Ack, false)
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
        CoreVmmWorkerReq::Snapshot { out_dir } => match inst {
            Some(vm) => match vm.snapshot_to_dir(Path::new(&out_dir)) {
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
        CoreVmmWorkerReq::Restore {
            snap_dir,
            spec,
            resume,
        } => match CoreVmmInstance::restore(&spec, Path::new(&snap_dir), resume) {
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
        CoreVmmWorkerReq::Shutdown => {
            if let Some(mut vm) = inst.take() {
                vm.shutdown();
            }
            (CoreVmmWorkerResp::Ack, true)
        }
        CoreVmmWorkerReq::DumpRamLive { out_path } => match inst {
            Some(vm) => match vm.dump_ram_live(Path::new(&out_path)) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::TakeDirtyRamDelta { out_path } => match inst {
            Some(vm) => match vm.take_dirty_ram_delta(Path::new(&out_path)) {
                Ok((page_count, bytes)) => (
                    CoreVmmWorkerResp::DirtyDeltaDone { page_count, bytes },
                    false,
                ),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::SnapshotDelta {
            out_dir,
            resume_after,
            full_ram,
        } => match inst {
            Some(vm) => match vm.snapshot_delta_to_dir(Path::new(&out_dir), resume_after, full_ram) {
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
        CoreVmmWorkerReq::AttachShare { name, source, read_only } => match inst {
            Some(vm) => match vm.shares().attach(&name, Path::new(&source), read_only) {
                Ok(()) => (CoreVmmWorkerResp::Ack, false),
                Err(e) => (CoreVmmWorkerResp::Error(e), false),
            },
            None => (CoreVmmWorkerResp::Error("no active VM".into()), false),
        },
        CoreVmmWorkerReq::DetachShare { name } => match inst {
            Some(vm) => match vm.shares().detach(&name) {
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
        println!("usage: fabric-vmm-worker --api-socket <path> | --host-profile");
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
        let mut sock_path: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--api-socket" && i + 1 < args.len() {
                sock_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            } else {
                i += 1;
            }
        }
        let Some(sock) = sock_path else {
            eprintln!("usage: fabric-vmm-worker --api-socket <path>");
            return ExitCode::from(2);
        };
        let _ = std::fs::remove_file(&sock);
        let listener = match UnixListener::bind(&sock) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("bind {}: {e}", sock.display());
                return ExitCode::FAILURE;
            }
        };
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
        }
        let mut inst: Option<CoreVmmInstance> = None;
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            let Some(raw) = read_frame(&mut s) else { continue };
            let req = match minicbor::decode::<CoreVmmWorkerReq>(&raw) {
                Ok(r) => r,
                Err(e) => {
                    write_frame(&mut s, &CoreVmmWorkerResp::Error(format!("decode: {e}")));
                    continue;
                }
            };
            let (resp, stop) = handle_req(&mut inst, req);
            write_frame(&mut s, &resp);
            if stop {
                break;
            }
        }
        let _ = std::fs::remove_file(&sock);
        ExitCode::SUCCESS
    }
    #[cfg(not(unix))]
    {
        eprintln!("fabric-vmm-worker requires a Unix host (Linux KVM or macOS HVF)");
        ExitCode::FAILURE
    }
}
