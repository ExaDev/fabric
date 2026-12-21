//! Pure-Rust loader for the compiled `sockbridge-ebpf.o` ELF object packed at
//! `/lib/fabric/sockbridge-ebpf.o`, keeping `#![forbid(unsafe_code)]` in `fabric-guest-init`.

pub const SOCKBRIDGE_EBPF_OBJ_PATH: &str = "/lib/fabric/sockbridge-ebpf.o";
pub const SOCKBRIDGE_EBPF_STATUS_PATH: &str = "/run/fabric/sockbridge-ebpf.json";
pub const SOCKBRIDGE_BPF_PIN_DIR: &str = "/sys/fs/bpf/fabric";
pub const ROOT_CGROUP_PATH: &str = "/sys/fs/cgroup";

/// Check whether `bpf` is listed in `/sys/kernel/security/lsm`.
pub fn parse_bpf_lsm_active(contents: &str) -> bool {
    contents.split(',').any(|tok| tok.trim() == "bpf")
}

/// Snapshot of loaded `sockbridge` eBPF state written to `/run/fabric/sockbridge-ebpf.json`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EbpfTelemetry {
    pub loaded: bool,
    pub mode: String,
    pub lsm_active: bool,
    pub attached_programs: Vec<String>,
    pub established_socks: i64,
    pub unix_events: u64,
    pub reserved_ports: Vec<u16>,
    pub error: Option<String>,
}

#[cfg(target_os = "linux")]
mod linux_ebpf {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use aya::maps::{HashMap, PerCpuArray, RingBuf};
    use aya::programs::{CgroupAttachMode, CgroupSock, CgroupSockopt, FEntry, FExit, Lsm, SockOps};
    use aya::{Btf, Ebpf};

    const COUNTER_ESTABLISHED: u32 = 0;
    const UNIX_EVENT_SIZE: usize = 128;

    static DESIRED_RESERVED: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();

    fn reserved_slot() -> &'static Mutex<BTreeSet<u16>> {
        DESIRED_RESERVED.get_or_init(|| Mutex::new(BTreeSet::new()))
    }

    pub fn set_reserved_ports(ports: BTreeSet<u16>) {
        if let Ok(mut g) = reserved_slot().lock() {
            *g = ports;
        }
    }

    fn write_status(t: &EbpfTelemetry) {
        let _ = fs::create_dir_all("/run/fabric");
        if let Ok(s) = serde_json::to_string_pretty(t) {
            let _ = fs::write(SOCKBRIDGE_EBPF_STATUS_PATH, format!("{s}\n"));
        }
    }

    fn load_and_attach_once() -> Result<(Ebpf, Vec<String>, bool), String> {
        let obj_path = ["/run/fabric/lib/sockbridge-ebpf.o", SOCKBRIDGE_EBPF_OBJ_PATH]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .ok_or_else(|| format!("missing sockbridge-ebpf.o (checked /run/fabric/lib and {SOCKBRIDGE_EBPF_OBJ_PATH})"))?;
        let mut ebpf =
            Ebpf::load_file(obj_path).map_err(|e| format!("Ebpf::load_file({obj_path}): {e}"))?;
        let btf = Btf::from_sys_fs().map_err(|e| format!("Btf::from_sys_fs: {e}"))?;
        let cg_file =
            File::open(ROOT_CGROUP_PATH).map_err(|e| format!("open {ROOT_CGROUP_PATH}: {e}"))?;
        let mut attached = Vec::new();

        macro_rules! cg_prog {
            ($name:literal, $ty:ty) => {{
                let prog: &mut $ty = ebpf
                    .program_mut($name)
                    .ok_or_else(|| format!("missing program {}", $name))?
                    .try_into()
                    .map_err(|e| format!("cast {}: {e}", $name))?;
                prog.load().map_err(|e| format!("load {}: {e}", $name))?;
                prog.attach(&cg_file, CgroupAttachMode::AllowOverride)
                    .map_err(|e| format!("attach {}: {e}", $name))?;
                attached.push($name.to_string());
            }};
        }

        cg_prog!("sb_sockops", SockOps);
        cg_prog!("sb_setsockopt", CgroupSockopt);
        cg_prog!("sb_post_bind4", CgroupSock);
        cg_prog!("sb_post_bind6", CgroupSock);
        cg_prog!("sb_sock_release", CgroupSock);

        let lsm_active = fs::read_to_string("/sys/kernel/security/lsm")
            .map(|s| parse_bpf_lsm_active(&s))
            .unwrap_or(false);
        let mut lsm_attached = false;
        if lsm_active {
            if let Some(p) = ebpf.program_mut("sb_socket_bind") {
                if let Ok(lsm) = <&mut Lsm>::try_from(p) {
                    if lsm.load("socket_bind", &btf).is_ok() && lsm.attach().is_ok() {
                        attached.push("sb_socket_bind".to_string());
                        lsm_attached = true;
                    }
                }
            }
        }

        if let Some(p) = ebpf.program_mut("sb_unix_bind") {
            if let Ok(fexit) = <&mut FExit>::try_from(p) {
                if fexit.load("unix_bind", &btf).is_ok() && fexit.attach().is_ok() {
                    attached.push("sb_unix_bind".to_string());
                }
            }
        }
        if let Some(p) = ebpf.program_mut("sb_unix_release") {
            if let Ok(fentry) = <&mut FEntry>::try_from(p) {
                if fentry.load("unix_release", &btf).is_ok() && fentry.attach().is_ok() {
                    attached.push("sb_unix_release".to_string());
                }
            }
        }

        // Best-effort pin of maps under /sys/fs/bpf/fabric/ for live host/guest introspection.
        let _ = fs::create_dir_all(SOCKBRIDGE_BPF_PIN_DIR);
        for map_name in ["RESERVED_PORTS", "LISTEN_COUNT", "COUNTERS", "EVENTS"] {
            if let Some(map) = ebpf.map_mut(map_name) {
                let pin_path = Path::new(SOCKBRIDGE_BPF_PIN_DIR).join(map_name);
                let _ = fs::remove_file(&pin_path);
                let _ = map.pin(&pin_path);
            }
        }

        Ok((ebpf, attached, lsm_attached))
    }

    pub fn spawn_sockbridge_ebpf() {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            let (mut ebpf, attached, lsm_attached) = match load_and_attach_once() {
                Ok(v) => v,
                Err(e) => {
                    write_status(&EbpfTelemetry {
                        loaded: false,
                        mode: "FourSocketSentinel".into(),
                        lsm_active: false,
                        error: Some(e),
                        ..Default::default()
                    });
                    return;
                }
            };
            let mode = if lsm_attached {
                "BpfLsmSocketBind"
            } else {
                "FourSocketSentinel"
            };
            println!(
                "FABRIC_SEAM_EBPF_READY mode={mode} programs={}",
                attached.join(",")
            );
            let _ = std::io::stdout().flush();

            // Reserve ports under the root cgroup inode so PID 1's loopback proxy can bind while
            // child workload cgroups receive kernel `-EADDRINUSE` from `lsm/socket_bind`.
            let owner_cg_ino = fs::metadata(ROOT_CGROUP_PATH).map(|m| m.ino()).unwrap_or(1);
            let mut applied_ports: BTreeSet<u16> = BTreeSet::new();
            let mut unix_events_total = 0u64;

            loop {
                let desired = reserved_slot()
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                if desired != applied_ports {
                    if let Some(map) = ebpf.map_mut("RESERVED_PORTS") {
                        if let Ok(mut hm) = HashMap::<_, u16, u64>::try_from(map) {
                            for p in applied_ports.difference(&desired) {
                                let _ = hm.remove(p);
                            }
                            for p in desired.difference(&applied_ports) {
                                let _ = hm.insert(p, &owner_cg_ino, 0);
                            }
                            applied_ports = desired;
                        }
                    }
                }

                if let Some(map) = ebpf.map_mut("EVENTS") {
                    if let Ok(mut ring) = RingBuf::try_from(map) {
                        while let Some(item) = ring.next() {
                            if item.len() >= UNIX_EVENT_SIZE {
                                unix_events_total = unix_events_total.saturating_add(1);
                            }
                        }
                    }
                }

                let established = ebpf
                    .map("COUNTERS")
                    .and_then(|m| PerCpuArray::<_, i32>::try_from(m).ok())
                    .and_then(|arr| arr.get(&COUNTER_ESTABLISHED, 0).ok())
                    .map(|vals| vals.iter().map(|v| i64::from(*v)).sum::<i64>())
                    .unwrap_or(0);

                write_status(&EbpfTelemetry {
                    loaded: true,
                    mode: mode.to_string(),
                    lsm_active: lsm_attached,
                    attached_programs: attached.clone(),
                    established_socks: established,
                    unix_events: unix_events_total,
                    reserved_ports: applied_ports.iter().copied().collect(),
                    error: None,
                });

                std::thread::sleep(Duration::from_millis(500));
            }
        });
    }
}

/// Update `RESERVED_PORTS` enforced by the loaded `sockbridge` `lsm/socket_bind` program.
pub fn update_reserved_ports(ports: std::collections::BTreeSet<u16>) {
    #[cfg(target_os = "linux")]
    linux_ebpf::set_reserved_ports(ports);
    #[cfg(not(target_os = "linux"))]
    let _ = ports;
}

/// Load and attach `sockbridge-ebpf.o` asynchronously inside a Linux guest kernel.
pub fn spawn_sockbridge_ebpf() {
    #[cfg(target_os = "linux")]
    linux_ebpf::spawn_sockbridge_ebpf();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bpf_lsm_flag() {
        assert!(parse_bpf_lsm_active("landlock,lockdown,yama,integrity,apparmor,bpf"));
        assert!(!parse_bpf_lsm_active("landlock,lockdown,yama,integrity,apparmor"));
    }
}
