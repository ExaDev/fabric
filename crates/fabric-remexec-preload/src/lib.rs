//! Pure-Rust fail-open `LD_PRELOAD` `execve` interceptor routing 2nd+ concurrent or
//! PSI-pressured depth-1 commands to `/run/fabric/stub-exec --depth1`.

pub const REMEXEC_CTL_SOCK: &str = "/run/fabric/remexec.sock";
pub const STUB_EXEC_PATH: &str = "/run/fabric/stub-exec";

/// Maximum ELF prefix scanned for pre-`execve()` `node-bound` CUDA heuristics (`4 MiB`).
pub const ELF_SCAN_LIMIT_BYTES: usize = 4 * 1024 * 1024;

const NODE_BOUND_CUDA_MARKERS: &[&[u8]] = &[
    b"cudaMallocManaged",
    b"cudaHostAlloc",
    b"cuMemHostRegister",
    b"cuGetExportTable",
    b"libcudart_static",
    b"libcudnn",
    b"libcublas",
    b"libnccl",
    b"libtorch_cuda",
    b"libnvrtc",
];

/// Pre-`execve()` ELF/dependency heuristic detecting binaries that require an unshimmed
/// `node-bound` vendor CUDA stack (managed/UVA memory, host registration, private export tables,
/// or statically linked `libcudart`).
pub fn requires_node_bound_cuda_elf(elf_bytes: &[u8]) -> bool {
    if elf_bytes.len() < 4 || &elf_bytes[0..4] != b"\x7fELF" {
        return false;
    }
    let slice = &elf_bytes[..elf_bytes.len().min(ELF_SCAN_LIMIT_BYTES)];
    NODE_BOUND_CUDA_MARKERS
        .iter()
        .any(|marker| slice.windows(marker.len()).any(|w| w == *marker))
}

/// Strip `/run/fabric/lib` entries from an `LD_LIBRARY_PATH` value prior to `execve()`.
pub fn strip_fabric_lib_from_ld_path(ld_path: &str) -> String {
    ld_path
        .split(':')
        .filter(|seg| !seg.is_empty() && seg.trim_end_matches('/') != "/run/fabric/lib")
        .collect::<Vec<_>>()
        .join(":")
}

/// Returns `true` for shells, system/network tools, and Fabric helpers that must always run locally.
pub fn should_skip_basename(base: &str) -> bool {
    matches!(
        base,
        "" | "sh"
            | "bash"
            | "dash"
            | "ash"
            | "zsh"
            | "fish"
            | "sshd"
            | "ssh"
            | "scp"
            | "sftp"
            | "sudo"
            | "su"
            | "login"
            | "stub-exec"
            | "fabric-offload"
            | "fabric-ctl"
            | "nvidia-smi"
            | "busybox"
            | "init"
            | "mount"
            | "umount"
            | "ip"
            | "ifconfig"
            | "route"
            | "udhcpc"
            | "mkswap"
            | "swapon"
            | "swapoff"
            | "insmod"
            | "modprobe"
            | "lsmod"
            | "kill"
            | "pkill"
            | "pgrep"
            | "sync"
            | "env"
            | "true"
            | "false"
            | "test"
            | "dmesg"
            | "chroot"
            | "ssh-keygen"
            | "apt-get"
            | "apt"
            | "dpkg"
            | "ldconfig"
            | "swapon.real"
            | "mkswap.real"
    )
}

#[cfg(target_os = "linux")]
mod linux_hook {
    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::OnceLock;
    use std::time::Duration;

    type ExecveFn = unsafe extern "C" fn(
        *const c_char,
        *const *const c_char,
        *const *const c_char,
    ) -> c_int;

    static REAL_EXECVE: OnceLock<usize> = OnceLock::new();

    fn resolve_real_execve() -> Option<ExecveFn> {
        let addr = *REAL_EXECVE.get_or_init(|| {
            // SAFETY: `dlsym(RTLD_NEXT, "execve")` looks up libc's real `execve` symbol.
            let ptr = unsafe { libc::dlsym(libc::RTLD_NEXT, c"execve".as_ptr()) };
            ptr as usize
        });
        if addr == 0 {
            return None;
        }
        // SAFETY: `addr` was returned by `dlsym` for the C `execve` function signature.
        Some(unsafe { std::mem::transmute::<usize, ExecveFn>(addr) })
    }

    unsafe fn env_value(envp: *const *const c_char, key_eq: &[u8]) -> Option<Vec<u8>> {
        if envp.is_null() {
            return None;
        }
        let mut idx = 0usize;
        loop {
            // SAFETY: Caller passes NUL-terminated `envp` vector per POSIX `execve` contract.
            let p = unsafe { *envp.add(idx) };
            if p.is_null() {
                return None;
            }
            // SAFETY: Each non-null `envp[idx]` is a NUL-terminated C string.
            let bytes = unsafe { CStr::from_ptr(p).to_bytes() };
            if let Some(val) = bytes.strip_prefix(key_eq) {
                return Some(val.to_vec());
            }
            idx += 1;
            if idx > 4096 {
                return None;
            }
        }
    }

    /// Where an intercepted command goes.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Route {
        /// To `stub-exec`, which asks the fleet only for a command without a depth, and sets the depth if it runs the command itself.
        Stub,
        /// Runs in place, with a depth that keeps the commands that it starts in place too.
        Local,
    }

    /// Copies `envp` for a command that takes `route`.
    ///
    /// # Safety
    /// `envp` is null or a NUL-terminated vector of NUL-terminated strings, as for `execve`.
    unsafe fn build_env(envp: *const *const c_char, node_bound: bool, route: Route) -> Vec<CString> {
        let mut out = Vec::new();
        if !envp.is_null() {
            let mut idx = 0usize;
            while idx <= 4096 {
                // SAFETY: Caller passes NUL-terminated `envp`.
                let p = unsafe { *envp.add(idx) };
                if p.is_null() {
                    break;
                }
                // SAFETY: Each non-null `envp[idx]` is a NUL-terminated C string.
                let bytes = unsafe { CStr::from_ptr(p).to_bytes() };
                if bytes.starts_with(b"FABRIC_REMEXEC_DEPTH=") {
                    idx += 1;
                    continue;
                }
                if node_bound {
                    if bytes.starts_with(b"FABRIC_NODE_BOUND_ACTIVE=") {
                        idx += 1;
                        continue;
                    }
                    if let Some(val) = bytes.strip_prefix(b"LD_LIBRARY_PATH=") {
                        if let Ok(s) = std::str::from_utf8(val) {
                            let stripped = strip_fabric_lib_from_ld_path(s);
                            if !stripped.is_empty() {
                                if let Ok(cs) = CString::new(format!("LD_LIBRARY_PATH={stripped}")) {
                                    out.push(cs);
                                }
                            }
                            idx += 1;
                            continue;
                        }
                    }
                }
                if let Ok(cs) = CString::new(bytes) {
                    out.push(cs);
                }
                idx += 1;
            }
        }
        if route == Route::Local {
            out.push(CString::new("FABRIC_REMEXEC_DEPTH=1").expect("static env"));
        }
        if node_bound {
            out.push(CString::new("FABRIC_NODE_BOUND_ACTIVE=1").expect("static env"));
        }
        out
    }

    fn elf_requests_node_bound(path: &str) -> bool {
        use std::io::Read;
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        while total < ELF_SCAN_LIMIT_BYTES {
            let chunk_cap = buf.len().min(ELF_SCAN_LIMIT_BYTES - total);
            match f.read(&mut buf[..chunk_cap]) {
                Ok(0) => break,
                Ok(n) => {
                    if total == 0 && (n < 4 || &buf[0..4] != b"\x7fELF") {
                        return false;
                    }
                    if requires_node_bound_cuda_elf(&buf[..n])
                        || (total > 0
                            && NODE_BOUND_CUDA_MARKERS
                                .iter()
                                .any(|m| buf[..n].windows(m.len()).any(|w| w == *m)))
                    {
                        return true;
                    }
                    total += n;
                }
                Err(_) => break,
            }
        }
        false
    }

    fn query_remexec_decision(basename: &str, force: bool) -> bool {
        let Ok(mut stream) = UnixStream::connect(REMEXEC_CTL_SOCK) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
        // SAFETY: `getpid()` has no preconditions.
        let pid = unsafe { libc::getpid() };
        let req = format!("{pid} {basename} {}\n", u8::from(force));
        if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
            return false;
        }
        let mut buf = [0u8; 32];
        let Ok(n) = stream.read(&mut buf) else {
            return false;
        };
        let reply = std::str::from_utf8(&buf[..n]).unwrap_or("");
        reply.trim().eq_ignore_ascii_case("OFFLOAD")
    }

    /// Fail-open `execve` interposer redirecting eligible depth-1 commands to `stub-exec`.
    ///
    /// # Safety
    /// Follows the exact POSIX `execve(2)` contract for `pathname`, `argv`, and `envp`.
    #[no_mangle]
    pub unsafe extern "C" fn execve(
        pathname: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int {
        let Some(real) = resolve_real_execve() else {
            return -1;
        };
        if pathname.is_null() || argv.is_null() {
            // SAFETY: Delegating unchanged caller arguments to libc `execve`.
            return unsafe { real(pathname, argv, envp) };
        }
        // SAFETY: Non-null C string per `execve` contract.
        let path_bytes = unsafe { CStr::from_ptr(pathname).to_bytes() };
        let Ok(path_str) = std::str::from_utf8(path_bytes) else {
            return unsafe { real(pathname, argv, envp) };
        };
        if path_str.starts_with("/run/fabric/") || path_str == "/init" {
            return unsafe { real(pathname, argv, envp) };
        }
        let base = path_str.rsplit('/').next().unwrap_or(path_str);
        if should_skip_basename(base) {
            return unsafe { real(pathname, argv, envp) };
        }
        // Strict depth-1 invariant: never recursively intercept if depth >= 1.
        // SAFETY: Caller passes NUL-terminated `envp`.
        if let Some(depth_b) = unsafe { env_value(envp, b"FABRIC_REMEXEC_DEPTH=") } {
            if std::str::from_utf8(&depth_b)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0)
                >= 1
            {
                return unsafe { real(pathname, argv, envp) };
            }
        }
        // Authoritative declared `node-bound` / native GPU policy OR pre-`execve()` ELF heuristic:
        // strip `/run/fabric/lib` before `execve()` and route to a native GPU peer when no local
        // NVIDIA device is present.
        // SAFETY: Caller passes NUL-terminated `envp`.
        let declared_node_bound = unsafe { env_value(envp, b"FABRIC_GPU_POLICY=") }
            .is_some_and(|v| v == b"node-bound")
            || unsafe { env_value(envp, b"FABRIC_GPU_NATIVE=") }.is_some_and(|v| v == b"1");
        let node_bound = declared_node_bound || elf_requests_node_bound(path_str);
        let route_gpu_native = node_bound && !Path::new("/dev/nvidia0").exists();

        // SAFETY: Caller passes NUL-terminated `envp`.
        let force = unsafe { env_value(envp, b"FABRIC_REMEXEC_FORCE_OFFLOAD=") }
            .is_some_and(|v| v == b"1");

        let offload = route_gpu_native || (!node_bound && query_remexec_decision(base, force));
        let route = if offload && Path::new(STUB_EXEC_PATH).is_file() {
            Route::Stub
        } else {
            Route::Local
        };
        // SAFETY: Builds owned CStrings from NUL-terminated `envp`.
        let new_envs = unsafe { build_env(envp, node_bound, route) };
        let mut new_envp: Vec<*const c_char> = new_envs.iter().map(|s| s.as_ptr()).collect();
        new_envp.push(std::ptr::null());

        if route == Route::Stub {
            let mut owned_args = vec![CString::new(STUB_EXEC_PATH).expect("stub path")];
            if route_gpu_native {
                owned_args.push(CString::new("--gpu-native").expect("flag"));
                owned_args.push(CString::new("cuda").expect("backend"));
            }
            owned_args.push(CString::new("--depth1").expect("flag"));
            owned_args.push(CString::new("--").expect("sep"));
            owned_args.push(CString::new(path_bytes).expect("pathname"));
            let mut idx = 1usize;
            while idx <= 1024 {
                // SAFETY: Caller passes NUL-terminated `argv`.
                let ap = unsafe { *argv.add(idx) };
                if ap.is_null() {
                    break;
                }
                // SAFETY: Each non-null `argv[idx]` is a NUL-terminated C string.
                let ab = unsafe { CStr::from_ptr(ap).to_bytes() };
                if let Ok(cs) = CString::new(ab) {
                    owned_args.push(cs);
                }
                idx += 1;
            }
            let mut new_argv: Vec<*const c_char> = owned_args.iter().map(|s| s.as_ptr()).collect();
            new_argv.push(std::ptr::null());
            let stub_c = owned_args[0].as_ptr();
            // SAFETY: All pointers live in `owned_args` / `new_envs` for the duration of `execve`.
            return unsafe { real(stub_c, new_argv.as_ptr(), new_envp.as_ptr()) };
        }

        // SAFETY: `pathname` and `argv` are caller-provided; `new_envp` is NUL-terminated and live.
        unsafe { real(pathname, argv, new_envp.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_shells_system_tools_and_fabric_helpers() {
        for name in ["sh", "bash", "sshd", "stub-exec", "fabric-offload", "nvidia-smi", "mkswap", "swapon"] {
            assert!(should_skip_basename(name), "expected skip for {name}");
        }
        for name in ["uname", "sleep", "python3", "cc", "cargo", "make"] {
            assert!(!should_skip_basename(name), "expected eligible for {name}");
        }
    }

    #[test]
    fn detects_node_bound_cuda_elf_markers_and_strips_fabric_lib() {
        let mut fake_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        fake_elf.extend_from_slice(b"...symtab...cudaMallocManaged...");
        assert!(requires_node_bound_cuda_elf(&fake_elf));
        assert!(!requires_node_bound_cuda_elf(b"\x7fELF\x02\x01\x01\x00cuLaunchKernel"));
        assert!(!requires_node_bound_cuda_elf(b"#!/bin/sh\ncudaMallocManaged\n"));
        assert_eq!(
            strip_fabric_lib_from_ld_path("/run/fabric/lib:/usr/local/cuda/lib64:/run/fabric/lib/"),
            "/usr/local/cuda/lib64"
        );
    }
}
