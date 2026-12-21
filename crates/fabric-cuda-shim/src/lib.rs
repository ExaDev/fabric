//! Isolated pure-Rust CUDA Driver API (`libcuda.so.1`) shim forwarding device discovery and
//! telemetry queries over `AF_VSOCK` port `5001` (`GuestFleetReq::GpuDispatch`).
//!
//! Uses `unsafe` strictly inside `extern "C"` ABI pointer-dereference boundaries; all RPC
//! framing, parsing, and caching are safe Rust.

use std::ffi::{c_char, c_void};
use std::io::{self, Read, Write};
use std::sync::{Mutex, OnceLock};

use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, MAX_GUEST_RPC_FRAME_LEN};
#[cfg(target_os = "linux")]
use fabric_schema::guest_rpc::HOST_FLEET_VSOCK_PORT;

const CUDA_SUCCESS: i32 = 0;
const CUDA_ERROR_INVALID_VALUE: i32 = 1;
const CUDA_ERROR_NOT_INITIALIZED: i32 = 3;
const CUDA_ERROR_NO_DEVICE: i32 = 100;
const CUDA_ERROR_INVALID_DEVICE: i32 = 101;

const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK: i32 = 1;
const CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT: i32 = 16;
const CU_DEVICE_ATTRIBUTE_WARP_SIZE: i32 = 10;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: i32 = 75;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: i32 = 76;
const CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING: i32 = 41;

/// Cached accelerator metadata returned by the cluster `GpuDispatch` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CudaShimDevice {
    pub executed_on_node: String,
    pub device_name: String,
    pub driver_version: String,
    pub driver_version_int: i32,
    pub total_mem_bytes: usize,
    pub raw_payload: String,
}

static CACHED_DEVICE: OnceLock<Mutex<Option<CudaShimDevice>>> = OnceLock::new();

fn cache_slot() -> &'static Mutex<Option<CudaShimDevice>> {
    CACHED_DEVICE.get_or_init(|| Mutex::new(None))
}

/// Clear cached GPU metadata (primarily for deterministic unit testing).
pub fn reset_cache() {
    if let Ok(mut g) = cache_slot().lock() {
        *g = None;
    }
}

fn write_frame<W: Write>(writer: &mut W, req: &GuestFleetReq) -> io::Result<()> {
    let bytes = minicbor::to_vec(req)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<GuestFleetResp> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_GUEST_RPC_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid response frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    minicbor::decode(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn query_fleet_gpu() -> Result<CudaShimDevice, String> {
    let req = GuestFleetReq::GpuDispatch {
        peer: None,
        backend: Some("cuda".to_string()),
        op: "probe".to_string(),
    };
    let resp = if let Ok(path) = std::env::var("FABRIC_CUDA_SHIM_UNIX") {
        #[cfg(unix)]
        {
            let mut s = std::os::unix::net::UnixStream::connect(&path)
                .map_err(|e| format!("connect {path}: {e}"))?;
            write_frame(&mut s, &req).map_err(|e| e.to_string())?;
            read_frame(&mut s).map_err(|e| e.to_string())?
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err("unix transport unsupported".into());
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            let mut s = vsock::VsockStream::connect_with_cid_port(
                vsock::VMADDR_CID_HOST,
                HOST_FLEET_VSOCK_PORT,
            )
            .map_err(|e| format!("vsock connect: {e}"))?;
            write_frame(&mut s, &req).map_err(|e| e.to_string())?;
            read_frame(&mut s).map_err(|e| e.to_string())?
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("AF_VSOCK requires Linux guest (set FABRIC_CUDA_SHIM_UNIX for tests)".into());
        }
    };

    match resp {
        GuestFleetResp::GpuResult {
            executed_on_node,
            device_name,
            payload,
            ..
        } => {
            let driver_version = parse_kv(&payload, "driver").unwrap_or_else(|| "unknown".into());
            let driver_version_int = parse_kv(&payload, "cuda_version")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(12_080);
            let mem_mib = parse_kv(&payload, "mem_mib")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let total_mem_bytes = usize::try_from(mem_mib.saturating_mul(1024 * 1024))
                .unwrap_or(usize::MAX);
            Ok(CudaShimDevice {
                executed_on_node,
                device_name,
                driver_version,
                driver_version_int,
                total_mem_bytes,
                raw_payload: payload,
            })
        }
        GuestFleetResp::Error { message } => Err(message),
        other => Err(format!("unexpected GPU dispatch response: {other:?}")),
    }
}

fn parse_kv(payload: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for part in payload.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&prefix) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Probe and cache the remote CUDA device metadata.
pub fn probe_cached_device() -> Result<CudaShimDevice, String> {
    if let Ok(g) = cache_slot().lock() {
        if let Some(ref d) = *g {
            return Ok(d.clone());
        }
    }
    let dev = query_fleet_gpu()?;
    if let Ok(mut g) = cache_slot().lock() {
        *g = Some(dev.clone());
    }
    Ok(dev)
}

#[no_mangle]
pub extern "C" fn cuInit(flags: u32) -> i32 {
    if flags != 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match probe_cached_device() {
        Ok(_) => CUDA_SUCCESS,
        Err(_) => CUDA_ERROR_NO_DEVICE,
    }
}

/// Return the supported CUDA Driver API version (`12080` for CUDA 12.8).
///
/// # Safety
/// `driver_version` must be either null or a valid, writable pointer to an `i32`.
#[no_mangle]
pub unsafe extern "C" fn cuDriverGetVersion(driver_version: *mut i32) -> i32 {
    if driver_version.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let Ok(dev) = probe_cached_device() else {
        return CUDA_ERROR_NOT_INITIALIZED;
    };
    // SAFETY: Caller passed a non-null writable `*mut i32` per CUDA Driver API contract.
    unsafe {
        *driver_version = dev.driver_version_int;
    }
    CUDA_SUCCESS
}

/// Return the number of discovered remote CUDA devices (`1` when reachable, else `0`).
///
/// # Safety
/// `count` must be either null or a valid, writable pointer to an `i32`.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceGetCount(count: *mut i32) -> i32 {
    if count.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let val = i32::from(probe_cached_device().is_ok());
    // SAFETY: Caller passed a non-null writable `*mut i32`.
    unsafe {
        *count = val;
    }
    CUDA_SUCCESS
}

/// Return a handle for the requested CUDA device ordinal (`0`).
///
/// # Safety
/// `device` must be either null or a valid, writable pointer to an `i32`.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceGet(device: *mut i32, ordinal: i32) -> i32 {
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if probe_cached_device().is_err() {
        return CUDA_ERROR_NO_DEVICE;
    }
    if ordinal != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    // SAFETY: Caller passed a non-null writable `*mut i32`.
    unsafe {
        *device = 0;
    }
    CUDA_SUCCESS
}

/// Write the remote CUDA device name as a NUL-terminated UTF-8 C string.
///
/// # Safety
/// When non-null and `len > 0`, `name` must point to at least `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceGetName(name: *mut c_char, len: i32, dev: i32) -> i32 {
    if name.is_null() || len <= 0 {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if dev != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let Ok(info) = probe_cached_device() else {
        return CUDA_ERROR_NO_DEVICE;
    };
    let max_copy = (len as usize).saturating_sub(1);
    let src = info.device_name.as_bytes();
    let n = src.len().min(max_copy);
    // SAFETY: Caller guarantees `name` points to at least `len` writable bytes (`len > 0`).
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), name.cast::<u8>(), n);
        *name.add(n) = 0;
    }
    CUDA_SUCCESS
}

/// Return total device memory (or unified host memory) in bytes for `dev`.
///
/// # Safety
/// `bytes` must be either null or a valid, writable pointer to a `usize`.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceTotalMem_v2(bytes: *mut usize, dev: i32) -> i32 {
    if bytes.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if dev != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let Ok(info) = probe_cached_device() else {
        return CUDA_ERROR_NO_DEVICE;
    };
    // SAFETY: Caller passed a non-null writable `*mut usize`.
    unsafe {
        *bytes = info.total_mem_bytes;
    }
    CUDA_SUCCESS
}

/// Return a CUDA device attribute integer for `dev`.
///
/// # Safety
/// `pi` must be either null or a valid, writable pointer to an `i32`.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceGetAttribute(pi: *mut i32, attrib: i32, dev: i32) -> i32 {
    if pi.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if dev != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    let Ok(info) = probe_cached_device() else {
        return CUDA_ERROR_NO_DEVICE;
    };
    let is_gb10 = info.device_name.contains("GB10");
    let val = match attrib {
        CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK => 1024,
        CU_DEVICE_ATTRIBUTE_WARP_SIZE => 32,
        CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT => 48,
        CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING => 1,
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR => {
            if is_gb10 { 12 } else { 8 }
        }
        CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR => i32::from(is_gb10),
        _ => 0,
    };
    // SAFETY: Caller passed a non-null writable `*mut i32`.
    unsafe {
        *pi = val;
    }
    CUDA_SUCCESS
}

/// Create an opaque CUDA context handle backed by the remote accelerator lease.
///
/// # Safety
/// `pctx` must be either null or a valid, writable pointer to a `*mut c_void`.
#[no_mangle]
pub unsafe extern "C" fn cuCtxCreate_v2(pctx: *mut *mut c_void, _flags: u32, dev: i32) -> i32 {
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if dev != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    if probe_cached_device().is_err() {
        return CUDA_ERROR_NO_DEVICE;
    }
    // SAFETY: Caller passed a non-null writable `*mut *mut c_void`.
    unsafe {
        *pctx = std::ptr::dangling_mut::<c_void>();
    }
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuCtxDestroy_v2(_ctx: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuCtxSynchronize() -> i32 {
    if probe_cached_device().is_ok() {
        CUDA_SUCCESS
    } else {
        CUDA_ERROR_NOT_INITIALIZED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::net::UnixListener;

    #[test]
    fn cuda_shim_c_abi_roundtrip_against_mock_fleet_endpoint() {
        let dir = tempfile_path();
        let sock_path = dir.join("cuda-mock.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            s.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; len];
            s.read_exact(&mut req_buf).unwrap();
            let _req: GuestFleetReq = minicbor::decode(&req_buf).unwrap();
            let resp = GuestFleetResp::GpuResult {
                executed_on_node: "gpu-host".into(),
                backend: "ext.nvidia/cuda-rpc".into(),
                device_name: "NVIDIA GB10".into(),
                payload: "driver=580.95,cuda_version=12080,mem_mib=122880".into(),
            };
            let enc = minicbor::to_vec(&resp).unwrap();
            let l = (enc.len() as u32).to_be_bytes();
            s.write_all(&l).unwrap();
            s.write_all(&enc).unwrap();
            s.flush().unwrap();
        });

        reset_cache();
        // SAFETY: Single-threaded unit test setting a test-local env var before calling C ABI.
        unsafe {
            std::env::set_var("FABRIC_CUDA_SHIM_UNIX", &sock_path);
        }
        assert_eq!(cuInit(0), CUDA_SUCCESS);
        let mut drv = 0i32;
        let mut cnt = 0i32;
        let mut dev = -1i32;
        let mut mem = 0usize;
        let mut major = 0i32;
        let mut name_buf = [0 as c_char; 64];
        let mut ctx: *mut c_void = std::ptr::null_mut();
        // SAFETY: All output pointers reference live initialized stack variables with matching sizes.
        unsafe {
            assert_eq!(cuDriverGetVersion(&mut drv), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetCount(&mut cnt), CUDA_SUCCESS);
            assert_eq!(cuDeviceGet(&mut dev, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetName(name_buf.as_mut_ptr(), 64, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceTotalMem_v2(&mut mem, 0), CUDA_SUCCESS);
            assert_eq!(
                cuDeviceGetAttribute(&mut major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, 0),
                CUDA_SUCCESS
            );
            assert_eq!(cuCtxCreate_v2(&mut ctx, 0, 0), CUDA_SUCCESS);
            assert!(!ctx.is_null());
            assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
            assert_eq!(cuCtxDestroy_v2(ctx), CUDA_SUCCESS);
            let name = CStr::from_ptr(name_buf.as_ptr()).to_str().unwrap();
            assert_eq!(name, "NVIDIA GB10");
            std::env::remove_var("FABRIC_CUDA_SHIM_UNIX");
        }
        assert_eq!(drv, 12_080);
        assert_eq!(cnt, 1);
        assert_eq!(dev, 0);
        assert_eq!(mem, 122_880 * 1024 * 1024);
        assert_eq!(major, 12);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_path() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fabric-cuda-shim-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
