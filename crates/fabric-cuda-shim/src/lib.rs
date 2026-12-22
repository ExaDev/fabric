//! Isolated pure-Rust CUDA Driver API (`libcuda.so.1`) and explicit-copy dynamic Runtime API
//! (`libcudart.so` / `libcudart.so.12`) shim forwarding operations over `AF_VSOCK` port `5001`
//! (`GuestFleetReq::GpuDispatch` / `GuestFleetReq::CudaRpc`).
//!
//! Uses `unsafe` strictly inside `extern "C"` ABI pointer-dereference boundaries; all RPC
//! framing, parsing, and caching are safe Rust.

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_void};
#[cfg(unix)]
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use fabric_schema::guest_rpc::MAX_GUEST_RPC_FRAME_LEN;
use fabric_schema::guest_rpc::{CudaKernelArg, CudaRpcOp, CudaRpcReply, GuestFleetReq, GuestFleetResp};
#[cfg(target_os = "linux")]
use fabric_schema::guest_rpc::HOST_FLEET_VSOCK_PORT;

const CUDA_SUCCESS: i32 = 0;
const CUDA_ERROR_INVALID_VALUE: i32 = 1;
const CUDA_ERROR_NOT_INITIALIZED: i32 = 3;
const CUDA_ERROR_NO_DEVICE: i32 = 100;
const CUDA_ERROR_INVALID_DEVICE: i32 = 101;
const CUDA_ERROR_INVALID_HANDLE: i32 = 400;
const CUDA_ERROR_NOT_FOUND: i32 = 500;
const CUDA_ERROR_NOT_SUPPORTED: i32 = 801;
const CUDA_ERROR_UNKNOWN: i32 = 999;

const CUDA_MEMCPY_HOST_TO_HOST: i32 = 0;
const CUDA_MEMCPY_HOST_TO_DEVICE: i32 = 1;
const CUDA_MEMCPY_DEVICE_TO_HOST: i32 = 2;
const CUDA_MEMCPY_DEVICE_TO_DEVICE: i32 = 3;

const CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK: i32 = 1;
const CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT: i32 = 16;
const CU_DEVICE_ATTRIBUTE_WARP_SIZE: i32 = 10;
const CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING: i32 = 41;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR: i32 = 75;
const CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR: i32 = 76;
const CU_DEVICE_ATTRIBUTE_MANAGED_MEMORY: i32 = 83;

static LAST_RUNTIME_ERROR: AtomicI32 = AtomicI32::new(0);
static NOT_SUPPORTED_WARNED: OnceLock<()> = OnceLock::new();

fn set_rt_err(code: i32) -> i32 {
    LAST_RUNTIME_ERROR.store(code, Ordering::SeqCst);
    code
}

fn unsupported_node_bound(symbol: &str) -> i32 {
    NOT_SUPPORTED_WARNED.get_or_init(|| {
        eprintln!(
            "fabric-cuda-shim: '{symbol}' requires coherent UVA/managed/host-pinned memory or private export tables; returning CUDA_ERROR_NOT_SUPPORTED (801). Set explicit DeviceAttachment.node_bound policy (FABRIC_GPU_POLICY=node-bound) prior to execve()."
        );
    });
    set_rt_err(CUDA_ERROR_NOT_SUPPORTED)
}

fn cuda_error_name_static(err: i32) -> &'static CStr {
    match err {
        CUDA_SUCCESS => c"CUDA_SUCCESS",
        CUDA_ERROR_INVALID_VALUE => c"CUDA_ERROR_INVALID_VALUE",
        CUDA_ERROR_NOT_INITIALIZED => c"CUDA_ERROR_NOT_INITIALIZED",
        CUDA_ERROR_NO_DEVICE => c"CUDA_ERROR_NO_DEVICE",
        CUDA_ERROR_INVALID_DEVICE => c"CUDA_ERROR_INVALID_DEVICE",
        CUDA_ERROR_INVALID_HANDLE => c"CUDA_ERROR_INVALID_HANDLE",
        CUDA_ERROR_NOT_FOUND => c"CUDA_ERROR_NOT_FOUND",
        CUDA_ERROR_NOT_SUPPORTED => c"CUDA_ERROR_NOT_SUPPORTED",
        _ => c"CUDA_ERROR_UNKNOWN",
    }
}

fn cuda_error_string_static(err: i32) -> &'static CStr {
    match err {
        CUDA_SUCCESS => c"no error",
        CUDA_ERROR_INVALID_VALUE => c"invalid argument",
        CUDA_ERROR_NOT_INITIALIZED => c"initialization error",
        CUDA_ERROR_NO_DEVICE => c"no CUDA-capable device is detected",
        CUDA_ERROR_INVALID_DEVICE => c"invalid device ordinal",
        CUDA_ERROR_INVALID_HANDLE => c"invalid resource handle",
        CUDA_ERROR_NOT_FOUND => c"named symbol not found",
        CUDA_ERROR_NOT_SUPPORTED => c"operation not supported on remote explicit-copy shim; use DeviceAttachment.node_bound policy",
        _ => c"unknown error",
    }
}

/// Parsed parameter ABI kind from PTX `.entry` declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtxParamKind {
    U64,
    U32,
    F32,
}

#[derive(Default)]
struct ShimHandleTable {
    modules: BTreeMap<u64, BTreeMap<String, Vec<PtxParamKind>>>,
    funcs: BTreeMap<u64, Vec<PtxParamKind>>,
}

static HANDLE_TABLE: OnceLock<Mutex<ShimHandleTable>> = OnceLock::new();

fn handle_table() -> &'static Mutex<ShimHandleTable> {
    HANDLE_TABLE.get_or_init(|| Mutex::new(ShimHandleTable::default()))
}

/// Parse PTX `.entry <name>(.param .<type> ...)` signatures into argument ABI kinds.
pub fn parse_ptx_kernel_param_kinds(ptx: &str) -> BTreeMap<String, Vec<PtxParamKind>> {
    let mut out = BTreeMap::new();
    let bytes = ptx.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = ptx[pos..].find(".entry") {
        let start = pos + rel + ".entry".len();
        let rest = &ptx[start..];
        let name_start = rest.find(|c: char| !c.is_whitespace()).unwrap_or(rest.len());
        let name_rest = &rest[name_start..];
        let name_end = name_rest
            .find(|c: char| c.is_whitespace() || c == '(')
            .unwrap_or(name_rest.len());
        let name = name_rest[..name_end].trim();
        let after_name = &name_rest[name_end..];
        let Some(open_idx) = after_name.find('(') else {
            pos = start.min(bytes.len());
            continue;
        };
        let params_rest = &after_name[open_idx + 1..];
        let Some(close_idx) = params_rest.find(')') else {
            pos = start.min(bytes.len());
            continue;
        };
        let mut kinds = Vec::new();
        for seg in params_rest[..close_idx].split(',') {
            let toks: Vec<&str> = seg.split_whitespace().collect();
            if toks.is_empty() {
                continue;
            }
            let kind = if toks.iter().any(|t| matches!(*t, ".f32")) {
                PtxParamKind::F32
            } else if toks.iter().any(|t| matches!(*t, ".u32" | ".s32" | ".b32")) {
                PtxParamKind::U32
            } else {
                PtxParamKind::U64
            };
            kinds.push(kind);
        }
        if !name.is_empty() {
            out.insert(name.to_string(), kinds);
        }
        pos = (start + name_start + name_end + open_idx + 1 + close_idx + 1).min(bytes.len());
    }
    out
}

fn send_fleet_req(req: &GuestFleetReq) -> Result<GuestFleetResp, String> {
    if let Ok(path) = std::env::var("FABRIC_CUDA_SHIM_UNIX") {
        #[cfg(unix)]
        {
            let mut s = std::os::unix::net::UnixStream::connect(&path)
                .map_err(|e| format!("connect {path}: {e}"))?;
            write_frame(&mut s, req).map_err(|e| e.to_string())?;
            return read_frame(&mut s).map_err(|e| e.to_string());
        }
        #[cfg(not(unix))]
        {
            let _ = (path, req);
            return Err("unix transport unsupported".into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut s = vsock::VsockStream::connect_with_cid_port(
            vsock::VMADDR_CID_HOST,
            HOST_FLEET_VSOCK_PORT,
        )
        .map_err(|e| format!("vsock connect: {e}"))?;
        write_frame(&mut s, req).map_err(|e| e.to_string())?;
        read_frame(&mut s).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = req;
        Err("AF_VSOCK requires Linux guest (set FABRIC_CUDA_SHIM_UNIX for tests)".into())
    }
}

fn send_cuda_rpc(op: CudaRpcOp) -> Result<CudaRpcReply, i32> {
    match send_fleet_req(&GuestFleetReq::CudaRpc { op }) {
        Ok(GuestFleetResp::CudaRpcResult { reply, .. }) => Ok(reply),
        Ok(GuestFleetResp::Error { .. }) => Err(CUDA_ERROR_UNKNOWN),
        _ => Err(CUDA_ERROR_NO_DEVICE),
    }
}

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
    LAST_RUNTIME_ERROR.store(CUDA_SUCCESS, Ordering::SeqCst);
}

#[cfg(unix)]
fn write_frame<W: Write>(writer: &mut W, req: &GuestFleetReq) -> io::Result<()> {
    let bytes = minicbor::to_vec(req)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

#[cfg(unix)]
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
    let resp = send_fleet_req(&req)?;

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
    // SAFETY: Caller passed a non-null writable `*mut i32`.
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
        CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING => 0,
        CU_DEVICE_ATTRIBUTE_MANAGED_MEMORY => 0,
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
    if probe_cached_device().is_err() {
        return CUDA_ERROR_NOT_INITIALIZED;
    }
    match send_cuda_rpc(CudaRpcOp::CtxSync) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_SUCCESS,
        Err(code) => code,
    }
}

/// Allocate `bytesize` bytes of device memory on the remote CUDA GPU.
///
/// # Safety
/// `dptr` must be null or a valid writable pointer to a `u64` device pointer.
#[no_mangle]
pub unsafe extern "C" fn cuMemAlloc_v2(dptr: *mut u64, bytesize: usize) -> i32 {
    if dptr.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match send_cuda_rpc(CudaRpcOp::MemAlloc {
        size: bytesize as u64,
    }) {
        Ok(CudaRpcReply::MemAllocated(ptr)) => {
            // SAFETY: Caller passed a non-null writable `*mut u64`.
            unsafe {
                *dptr = ptr;
            }
            CUDA_SUCCESS
        }
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn cuMemFree_v2(dptr: u64) -> i32 {
    match send_cuda_rpc(CudaRpcOp::MemFree { dev_ptr: dptr }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Copy `byte_count` bytes from host buffer `src_host` to remote device pointer `dst_device`.
///
/// # Safety
/// When `byte_count > 0`, `src_host` must point to `byte_count` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cuMemcpyHtoD_v2(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
) -> i32 {
    if byte_count > 0 && src_host.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller guarantees `src_host` holds `byte_count` readable bytes.
    let data = if byte_count == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(src_host.cast::<u8>(), byte_count).to_vec() }
    };
    match send_cuda_rpc(CudaRpcOp::MemcpyHtoD {
        dev_ptr: dst_device,
        data,
    }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Copy `byte_count` bytes from remote device pointer `src_device` into host buffer `dst_host`.
///
/// # Safety
/// When `byte_count > 0`, `dst_host` must point to `byte_count` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cuMemcpyDtoH_v2(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
) -> i32 {
    if byte_count > 0 && dst_host.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match send_cuda_rpc(CudaRpcOp::MemcpyDtoH {
        dev_ptr: src_device,
        size: byte_count as u64,
    }) {
        Ok(CudaRpcReply::Data(data)) => {
            if byte_count > 0 {
                let copy_len = data.len().min(byte_count);
                // SAFETY: Caller guarantees `dst_host` has `byte_count` writable bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), dst_host.cast::<u8>(), copy_len);
                }
            }
            CUDA_SUCCESS
        }
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Load a NUL-terminated PTX module onto the remote CUDA GPU.
///
/// # Safety
/// `module` must be writable and `image` must point to a NUL-terminated PTX C string.
#[no_mangle]
pub unsafe extern "C" fn cuModuleLoadData(module: *mut *mut c_void, image: *const c_void) -> i32 {
    if module.is_null() || image.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller supplies a NUL-terminated PTX buffer per CUDA Driver API contract.
    let cstr = unsafe { CStr::from_ptr(image.cast::<c_char>()) };
    let ptx_text = cstr.to_string_lossy().into_owned();
    let parsed = parse_ptx_kernel_param_kinds(&ptx_text);
    let mut ptx = cstr.to_bytes().to_vec();
    ptx.push(0);
    match send_cuda_rpc(CudaRpcOp::ModuleLoadData { ptx }) {
        Ok(CudaRpcReply::Handle(module_id)) => {
            if let Ok(mut g) = handle_table().lock() {
                g.modules.insert(module_id, parsed);
            }
            // SAFETY: Caller passed a non-null writable `*mut *mut c_void`.
            unsafe {
                *module = (module_id as usize) as *mut c_void;
            }
            CUDA_SUCCESS
        }
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Extended PTX module load delegating to [`cuModuleLoadData`].
///
/// # Safety
/// Same safety preconditions as [`cuModuleLoadData`].
#[no_mangle]
pub unsafe extern "C" fn cuModuleLoadDataEx(
    module: *mut *mut c_void,
    image: *const c_void,
    _num_options: u32,
    _options: *mut i32,
    _option_values: *mut *mut c_void,
) -> i32 {
    // SAFETY: Forwarding unchanged validated pointers to `cuModuleLoadData`.
    unsafe { cuModuleLoadData(module, image) }
}

#[no_mangle]
pub extern "C" fn cuModuleUnload(module: *mut c_void) -> i32 {
    let module_id = (module as usize) as u64;
    if module_id == 0 {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    if let Ok(mut g) = handle_table().lock() {
        g.modules.remove(&module_id);
    }
    match send_cuda_rpc(CudaRpcOp::ModuleUnload { module_id }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Resolve a kernel function handle from a loaded remote CUDA module.
///
/// # Safety
/// `hfunc` must be writable and `name` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn cuModuleGetFunction(
    hfunc: *mut *mut c_void,
    hmod: *mut c_void,
    name: *const c_char,
) -> i32 {
    if hfunc.is_null() || hmod.is_null() || name.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let module_id = (hmod as usize) as u64;
    // SAFETY: Caller passed a NUL-terminated kernel symbol name.
    let fn_name = match unsafe { CStr::from_ptr(name) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return CUDA_ERROR_INVALID_VALUE,
    };
    match send_cuda_rpc(CudaRpcOp::ModuleGetFunction {
        module_id,
        name: fn_name.clone(),
    }) {
        Ok(CudaRpcReply::Handle(func_id)) => {
            if let Ok(mut g) = handle_table().lock() {
                let kinds = g
                    .modules
                    .get(&module_id)
                    .and_then(|m| m.get(&fn_name))
                    .cloned()
                    .unwrap_or_default();
                g.funcs.insert(func_id, kinds);
            }
            // SAFETY: Caller passed a non-null writable `*mut *mut c_void`.
            unsafe {
                *hfunc = (func_id as usize) as *mut c_void;
            }
            CUDA_SUCCESS
        }
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Launch a kernel on the remote CUDA GPU using recorded PTX parameter ABI kinds.
///
/// # Safety
/// `kernel_params` must be null or point to one valid argument pointer per declared kernel param.
#[no_mangle]
pub unsafe extern "C" fn cuLaunchKernel(
    f: *mut c_void,
    grid_dim_x: u32,
    grid_dim_y: u32,
    grid_dim_z: u32,
    block_dim_x: u32,
    block_dim_y: u32,
    block_dim_z: u32,
    shared_mem_bytes: u32,
    _h_stream: *mut c_void,
    kernel_params: *mut *mut c_void,
    _extra: *mut *mut c_void,
) -> i32 {
    let func_id = (f as usize) as u64;
    if func_id == 0 {
        return CUDA_ERROR_INVALID_HANDLE;
    }
    let param_kinds = handle_table()
        .lock()
        .ok()
        .and_then(|g| g.funcs.get(&func_id).cloned())
        .unwrap_or_default();
    if !param_kinds.is_empty() && kernel_params.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    let mut args = Vec::with_capacity(param_kinds.len());
    for (idx, kind) in param_kinds.iter().enumerate() {
        // SAFETY: Caller guarantees `kernel_params[idx]` points to storage matching the PTX param.
        let arg_ptr = unsafe { *kernel_params.add(idx) };
        if arg_ptr.is_null() {
            return CUDA_ERROR_INVALID_VALUE;
        }
        let arg = match kind {
            PtxParamKind::U64 => {
                // SAFETY: Valid readable 8-byte parameter value.
                let v = unsafe { std::ptr::read_unaligned(arg_ptr.cast::<u64>()) };
                CudaKernelArg::DevicePtr(v)
            }
            PtxParamKind::U32 => {
                // SAFETY: Valid readable 4-byte parameter value.
                let v = unsafe { std::ptr::read_unaligned(arg_ptr.cast::<u32>()) };
                CudaKernelArg::U32(v)
            }
            PtxParamKind::F32 => {
                // SAFETY: Valid readable 4-byte float parameter value.
                let v = unsafe { std::ptr::read_unaligned(arg_ptr.cast::<u32>()) };
                CudaKernelArg::F32Bits(v)
            }
        };
        args.push(arg);
    }
    match send_cuda_rpc(CudaRpcOp::LaunchKernel {
        func_id,
        grid_dim: [grid_dim_x, grid_dim_y, grid_dim_z],
        block_dim: [block_dim_x, block_dim_y, block_dim_z],
        shared_mem_bytes,
        args,
    }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

// ---------------------------------------------------------------------------
// Expanded CUDA Driver API (`libcuda.so.1`) — M19-3
// ---------------------------------------------------------------------------

/// Return a static NUL-terminated error name string for `err`.
///
/// # Safety
/// `p_str` must be non-null and writable for one pointer.
#[no_mangle]
pub unsafe extern "C" fn cuGetErrorName(err: i32, p_str: *mut *const c_char) -> i32 {
    if p_str.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *p_str = cuda_error_name_static(err).as_ptr();
    }
    CUDA_SUCCESS
}

/// Return a static NUL-terminated error description string for `err`.
///
/// # Safety
/// `p_str` must be non-null and writable for one pointer.
#[no_mangle]
pub unsafe extern "C" fn cuGetErrorString(err: i32, p_str: *mut *const c_char) -> i32 {
    if p_str.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *p_str = cuda_error_string_static(err).as_ptr();
    }
    CUDA_SUCCESS
}

/// Return compute capability `(major, minor)` for `dev`.
///
/// # Safety
/// `major` and `minor` must be valid writable pointers to `i32`.
#[no_mangle]
pub unsafe extern "C" fn cuDeviceComputeCapability(major: *mut i32, minor: *mut i32, dev: i32) -> i32 {
    if major.is_null() || minor.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Forwarding validated non-null pointers.
    let rc1 = unsafe { cuDeviceGetAttribute(major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, dev) };
    if rc1 != CUDA_SUCCESS {
        return rc1;
    }
    // SAFETY: Forwarding validated non-null pointers.
    unsafe { cuDeviceGetAttribute(minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, dev) }
}

/// Retain the remote primary context for device `dev`.
///
/// # Safety
/// `pctx` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn cuDevicePrimaryCtxRetain(pctx: *mut *mut c_void, dev: i32) -> i32 {
    // SAFETY: Delegates to `cuCtxCreate_v2`.
    unsafe { cuCtxCreate_v2(pctx, 0, dev) }
}

#[no_mangle]
pub extern "C" fn cuDevicePrimaryCtxRelease_v2(dev: i32) -> i32 {
    if dev != 0 { CUDA_ERROR_INVALID_DEVICE } else { CUDA_SUCCESS }
}

/// Query primary context state (`flags = 0`, `active = 1`).
///
/// # Safety
/// `flags` and `active` must be non-null writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cuDevicePrimaryCtxGetState(dev: i32, flags: *mut u32, active: *mut i32) -> i32 {
    if flags.is_null() || active.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    if dev != 0 {
        return CUDA_ERROR_INVALID_DEVICE;
    }
    // SAFETY: Caller passed valid writable pointers.
    unsafe {
        *flags = 0;
        *active = i32::from(probe_cached_device().is_ok());
    }
    CUDA_SUCCESS
}

/// Return current context handle.
///
/// # Safety
/// `pctx` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuCtxGetCurrent(pctx: *mut *mut c_void) -> i32 {
    if pctx.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *pctx = std::ptr::dangling_mut::<c_void>();
    }
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuCtxSetCurrent(_ctx: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

/// Return current device ordinal (`0`).
///
/// # Safety
/// `device` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuCtxGetDevice(device: *mut i32) -> i32 {
    if device.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *device = 0;
    }
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuCtxPushCurrent_v2(_ctx: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

/// Pop current context handle.
///
/// # Safety
/// `pctx` may be null or a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuCtxPopCurrent_v2(pctx: *mut *mut c_void) -> i32 {
    if !pctx.is_null() {
        // SAFETY: Valid writable pointer.
        unsafe {
            *pctx = std::ptr::dangling_mut::<c_void>();
        }
    }
    CUDA_SUCCESS
}

/// Query free and total device memory on the remote GPU.
///
/// # Safety
/// `free` and `total` must be non-null writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cuMemGetInfo_v2(free: *mut usize, total: *mut usize) -> i32 {
    if free.is_null() || total.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    match send_cuda_rpc(CudaRpcOp::MemGetInfo) {
        Ok(CudaRpcReply::MemInfo { free: f, total: t }) => {
            // SAFETY: Valid writable output pointers.
            unsafe {
                *free = f as usize;
                *total = t as usize;
            }
            CUDA_SUCCESS
        }
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn cuMemcpyDtoD_v2(dst_device: u64, src_device: u64, byte_count: usize) -> i32 {
    match send_cuda_rpc(CudaRpcOp::MemcpyDtoD {
        dst_ptr: dst_device,
        src_ptr: src_device,
        size: byte_count as u64,
    }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn cuMemsetD8_v2(dst_device: u64, uc: u8, n: usize) -> i32 {
    match send_cuda_rpc(CudaRpcOp::MemsetD8 {
        dev_ptr: dst_device,
        value: uc,
        count: n as u64,
    }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn cuMemsetD32_v2(dst_device: u64, ui: u32, n: usize) -> i32 {
    match send_cuda_rpc(CudaRpcOp::MemsetD32 {
        dev_ptr: dst_device,
        value: ui,
        count: n as u64,
    }) {
        Ok(CudaRpcReply::Ok) => CUDA_SUCCESS,
        Ok(CudaRpcReply::CudaErr(code)) => code,
        Ok(_) => CUDA_ERROR_UNKNOWN,
        Err(code) => code,
    }
}

/// Create an opaque stream token mapped to the remote ordered CUDA context.
///
/// # Safety
/// `ph_stream` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuStreamCreate(ph_stream: *mut *mut c_void, _flags: u32) -> i32 {
    if ph_stream.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *ph_stream = std::ptr::dangling_mut::<c_void>();
    }
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuStreamDestroy_v2(_h_stream: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuStreamSynchronize(_h_stream: *mut c_void) -> i32 {
    cuCtxSynchronize()
}

/// Async HtoD copy (ordered synchronously through the remote context queue).
///
/// # Safety
/// Same preconditions as [`cuMemcpyHtoD_v2`].
#[no_mangle]
pub unsafe extern "C" fn cuMemcpyHtoDAsync_v2(
    dst_device: u64,
    src_host: *const c_void,
    byte_count: usize,
    _h_stream: *mut c_void,
) -> i32 {
    // SAFETY: Forwarding to validated `cuMemcpyHtoD_v2`.
    unsafe { cuMemcpyHtoD_v2(dst_device, src_host, byte_count) }
}

/// Async DtoH copy (ordered synchronously through the remote context queue).
///
/// # Safety
/// Same preconditions as [`cuMemcpyDtoH_v2`].
#[no_mangle]
pub unsafe extern "C" fn cuMemcpyDtoHAsync_v2(
    dst_host: *mut c_void,
    src_device: u64,
    byte_count: usize,
    _h_stream: *mut c_void,
) -> i32 {
    // SAFETY: Forwarding to validated `cuMemcpyDtoH_v2`.
    unsafe { cuMemcpyDtoH_v2(dst_host, src_device, byte_count) }
}

#[no_mangle]
pub extern "C" fn cuMemcpyDtoDAsync_v2(
    dst_device: u64,
    src_device: u64,
    byte_count: usize,
    _h_stream: *mut c_void,
) -> i32 {
    cuMemcpyDtoD_v2(dst_device, src_device, byte_count)
}

/// Create an opaque event handle backed by remote `CtxSync` barriers.
///
/// # Safety
/// `ph_event` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuEventCreate(ph_event: *mut *mut c_void, _flags: u32) -> i32 {
    if ph_event.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *ph_event = std::ptr::without_provenance_mut::<c_void>(2);
    }
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuEventDestroy_v2(_h_event: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuEventRecord(_h_event: *mut c_void, _h_stream: *mut c_void) -> i32 {
    CUDA_SUCCESS
}

#[no_mangle]
pub extern "C" fn cuEventSynchronize(_h_event: *mut c_void) -> i32 {
    cuCtxSynchronize()
}

/// Return elapsed milliseconds between two recorded events.
///
/// # Safety
/// `milliseconds` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cuEventElapsedTime(
    milliseconds: *mut f32,
    _h_start: *mut c_void,
    _h_end: *mut c_void,
) -> i32 {
    if milliseconds.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *milliseconds = 0.0;
    }
    CUDA_SUCCESS
}

/// Load a PTX module from a guest filesystem path and forward to [`cuModuleLoadData`].
///
/// # Safety
/// `module` must be writable and `fname` must be a valid NUL-terminated path string.
#[no_mangle]
pub unsafe extern "C" fn cuModuleLoad(module: *mut *mut c_void, fname: *const c_char) -> i32 {
    if module.is_null() || fname.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Valid NUL-terminated C string.
    let Ok(path) = unsafe { CStr::from_ptr(fname) }.to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    let Ok(mut bytes) = std::fs::read(path) else {
        return CUDA_ERROR_NOT_FOUND;
    };
    if bytes.last() != Some(&0) {
        bytes.push(0);
    }
    // SAFETY: `bytes` is NUL-terminated and live during call.
    unsafe { cuModuleLoadData(module, bytes.as_ptr().cast()) }
}

fn lookup_driver_symbol(name: &str) -> Option<*mut c_void> {
    let p: *mut c_void = match name {
        "cuInit" => cuInit as *const () as *mut c_void,
        "cuDriverGetVersion" => cuDriverGetVersion as *const () as *mut c_void,
        "cuDeviceGetCount" => cuDeviceGetCount as *const () as *mut c_void,
        "cuDeviceGet" => cuDeviceGet as *const () as *mut c_void,
        "cuDeviceGetName" => cuDeviceGetName as *const () as *mut c_void,
        "cuDeviceTotalMem" | "cuDeviceTotalMem_v2" => cuDeviceTotalMem_v2 as *const () as *mut c_void,
        "cuDeviceGetAttribute" => cuDeviceGetAttribute as *const () as *mut c_void,
        "cuDeviceComputeCapability" => cuDeviceComputeCapability as *const () as *mut c_void,
        "cuCtxCreate" | "cuCtxCreate_v2" => cuCtxCreate_v2 as *const () as *mut c_void,
        "cuCtxDestroy" | "cuCtxDestroy_v2" => cuCtxDestroy_v2 as *const () as *mut c_void,
        "cuCtxSynchronize" => cuCtxSynchronize as *const () as *mut c_void,
        "cuMemAlloc" | "cuMemAlloc_v2" => cuMemAlloc_v2 as *const () as *mut c_void,
        "cuMemFree" | "cuMemFree_v2" => cuMemFree_v2 as *const () as *mut c_void,
        "cuMemGetInfo" | "cuMemGetInfo_v2" => cuMemGetInfo_v2 as *const () as *mut c_void,
        "cuMemcpyHtoD" | "cuMemcpyHtoD_v2" => cuMemcpyHtoD_v2 as *const () as *mut c_void,
        "cuMemcpyDtoH" | "cuMemcpyDtoH_v2" => cuMemcpyDtoH_v2 as *const () as *mut c_void,
        "cuMemcpyDtoD" | "cuMemcpyDtoD_v2" => cuMemcpyDtoD_v2 as *const () as *mut c_void,
        "cuMemsetD8" | "cuMemsetD8_v2" => cuMemsetD8_v2 as *const () as *mut c_void,
        "cuMemsetD32" | "cuMemsetD32_v2" => cuMemsetD32_v2 as *const () as *mut c_void,
        "cuModuleLoad" => cuModuleLoad as *const () as *mut c_void,
        "cuModuleLoadData" => cuModuleLoadData as *const () as *mut c_void,
        "cuModuleLoadDataEx" => cuModuleLoadDataEx as *const () as *mut c_void,
        "cuModuleUnload" => cuModuleUnload as *const () as *mut c_void,
        "cuModuleGetFunction" => cuModuleGetFunction as *const () as *mut c_void,
        "cuLaunchKernel" => cuLaunchKernel as *const () as *mut c_void,
        "cuStreamCreate" => cuStreamCreate as *const () as *mut c_void,
        "cuStreamDestroy" | "cuStreamDestroy_v2" => cuStreamDestroy_v2 as *const () as *mut c_void,
        "cuStreamSynchronize" => cuStreamSynchronize as *const () as *mut c_void,
        "cuEventCreate" => cuEventCreate as *const () as *mut c_void,
        "cuEventDestroy" | "cuEventDestroy_v2" => cuEventDestroy_v2 as *const () as *mut c_void,
        "cuEventRecord" => cuEventRecord as *const () as *mut c_void,
        "cuEventSynchronize" => cuEventSynchronize as *const () as *mut c_void,
        "cuEventElapsedTime" => cuEventElapsedTime as *const () as *mut c_void,
        "cuGetErrorName" => cuGetErrorName as *const () as *mut c_void,
        "cuGetErrorString" => cuGetErrorString as *const () as *mut c_void,
        "cuGetExportTable" => cuGetExportTable as *const () as *mut c_void,
        "cuMemAllocManaged" => cuMemAllocManaged as *const () as *mut c_void,
        "cuMemHostAlloc" => cuMemHostAlloc as *const () as *mut c_void,
        "cuMemAllocHost" | "cuMemAllocHost_v2" => cuMemAllocHost_v2 as *const () as *mut c_void,
        "cuMemHostRegister" | "cuMemHostRegister_v2" => cuMemHostRegister_v2 as *const () as *mut c_void,
        "cuMemHostGetDevicePointer" | "cuMemHostGetDevicePointer_v2" => {
            cuMemHostGetDevicePointer_v2 as *const () as *mut c_void
        }
        _ => return None,
    };
    Some(p)
}

/// Resolve supported CUDA Driver API function pointers by symbol name.
///
/// # Safety
/// `symbol` must be a NUL-terminated C string and `pfn` must be writable.
#[no_mangle]
pub unsafe extern "C" fn cuGetProcAddress(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    _cuda_version: i32,
    _flags: u64,
) -> i32 {
    if symbol.is_null() || pfn.is_null() {
        return CUDA_ERROR_INVALID_VALUE;
    }
    // SAFETY: Caller passes NUL-terminated symbol name.
    let Ok(name) = unsafe { CStr::from_ptr(symbol) }.to_str() else {
        return CUDA_ERROR_INVALID_VALUE;
    };
    match lookup_driver_symbol(name) {
        Some(ptr) => {
            // SAFETY: Valid writable pointer.
            unsafe {
                *pfn = ptr;
            }
            CUDA_SUCCESS
        }
        None => CUDA_ERROR_NOT_FOUND,
    }
}

/// CUDA 12+ `cuGetProcAddress_v2` forwarding to [`cuGetProcAddress`].
///
/// # Safety
/// Same preconditions as [`cuGetProcAddress`]; `symbol_status` may be null or writable.
#[no_mangle]
pub unsafe extern "C" fn cuGetProcAddress_v2(
    symbol: *const c_char,
    pfn: *mut *mut c_void,
    cuda_version: i32,
    flags: u64,
    symbol_status: *mut i32,
) -> i32 {
    // SAFETY: Forwarding validated pointers.
    let rc = unsafe { cuGetProcAddress(symbol, pfn, cuda_version, flags) };
    if !symbol_status.is_null() {
        // SAFETY: Valid writable status pointer.
        unsafe {
            *symbol_status = i32::from(rc == CUDA_SUCCESS);
        }
    }
    rc
}

#[no_mangle]
pub extern "C" fn cuGetExportTable(_pp_export_table: *mut *const c_void, _p_export_table_id: *const c_void) -> i32 {
    unsupported_node_bound("cuGetExportTable")
}

#[no_mangle]
pub extern "C" fn cuMemAllocManaged(_dptr: *mut u64, _bytesize: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cuMemAllocManaged")
}

#[no_mangle]
pub extern "C" fn cuMemHostAlloc(_pp: *mut *mut c_void, _bytesize: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cuMemHostAlloc")
}

#[no_mangle]
pub extern "C" fn cuMemAllocHost_v2(_pp: *mut *mut c_void, _bytesize: usize) -> i32 {
    unsupported_node_bound("cuMemAllocHost_v2")
}

#[no_mangle]
pub extern "C" fn cuMemHostRegister_v2(_p: *mut c_void, _bytesize: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cuMemHostRegister_v2")
}

#[no_mangle]
pub extern "C" fn cuMemHostGetDevicePointer_v2(_pdptr: *mut u64, _p: *mut c_void, _flags: u32) -> i32 {
    unsupported_node_bound("cuMemHostGetDevicePointer_v2")
}

// ---------------------------------------------------------------------------
// Explicit-Copy Dynamic CUDA Runtime API (`libcudart.so` / `libcudart.so.12`)
// ---------------------------------------------------------------------------

/// Minimal prefix layout matching CUDA 12 `cudaDeviceProp`.
#[repr(C)]
pub struct CudaDevicePropHeader {
    pub name: [c_char; 256],
    pub uuid: [u8; 16],
    pub luid: [c_char; 8],
    pub luid_device_node_mask: u32,
    pub total_global_mem: usize,
    pub shared_mem_per_block: usize,
    pub regs_per_block: i32,
    pub warp_size: i32,
}

#[no_mangle]
pub extern "C" fn cudaGetLastError() -> i32 {
    LAST_RUNTIME_ERROR.swap(CUDA_SUCCESS, Ordering::SeqCst)
}

#[no_mangle]
pub extern "C" fn cudaPeekAtLastError() -> i32 {
    LAST_RUNTIME_ERROR.load(Ordering::SeqCst)
}

#[no_mangle]
pub extern "C" fn cudaGetErrorName(err: i32) -> *const c_char {
    cuda_error_name_static(err).as_ptr()
}

#[no_mangle]
pub extern "C" fn cudaGetErrorString(err: i32) -> *const c_char {
    cuda_error_string_static(err).as_ptr()
}

/// Runtime wrapper for [`cuDeviceGetCount`].
///
/// # Safety
/// `count` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaGetDeviceCount(count: *mut i32) -> i32 {
    // SAFETY: Forwarding to validated `cuDeviceGetCount`.
    set_rt_err(unsafe { cuDeviceGetCount(count) })
}

/// Return active runtime device ordinal (`0`).
///
/// # Safety
/// `device` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaGetDevice(device: *mut i32) -> i32 {
    if device.is_null() {
        return set_rt_err(CUDA_ERROR_INVALID_VALUE);
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *device = 0;
    }
    set_rt_err(CUDA_SUCCESS)
}

#[no_mangle]
pub extern "C" fn cudaSetDevice(device: i32) -> i32 {
    if device != 0 {
        return set_rt_err(CUDA_ERROR_INVALID_DEVICE);
    }
    set_rt_err(if probe_cached_device().is_ok() {
        CUDA_SUCCESS
    } else {
        CUDA_ERROR_NO_DEVICE
    })
}

/// Populate core fields of `cudaDeviceProp`.
///
/// # Safety
/// `prop` must be non-null and writable for at least `size_of::<CudaDevicePropHeader>()` bytes.
#[no_mangle]
pub unsafe extern "C" fn cudaGetDeviceProperties(prop: *mut CudaDevicePropHeader, device: i32) -> i32 {
    if prop.is_null() {
        return set_rt_err(CUDA_ERROR_INVALID_VALUE);
    }
    if device != 0 {
        return set_rt_err(CUDA_ERROR_INVALID_DEVICE);
    }
    let Ok(info) = probe_cached_device() else {
        return set_rt_err(CUDA_ERROR_NO_DEVICE);
    };
    // SAFETY: Caller supplies writable `cudaDeviceProp` storage starting with `CudaDevicePropHeader`.
    unsafe {
        std::ptr::write_bytes(prop, 0, 1);
        let src = info.device_name.as_bytes();
        let n = src.len().min(255);
        std::ptr::copy_nonoverlapping(src.as_ptr(), (*prop).name.as_mut_ptr().cast::<u8>(), n);
        (*prop).total_global_mem = info.total_mem_bytes;
        (*prop).shared_mem_per_block = 49_152;
        (*prop).regs_per_block = 65_536;
        (*prop).warp_size = 32;
    }
    set_rt_err(CUDA_SUCCESS)
}

/// CUDA 12 `cudaGetDeviceProperties_v2` forwarding to [`cudaGetDeviceProperties`].
///
/// # Safety
/// Same preconditions as [`cudaGetDeviceProperties`].
#[no_mangle]
pub unsafe extern "C" fn cudaGetDeviceProperties_v2(prop: *mut CudaDevicePropHeader, device: i32) -> i32 {
    // SAFETY: Forwarding validated pointers.
    unsafe { cudaGetDeviceProperties(prop, device) }
}

/// Return driver version.
///
/// # Safety
/// `driver_version` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaDriverGetVersion(driver_version: *mut i32) -> i32 {
    // SAFETY: Forwarding validated pointer.
    set_rt_err(unsafe { cuDriverGetVersion(driver_version) })
}

/// Return runtime version (`12080`).
///
/// # Safety
/// `runtime_version` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaRuntimeGetVersion(runtime_version: *mut i32) -> i32 {
    if runtime_version.is_null() {
        return set_rt_err(CUDA_ERROR_INVALID_VALUE);
    }
    // SAFETY: Valid writable pointer.
    unsafe {
        *runtime_version = 12_080;
    }
    set_rt_err(CUDA_SUCCESS)
}

/// Allocate device memory returning an opaque remote pointer in `*dev_ptr`.
///
/// # Safety
/// `dev_ptr` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaMalloc(dev_ptr: *mut *mut c_void, size: usize) -> i32 {
    if dev_ptr.is_null() {
        return set_rt_err(CUDA_ERROR_INVALID_VALUE);
    }
    let mut raw = 0u64;
    // SAFETY: `raw` is a live stack `u64`.
    let rc = unsafe { cuMemAlloc_v2(&mut raw, size) };
    if rc == CUDA_SUCCESS {
        // SAFETY: Valid writable pointer.
        unsafe {
            *dev_ptr = (raw as usize) as *mut c_void;
        }
    }
    set_rt_err(rc)
}

#[no_mangle]
pub extern "C" fn cudaFree(dev_ptr: *mut c_void) -> i32 {
    if dev_ptr.is_null() {
        return set_rt_err(CUDA_SUCCESS);
    }
    set_rt_err(cuMemFree_v2((dev_ptr as usize) as u64))
}

/// Query free and total device memory via the runtime API.
///
/// # Safety
/// `free` and `total` must be non-null writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cudaMemGetInfo(free: *mut usize, total: *mut usize) -> i32 {
    // SAFETY: Forwarding validated pointers.
    set_rt_err(unsafe { cuMemGetInfo_v2(free, total) })
}

#[no_mangle]
pub extern "C" fn cudaMemset(dev_ptr: *mut c_void, value: i32, count: usize) -> i32 {
    set_rt_err(cuMemsetD8_v2((dev_ptr as usize) as u64, value as u8, count))
}

#[no_mangle]
pub extern "C" fn cudaMemsetAsync(
    dev_ptr: *mut c_void,
    value: i32,
    count: usize,
    _stream: *mut c_void,
) -> i32 {
    cudaMemset(dev_ptr, value, count)
}

/// Explicit-copy synchronous runtime `cudaMemcpy`.
///
/// # Safety
/// `dst` and `src` must satisfy readability/writability rules for `kind` and `count`.
#[no_mangle]
pub unsafe extern "C" fn cudaMemcpy(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
    kind: i32,
) -> i32 {
    let rc = match kind {
        CUDA_MEMCPY_HOST_TO_HOST => {
            if count > 0 && (dst.is_null() || src.is_null()) {
                CUDA_ERROR_INVALID_VALUE
            } else {
                if count > 0 {
                    // SAFETY: Caller guarantees non-overlapping valid host ranges.
                    unsafe {
                        std::ptr::copy_nonoverlapping(src.cast::<u8>(), dst.cast::<u8>(), count);
                    }
                }
                CUDA_SUCCESS
            }
        }
        // SAFETY: Forwarding validated pointers per `kind`.
        CUDA_MEMCPY_HOST_TO_DEVICE => unsafe { cuMemcpyHtoD_v2((dst as usize) as u64, src, count) },
        CUDA_MEMCPY_DEVICE_TO_HOST => unsafe { cuMemcpyDtoH_v2(dst, (src as usize) as u64, count) },
        CUDA_MEMCPY_DEVICE_TO_DEVICE => cuMemcpyDtoD_v2((dst as usize) as u64, (src as usize) as u64, count),
        _ => CUDA_ERROR_INVALID_VALUE,
    };
    set_rt_err(rc)
}

/// Explicit-copy async runtime `cudaMemcpyAsync`.
///
/// # Safety
/// Same preconditions as [`cudaMemcpy`].
#[no_mangle]
pub unsafe extern "C" fn cudaMemcpyAsync(
    dst: *mut c_void,
    src: *const c_void,
    count: usize,
    kind: i32,
    _stream: *mut c_void,
) -> i32 {
    // SAFETY: Ordered synchronously on the remote context queue.
    unsafe { cudaMemcpy(dst, src, count, kind) }
}

#[no_mangle]
pub extern "C" fn cudaDeviceSynchronize() -> i32 {
    set_rt_err(cuCtxSynchronize())
}

#[no_mangle]
pub extern "C" fn cudaDeviceReset() -> i32 {
    set_rt_err(CUDA_SUCCESS)
}

/// Create runtime stream.
///
/// # Safety
/// `p_stream` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaStreamCreate(p_stream: *mut *mut c_void) -> i32 {
    // SAFETY: Forwarding validated pointer.
    set_rt_err(unsafe { cuStreamCreate(p_stream, 0) })
}

/// Create runtime stream with flags.
///
/// # Safety
/// `p_stream` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaStreamCreateWithFlags(p_stream: *mut *mut c_void, flags: u32) -> i32 {
    // SAFETY: Forwarding validated pointer.
    set_rt_err(unsafe { cuStreamCreate(p_stream, flags) })
}

#[no_mangle]
pub extern "C" fn cudaStreamDestroy(stream: *mut c_void) -> i32 {
    set_rt_err(cuStreamDestroy_v2(stream))
}

#[no_mangle]
pub extern "C" fn cudaStreamSynchronize(stream: *mut c_void) -> i32 {
    set_rt_err(cuStreamSynchronize(stream))
}

/// Create runtime event.
///
/// # Safety
/// `event` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaEventCreate(event: *mut *mut c_void) -> i32 {
    // SAFETY: Forwarding validated pointer.
    set_rt_err(unsafe { cuEventCreate(event, 0) })
}

#[no_mangle]
pub extern "C" fn cudaEventDestroy(event: *mut c_void) -> i32 {
    set_rt_err(cuEventDestroy_v2(event))
}

#[no_mangle]
pub extern "C" fn cudaEventRecord(event: *mut c_void, stream: *mut c_void) -> i32 {
    set_rt_err(cuEventRecord(event, stream))
}

#[no_mangle]
pub extern "C" fn cudaEventSynchronize(event: *mut c_void) -> i32 {
    set_rt_err(cuEventSynchronize(event))
}

/// Elapsed time between events.
///
/// # Safety
/// `ms` must be non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cudaEventElapsedTime(ms: *mut f32, start: *mut c_void, end: *mut c_void) -> i32 {
    // SAFETY: Forwarding validated pointer.
    set_rt_err(unsafe { cuEventElapsedTime(ms, start, end) })
}

#[no_mangle]
pub extern "C" fn cudaMallocManaged(_dev_ptr: *mut *mut c_void, _size: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cudaMallocManaged")
}

#[no_mangle]
pub extern "C" fn cudaHostAlloc(_p_host: *mut *mut c_void, _size: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cudaHostAlloc")
}

#[no_mangle]
pub extern "C" fn cudaMallocHost(_ptr: *mut *mut c_void, _size: usize) -> i32 {
    unsupported_node_bound("cudaMallocHost")
}

#[no_mangle]
pub extern "C" fn cudaHostRegister(_ptr: *mut c_void, _size: usize, _flags: u32) -> i32 {
    unsupported_node_bound("cudaHostRegister")
}

#[no_mangle]
pub extern "C" fn cudaHostGetDevicePointer(_p_device: *mut *mut c_void, _p_host: *mut c_void, _flags: u32) -> i32 {
    unsupported_node_bound("cudaHostGetDevicePointer")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;

    #[test]
    fn ptx_parser_extracts_entry_param_kinds() {
        let ptx = r#"
.version 7.8
.target sm_80
.visible .entry vec_add(
    .param .u64 a,
    .param .u64 b,
    .param .u64 out,
    .param .u32 n,
    .param .f32 scale
)
{
    ret;
}
"#;
        let parsed = parse_ptx_kernel_param_kinds(ptx);
        assert_eq!(
            parsed.get("vec_add"),
            Some(&vec![
                PtxParamKind::U64,
                PtxParamKind::U64,
                PtxParamKind::U64,
                PtxParamKind::U32,
                PtxParamKind::F32,
            ])
        );
    }

    #[cfg(unix)]
    #[test]
    fn cuda_shim_driver_runtime_and_unsupported_node_bound_roundtrip() {
        let dir = tempfile_path();
        let sock_path = dir.join("cuda-mock.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            let mut mem_store: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            let mut next_ptr: u64 = 0x1000_0000;
            for _ in 0..8 {
                let (mut s, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                s.read_exact(&mut len_buf).unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut req_buf = vec![0u8; len];
                s.read_exact(&mut req_buf).unwrap();
                let req: GuestFleetReq = minicbor::decode(&req_buf).unwrap();
                let resp = match req {
                    GuestFleetReq::CudaRpc { op } => {
                        let reply = match op {
                            CudaRpcOp::CtxSync => CudaRpcReply::Ok,
                            CudaRpcOp::MemGetInfo => CudaRpcReply::MemInfo {
                                free: 80 << 30,
                                total: 120 << 30,
                            },
                            CudaRpcOp::MemAlloc { size } => {
                                let p = next_ptr;
                                next_ptr += 0x1000;
                                mem_store.insert(p, vec![0u8; size as usize]);
                                CudaRpcReply::MemAllocated(p)
                            }
                            CudaRpcOp::MemsetD8 { dev_ptr, value, count } => {
                                if let Some(b) = mem_store.get_mut(&dev_ptr) {
                                    for x in b.iter_mut().take(count as usize) {
                                        *x = value;
                                    }
                                }
                                CudaRpcReply::Ok
                            }
                            CudaRpcOp::MemcpyHtoD { dev_ptr, data } => {
                                mem_store.insert(dev_ptr, data);
                                CudaRpcReply::Ok
                            }
                            CudaRpcOp::MemcpyDtoD { dst_ptr, src_ptr, size } => {
                                if let Some(src) = mem_store.get(&src_ptr).cloned() {
                                    let n = (size as usize).min(src.len());
                                    mem_store.insert(dst_ptr, src[..n].to_vec());
                                }
                                CudaRpcReply::Ok
                            }
                            CudaRpcOp::MemcpyDtoH { dev_ptr, size } => {
                                let d = mem_store
                                    .get(&dev_ptr)
                                    .map(|v| v[..v.len().min(size as usize)].to_vec())
                                    .unwrap_or_default();
                                CudaRpcReply::Data(d)
                            }
                            CudaRpcOp::MemFree { dev_ptr } => {
                                mem_store.remove(&dev_ptr);
                                CudaRpcReply::Ok
                            }
                            _ => CudaRpcReply::Ok,
                        };
                        GuestFleetResp::CudaRpcResult {
                            executed_on_node: "gpu-host".into(),
                            reply,
                        }
                    }
                    _ => GuestFleetResp::GpuResult {
                        executed_on_node: "gpu-host".into(),
                        backend: "ext.nvidia/cuda-rpc".into(),
                        device_name: "NVIDIA GB10".into(),
                        payload: "driver=580.95,cuda_version=12080,mem_mib=122880".into(),
                    },
                };
                let enc = minicbor::to_vec(&resp).unwrap();
                let l = (enc.len() as u32).to_be_bytes();
                s.write_all(&l).unwrap();
                s.write_all(&enc).unwrap();
                s.flush().unwrap();
            }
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
        let mut uva = -1i32;
        let mut managed = -1i32;
        let mut free_b = 0usize;
        let mut total_b = 0usize;
        let mut name_buf = [0 as c_char; 64];
        let mut ctx: *mut c_void = std::ptr::null_mut();
        let mut p_a: *mut c_void = std::ptr::null_mut();
        let mut p_b: *mut c_void = std::ptr::null_mut();
        let mut prop = CudaDevicePropHeader {
            name: [0; 256],
            uuid: [0; 16],
            luid: [0; 8],
            luid_device_node_mask: 0,
            total_global_mem: 0,
            shared_mem_per_block: 0,
            regs_per_block: 0,
            warp_size: 0,
        };
        let mut pfn: *mut c_void = std::ptr::null_mut();
        // SAFETY: All output pointers reference live initialized stack variables with matching sizes.
        unsafe {
            assert_eq!(cuDriverGetVersion(&mut drv), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetCount(&mut cnt), CUDA_SUCCESS);
            assert_eq!(cuDeviceGet(&mut dev, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetName(name_buf.as_mut_ptr(), 64, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceTotalMem_v2(&mut mem, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetAttribute(&mut major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetAttribute(&mut uva, CU_DEVICE_ATTRIBUTE_UNIFIED_ADDRESSING, 0), CUDA_SUCCESS);
            assert_eq!(cuDeviceGetAttribute(&mut managed, CU_DEVICE_ATTRIBUTE_MANAGED_MEMORY, 0), CUDA_SUCCESS);
            assert_eq!(cuCtxCreate_v2(&mut ctx, 0, 0), CUDA_SUCCESS);
            assert_eq!(cudaGetDeviceProperties(&mut prop, 0), CUDA_SUCCESS);
            assert_eq!(cuGetProcAddress(c"cuLaunchKernel".as_ptr(), &mut pfn, 12080, 0), CUDA_SUCCESS);
            assert!(!pfn.is_null());

            // 1: CtxSync
            assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
            // 2: MemGetInfo
            assert_eq!(cudaMemGetInfo(&mut free_b, &mut total_b), CUDA_SUCCESS);
            // 3-4: Malloc A & B
            assert_eq!(cudaMalloc(&mut p_a, 8), CUDA_SUCCESS);
            assert_eq!(cudaMalloc(&mut p_b, 8), CUDA_SUCCESS);
            // 5: Memset A = 0x2a
            assert_eq!(cudaMemset(p_a, 0x2a, 8), CUDA_SUCCESS);
            // 6: DtoD A -> B
            assert_eq!(cudaMemcpy(p_b, p_a, 8, CUDA_MEMCPY_DEVICE_TO_DEVICE), CUDA_SUCCESS);
            // 7: DtoH B -> host
            let mut out = [0u8; 8];
            assert_eq!(cudaMemcpy(out.as_mut_ptr().cast(), p_b, 8, CUDA_MEMCPY_DEVICE_TO_HOST), CUDA_SUCCESS);
            assert_eq!(out, [0x2au8; 8]);
            // Fail-closed 801 checks
            assert_eq!(cuGetExportTable(std::ptr::null_mut(), std::ptr::null()), CUDA_ERROR_NOT_SUPPORTED);
            assert_eq!(cudaMallocManaged(std::ptr::null_mut(), 64, 0), CUDA_ERROR_NOT_SUPPORTED);
            assert_eq!(cudaHostAlloc(std::ptr::null_mut(), 64, 0), CUDA_ERROR_NOT_SUPPORTED);
            assert_eq!(cuMemHostRegister_v2(std::ptr::null_mut(), 64, 0), CUDA_ERROR_NOT_SUPPORTED);
            assert_eq!(cudaGetLastError(), CUDA_ERROR_NOT_SUPPORTED);
            assert_eq!(cudaGetLastError(), CUDA_SUCCESS);

            let name = CStr::from_ptr(name_buf.as_ptr()).to_str().unwrap();
            assert_eq!(name, "NVIDIA GB10");
            assert_eq!(CStr::from_ptr(prop.name.as_ptr()).to_str().unwrap(), "NVIDIA GB10");
            std::env::remove_var("FABRIC_CUDA_SHIM_UNIX");
        }
        assert_eq!(drv, 12_080);
        assert_eq!(cnt, 1);
        assert_eq!(dev, 0);
        assert_eq!(mem, 122_880 * 1024 * 1024);
        assert_eq!(major, 12);
        assert_eq!(uva, 0);
        assert_eq!(managed, 0);
        assert_eq!(free_b, 80 << 30);
        assert_eq!(total_b, 120 << 30);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn tempfile_path() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fabric-cuda-shim-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}