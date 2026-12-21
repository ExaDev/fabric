//! Isolated pure-Rust CUDA Driver API (`libcuda.so.1`) shim forwarding device discovery and
//! telemetry queries over `AF_VSOCK` port `5001` (`GuestFleetReq::GpuDispatch`).
//!
//! Uses `unsafe` strictly inside `extern "C"` ABI pointer-dereference boundaries; all RPC
//! framing, parsing, and caching are safe Rust.

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_void};
use std::io::{self, Read, Write};
use std::sync::{Mutex, OnceLock};

use fabric_schema::guest_rpc::{
    CudaKernelArg, CudaRpcOp, CudaRpcReply, GuestFleetReq, GuestFleetResp,
    MAX_GUEST_RPC_FRAME_LEN,
};
#[cfg(target_os = "linux")]
use fabric_schema::guest_rpc::HOST_FLEET_VSOCK_PORT;

const CUDA_SUCCESS: i32 = 0;
const CUDA_ERROR_INVALID_VALUE: i32 = 1;
const CUDA_ERROR_NOT_INITIALIZED: i32 = 3;
const CUDA_ERROR_NO_DEVICE: i32 = 100;
const CUDA_ERROR_INVALID_DEVICE: i32 = 101;
const CUDA_ERROR_INVALID_HANDLE: i32 = 400;
const CUDA_ERROR_UNKNOWN: i32 = 999;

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
            let _ = path;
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

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn cuda_shim_c_abi_roundtrip_against_mock_fleet_endpoint() {
        let dir = tempfile_path();
        let sock_path = dir.join("cuda-mock.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut len_buf = [0u8; 4];
                s.read_exact(&mut len_buf).unwrap();
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut req_buf = vec![0u8; len];
                s.read_exact(&mut req_buf).unwrap();
                let req: GuestFleetReq = minicbor::decode(&req_buf).unwrap();
                let resp = match req {
                    GuestFleetReq::CudaRpc { .. } => GuestFleetResp::CudaRpcResult {
                        executed_on_node: "gpu-host".into(),
                        reply: CudaRpcReply::Ok,
                    },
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
