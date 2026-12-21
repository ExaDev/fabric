//! Dynamic `libcuda.so.1` CUDA Driver API host execution engine on Linux GPU nodes.

/// Returns whether dynamic CUDA loading is compiled for this target.
pub const fn host_cuda_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Supported kernel argument passed from remote guests to `cuLaunchKernel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCudaArg {
    DevicePtr(u64),
    U32(u32),
    U64(u64),
    F32(u32),
}

/// Operations executed on the dedicated host CUDA context thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCudaOp {
    CtxCreate,
    CtxDestroy,
    CtxSync,
    MemAlloc { size: u64 },
    MemFree { dev_ptr: u64 },
    MemcpyHtoD { dev_ptr: u64, data: Vec<u8> },
    MemcpyDtoH { dev_ptr: u64, size: u64 },
    ModuleLoadData { ptx: Vec<u8> },
    ModuleUnload { module_id: u64 },
    ModuleGetFunction { module_id: u64, name: String },
    LaunchKernel {
        func_id: u64,
        grid_dim: [u32; 3],
        block_dim: [u32; 3],
        shared_mem_bytes: u32,
        args: Vec<HostCudaArg>,
    },
    MemGetInfo,
    MemcpyDtoD { dst_ptr: u64, src_ptr: u64, size: u64 },
    MemsetD8 { dev_ptr: u64, value: u8, count: u64 },
    MemsetD32 { dev_ptr: u64, value: u32, count: u64 },
}

/// Result returned from the dedicated host CUDA context thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCudaReply {
    CtxCreated,
    Ok,
    MemAllocated(u64),
    Data(Vec<u8>),
    Handle(u64),
    CudaErr(i32),
    MemInfo { free: u64, total: u64 },
}

#[cfg(target_os = "linux")]
mod linux_cuda {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::{CString, c_char, c_void};
    use std::sync::mpsc::{Sender, channel};
    use std::sync::OnceLock;

    type CuResult = i32;
    type CuDevice = i32;
    type CuDevicePtr = u64;
    type CuContext = *mut c_void;
    type CuModule = *mut c_void;
    type CuFunction = *mut c_void;
    type CuStream = *mut c_void;

    struct CudaApi {
        _lib: *mut c_void,
        cu_init: unsafe extern "C" fn(u32) -> CuResult,
        cu_device_get: unsafe extern "C" fn(*mut CuDevice, i32) -> CuResult,
        cu_ctx_create_v2: unsafe extern "C" fn(*mut CuContext, u32, CuDevice) -> CuResult,
        cu_ctx_set_current: unsafe extern "C" fn(CuContext) -> CuResult,
        cu_ctx_synchronize: unsafe extern "C" fn() -> CuResult,
        cu_mem_alloc_v2: unsafe extern "C" fn(*mut CuDevicePtr, usize) -> CuResult,
        cu_mem_free_v2: unsafe extern "C" fn(CuDevicePtr) -> CuResult,
        cu_mem_get_info_v2: unsafe extern "C" fn(*mut usize, *mut usize) -> CuResult,
        cu_memcpy_htod_v2: unsafe extern "C" fn(CuDevicePtr, *const c_void, usize) -> CuResult,
        cu_memcpy_dtoh_v2: unsafe extern "C" fn(*mut c_void, CuDevicePtr, usize) -> CuResult,
        cu_memcpy_dtod_v2: unsafe extern "C" fn(CuDevicePtr, CuDevicePtr, usize) -> CuResult,
        cu_memset_d8_v2: unsafe extern "C" fn(CuDevicePtr, u8, usize) -> CuResult,
        cu_memset_d32_v2: unsafe extern "C" fn(CuDevicePtr, u32, usize) -> CuResult,
        cu_module_load_data: unsafe extern "C" fn(*mut CuModule, *const c_void) -> CuResult,
        cu_module_unload: unsafe extern "C" fn(CuModule) -> CuResult,
        cu_module_get_function:
            unsafe extern "C" fn(*mut CuFunction, CuModule, *const c_char) -> CuResult,
        cu_launch_kernel: unsafe extern "C" fn(
            CuFunction,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            u32,
            CuStream,
            *mut *mut c_void,
            *mut *mut c_void,
        ) -> CuResult,
    }

    unsafe fn sym<T: Copy>(lib: *mut c_void, name: &'static std::ffi::CStr) -> Result<T, String> {
        // SAFETY: Caller holds a valid `dlopen` library handle and NUL-terminated symbol name.
        let p = unsafe { libc::dlsym(lib, name.as_ptr()) };
        if p.is_null() {
            return Err(format!("missing CUDA symbol {}", name.to_string_lossy()));
        }
        // SAFETY: Symbol pointer matches the exact CUDA Driver API signature `T`.
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
    }

    impl CudaApi {
        fn load() -> Result<Self, String> {
            let candidates = [
                c"/usr/lib/aarch64-linux-gnu/libcuda.so.1",
                c"/usr/lib/x86_64-linux-gnu/libcuda.so.1",
                c"libcuda.so.1",
            ];
            let mut lib = std::ptr::null_mut();
            for cand in candidates {
                // SAFETY: Valid static C string path passed to `dlopen`.
                let h = unsafe { libc::dlopen(cand.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
                if !h.is_null() {
                    lib = h;
                    break;
                }
            }
            if lib.is_null() {
                return Err("unable to dlopen libcuda.so.1".into());
            }
            // SAFETY: Loaded real NVIDIA Driver API shared object matching CUDA v2 ABI.
            unsafe {
                Ok(Self {
                    _lib: lib,
                    cu_init: sym(lib, c"cuInit")?,
                    cu_device_get: sym(lib, c"cuDeviceGet")?,
                    cu_ctx_create_v2: sym(lib, c"cuCtxCreate_v2")?,
                    cu_ctx_set_current: sym(lib, c"cuCtxSetCurrent")?,
                    cu_ctx_synchronize: sym(lib, c"cuCtxSynchronize")?,
                    cu_mem_alloc_v2: sym(lib, c"cuMemAlloc_v2")?,
                    cu_mem_free_v2: sym(lib, c"cuMemFree_v2")?,
                    cu_mem_get_info_v2: sym(lib, c"cuMemGetInfo_v2")?,
                    cu_memcpy_htod_v2: sym(lib, c"cuMemcpyHtoD_v2")?,
                    cu_memcpy_dtoh_v2: sym(lib, c"cuMemcpyDtoH_v2")?,
                    cu_memcpy_dtod_v2: sym(lib, c"cuMemcpyDtoD_v2")?,
                    cu_memset_d8_v2: sym(lib, c"cuMemsetD8_v2")?,
                    cu_memset_d32_v2: sym(lib, c"cuMemsetD32_v2")?,
                    cu_module_load_data: sym(lib, c"cuModuleLoadData")?,
                    cu_module_unload: sym(lib, c"cuModuleUnload")?,
                    cu_module_get_function: sym(lib, c"cuModuleGetFunction")?,
                    cu_launch_kernel: sym(lib, c"cuLaunchKernel")?,
                })
            }
        }
    }

    type Cmd = (HostCudaOp, Sender<Result<HostCudaReply, String>>);
    static WORKER: OnceLock<Sender<Cmd>> = OnceLock::new();

    fn worker_tx() -> &'static Sender<Cmd> {
        WORKER.get_or_init(|| {
            let (tx, rx) = channel::<Cmd>();
            std::thread::spawn(move || {
                let mut api_opt: Option<CudaApi> = None;
                let mut ctx: CuContext = std::ptr::null_mut();
                let mut next_id: u64 = 1;
                let mut modules: BTreeMap<u64, CuModule> = BTreeMap::new();
                let mut funcs: BTreeMap<u64, CuFunction> = BTreeMap::new();

                while let Ok((op, reply_tx)) = rx.recv() {
                    let res = (|| -> Result<HostCudaReply, String> {
                        if api_opt.is_none() {
                            let api = CudaApi::load()?;
                            // SAFETY: Initializing CUDA driver on device 0 on dedicated thread.
                            unsafe {
                                let rc = (api.cu_init)(0);
                                if rc != 0 {
                                    return Ok(HostCudaReply::CudaErr(rc));
                                }
                                let mut dev = 0;
                                let rc = (api.cu_device_get)(&mut dev, 0);
                                if rc != 0 {
                                    return Ok(HostCudaReply::CudaErr(rc));
                                }
                                let rc = (api.cu_ctx_create_v2)(&mut ctx, 0, dev);
                                if rc != 0 {
                                    return Ok(HostCudaReply::CudaErr(rc));
                                }
                            }
                            api_opt = Some(api);
                        }
                        let api = api_opt.as_ref().expect("initialized");
                        // SAFETY: `ctx` is a live primary CUDA context owned solely by this thread.
                        unsafe {
                            let _ = (api.cu_ctx_set_current)(ctx);
                            match op {
                                HostCudaOp::CtxCreate => Ok(HostCudaReply::CtxCreated),
                                HostCudaOp::CtxDestroy => Ok(HostCudaReply::Ok),
                                HostCudaOp::CtxSync => {
                                    let rc = (api.cu_ctx_synchronize)();
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemAlloc { size } => {
                                    let mut ptr: CuDevicePtr = 0;
                                    let rc = (api.cu_mem_alloc_v2)(&mut ptr, size as usize);
                                    Ok(if rc == 0 {
                                        HostCudaReply::MemAllocated(ptr)
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemFree { dev_ptr } => {
                                    let rc = (api.cu_mem_free_v2)(dev_ptr);
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemcpyHtoD { dev_ptr, data } => {
                                    let rc = (api.cu_memcpy_htod_v2)(
                                        dev_ptr,
                                        data.as_ptr().cast::<c_void>(),
                                        data.len(),
                                    );
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemcpyDtoH { dev_ptr, size } => {
                                    let mut buf = vec![0u8; size as usize];
                                    let rc = (api.cu_memcpy_dtoh_v2)(
                                        buf.as_mut_ptr().cast::<c_void>(),
                                        dev_ptr,
                                        buf.len(),
                                    );
                                    Ok(if rc == 0 {
                                        HostCudaReply::Data(buf)
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::ModuleLoadData { mut ptx } => {
                                    if ptx.last() != Some(&0) {
                                        ptx.push(0);
                                    }
                                    let mut m: CuModule = std::ptr::null_mut();
                                    let rc = (api.cu_module_load_data)(
                                        &mut m,
                                        ptx.as_ptr().cast::<c_void>(),
                                    );
                                    if rc != 0 {
                                        return Ok(HostCudaReply::CudaErr(rc));
                                    }
                                    let id = next_id;
                                    next_id = next_id.saturating_add(1);
                                    modules.insert(id, m);
                                    Ok(HostCudaReply::Handle(id))
                                }
                                HostCudaOp::ModuleUnload { module_id } => {
                                    if let Some(m) = modules.remove(&module_id) {
                                        let rc = (api.cu_module_unload)(m);
                                        return Ok(if rc == 0 {
                                            HostCudaReply::Ok
                                        } else {
                                            HostCudaReply::CudaErr(rc)
                                        });
                                    }
                                    Ok(HostCudaReply::Ok)
                                }
                                HostCudaOp::ModuleGetFunction { module_id, name } => {
                                    let Some(&m) = modules.get(&module_id) else {
                                        return Ok(HostCudaReply::CudaErr(400));
                                    };
                                    let cname = CString::new(name)
                                        .map_err(|_| "NUL in kernel name".to_string())?;
                                    let mut f: CuFunction = std::ptr::null_mut();
                                    let rc =
                                        (api.cu_module_get_function)(&mut f, m, cname.as_ptr());
                                    if rc != 0 {
                                        return Ok(HostCudaReply::CudaErr(rc));
                                    }
                                    let id = next_id;
                                    next_id = next_id.saturating_add(1);
                                    funcs.insert(id, f);
                                    Ok(HostCudaReply::Handle(id))
                                }
                                HostCudaOp::LaunchKernel {
                                    func_id,
                                    grid_dim,
                                    block_dim,
                                    shared_mem_bytes,
                                    args,
                                } => {
                                    let Some(&f) = funcs.get(&func_id) else {
                                        return Ok(HostCudaReply::CudaErr(400));
                                    };
                                    let mut storage: Vec<[u8; 8]> = args
                                        .iter()
                                        .map(|a| match *a {
                                            HostCudaArg::DevicePtr(v) | HostCudaArg::U64(v) => {
                                                v.to_ne_bytes()
                                            }
                                            HostCudaArg::U32(v) | HostCudaArg::F32(v) => {
                                                let mut slot = [0u8; 8];
                                                slot[0..4].copy_from_slice(&v.to_ne_bytes());
                                                slot
                                            }
                                        })
                                        .collect();
                                    let mut ptrs: Vec<*mut c_void> = storage
                                        .iter_mut()
                                        .map(|s| s.as_mut_ptr().cast::<c_void>())
                                        .collect();
                                    let rc = (api.cu_launch_kernel)(
                                        f,
                                        grid_dim[0],
                                        grid_dim[1],
                                        grid_dim[2],
                                        block_dim[0],
                                        block_dim[1],
                                        block_dim[2],
                                        shared_mem_bytes,
                                        std::ptr::null_mut(),
                                        ptrs.as_mut_ptr(),
                                        std::ptr::null_mut(),
                                    );
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemGetInfo => {
                                    let mut free: usize = 0;
                                    let mut total: usize = 0;
                                    let rc = (api.cu_mem_get_info_v2)(&mut free, &mut total);
                                    Ok(if rc == 0 {
                                        HostCudaReply::MemInfo {
                                            free: free as u64,
                                            total: total as u64,
                                        }
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemcpyDtoD {
                                    dst_ptr,
                                    src_ptr,
                                    size,
                                } => {
                                    let rc = (api.cu_memcpy_dtod_v2)(dst_ptr, src_ptr, size as usize);
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemsetD8 {
                                    dev_ptr,
                                    value,
                                    count,
                                } => {
                                    let rc = (api.cu_memset_d8_v2)(dev_ptr, value, count as usize);
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                                HostCudaOp::MemsetD32 {
                                    dev_ptr,
                                    value,
                                    count,
                                } => {
                                    let rc = (api.cu_memset_d32_v2)(dev_ptr, value, count as usize);
                                    Ok(if rc == 0 {
                                        HostCudaReply::Ok
                                    } else {
                                        HostCudaReply::CudaErr(rc)
                                    })
                                }
                            }
                        }
                    })();
                    let _ = reply_tx.send(res);
                }
            });
            tx
        })
    }

    pub fn dispatch(op: HostCudaOp) -> Result<HostCudaReply, String> {
        let (rtx, rrx) = channel();
        worker_tx()
            .send((op, rtx))
            .map_err(|_| "host CUDA worker stopped".to_string())?;
        rrx.recv()
            .map_err(|_| "host CUDA worker dropped reply".to_string())?
    }
}

/// Dispatch one CUDA Driver API operation on the local Linux GPU node's `libcuda.so.1`.
pub fn execute_host_cuda_op(op: HostCudaOp) -> Result<HostCudaReply, String> {
    #[cfg(target_os = "linux")]
    {
        linux_cuda::dispatch(op)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = op;
        Err("host libcuda.so.1 requires Linux".into())
    }
}
