//! Milestone M18 conformance gate:
//! - `seccomp_unotify` BPF filter construction and trapped `/dev/*` path matching
//! - `CudaRpcOp` / `MetalCompute` `minicbor` wire roundtrips
//! - Real Apple Metal MSL compute execution on macOS Apple Silicon GPUs
//! - Real `libcuda.so.1` PTX vector-add execution on Linux CUDA hosts (when hardware is present)

use fabric_linux_ffi::seccomp::{
    AUDIT_ARCH_AARCH64, SECCOMP_RET_ALLOW, SECCOMP_RET_USER_NOTIF, SYS_OPENAT2,
    SYS_OPENAT_AARCH64, build_openat_notify_bpf, is_trapped_device_path,
};
use fabric_schema::guest_rpc::{CudaKernelArg, CudaRpcOp, GuestFleetReq, GuestFleetResp};

#[test]
fn gate_m18_seccomp_filter_and_rpc_wire_roundtrip() {
    let bpf = build_openat_notify_bpf(AUDIT_ARCH_AARCH64, SYS_OPENAT_AARCH64, SYS_OPENAT2);
    assert_eq!(bpf.len(), 7);
    assert_eq!(bpf[5].k, SECCOMP_RET_USER_NOTIF);
    assert_eq!(bpf[6].k, SECCOMP_RET_ALLOW);
    assert!(is_trapped_device_path("/dev/nvidia0"));
    assert!(is_trapped_device_path("/dev/fabric-metal0"));
    assert!(!is_trapped_device_path("/dev/urandom"));

    let req = GuestFleetReq::CudaRpc {
        op: CudaRpcOp::LaunchKernel {
            func_id: 7,
            grid_dim: [1, 1, 1],
            block_dim: [4, 1, 1],
            shared_mem_bytes: 0,
            args: vec![
                CudaKernelArg::DevicePtr(0x1000),
                CudaKernelArg::U32(4),
                CudaKernelArg::F32Bits(2.5f32.to_bits()),
            ],
        },
    };
    let enc = minicbor::to_vec(&req).unwrap();
    let dec: GuestFleetReq = minicbor::decode(&enc).unwrap();
    assert_eq!(dec, req);

    let mresp = GuestFleetResp::MetalComputeResult {
        executed_on_node: "gpu-mac".into(),
        device_name: "Apple GPU".into(),
        output_bits: vec![11.5f32.to_bits(), 22.25f32.to_bits()],
    };
    let menc = minicbor::to_vec(&mresp).unwrap();
    let mdec: GuestFleetResp = minicbor::decode(&menc).unwrap();
    assert_eq!(mdec, mresp);
}

#[test]
#[cfg(target_os = "macos")]
fn gate_m18_live_apple_metal_compute_executes_shader() {
    let msl = r#"
#include <metal_stdlib>
using namespace metal;
kernel void vec_add(
    device const float* a [[buffer(0)]],
    device const float* b [[buffer(1)]],
    device float* out [[buffer(2)]],
    uint gid [[thread_position_in_grid]]) {
    out[gid] = a[gid] + b[gid];
}
"#;
    let a = [1.5f32, 2.25, 3.0, 4.75];
    let b = [10.0f32, 20.0, 30.0, 40.0];
    let (dev, out) =
        match fabric_macos_ffi::metal_compute::run_metal_compute_msl(msl, "vec_add", &a, &b) {
            Ok(res) => res,
            Err(err) if err.contains("no Metal device available") => {
                let in_vm = std::process::Command::new("sysctl")
                    .args(["-n", "kern.hv_vmm_present"])
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .is_some_and(|s| s.trim() == "1");
                if in_vm {
                    return;
                }
                panic!("Metal compute failed on bare-metal macOS host: {err}");
            }
            Err(err) => panic!("Metal compute failed: {err}"),
        };
    assert!(!dev.is_empty());
    assert_eq!(out, vec![11.5, 22.25, 33.0, 44.75]);
}

#[test]
#[cfg(target_os = "linux")]
fn gate_m18_live_cuda_ptx_compute_when_gpu_present() {
    use fabric_linux_ffi::cuda_host::{HostCudaArg, HostCudaOp, HostCudaReply, execute_host_cuda_op};
    if !std::path::Path::new("/dev/nvidia0").exists() {
        return;
    }
    let ptx = r#"
.version 7.8
.target sm_80
.address_size 64
.visible .entry vec_add(
    .param .u64 a,
    .param .u64 b,
    .param .u64 out,
    .param .u32 n
)
{
    .reg .pred %p<2>;
    .reg .f32 %f<4>;
    .reg .b32 %r<5>;
    .reg .b64 %rd<10>;
    ld.param.u64 %rd1, [a];
    ld.param.u64 %rd2, [b];
    ld.param.u64 %rd3, [out];
    ld.param.u32 %r1, [n];
    mov.u32 %r2, %ctaid.x;
    mov.u32 %r3, %ntid.x;
    mov.u32 %r4, %tid.x;
    mad.lo.s32 %r2, %r2, %r3, %r4;
    setp.ge.u32 %p1, %r2, %r1;
    @%p1 bra DONE;
    mul.wide.u32 %rd4, %r2, 4;
    add.s64 %rd5, %rd1, %rd4;
    add.s64 %rd6, %rd2, %rd4;
    add.s64 %rd7, %rd3, %rd4;
    ld.global.f32 %f1, [%rd5];
    ld.global.f32 %f2, [%rd6];
    add.f32 %f3, %f1, %f2;
    st.global.f32 [%rd7], %f3;
DONE:
    ret;
}
"#;
    let a: [f32; 4] = [1.5, 2.25, 3.0, 4.75];
    let b: [f32; 4] = [10.0, 20.0, 30.0, 40.0];
    let bytes_a: Vec<u8> = a.iter().flat_map(|v| v.to_ne_bytes()).collect();
    let bytes_b: Vec<u8> = b.iter().flat_map(|v| v.to_ne_bytes()).collect();

    let HostCudaReply::MemAllocated(pa) = execute_host_cuda_op(HostCudaOp::MemAlloc { size: 16 }).unwrap() else { panic!("alloc a"); };
    let HostCudaReply::MemAllocated(pb) = execute_host_cuda_op(HostCudaOp::MemAlloc { size: 16 }).unwrap() else { panic!("alloc b"); };
    let HostCudaReply::MemAllocated(po) = execute_host_cuda_op(HostCudaOp::MemAlloc { size: 16 }).unwrap() else { panic!("alloc out"); };
    assert_eq!(execute_host_cuda_op(HostCudaOp::MemcpyHtoD { dev_ptr: pa, data: bytes_a }).unwrap(), HostCudaReply::Ok);
    assert_eq!(execute_host_cuda_op(HostCudaOp::MemcpyHtoD { dev_ptr: pb, data: bytes_b }).unwrap(), HostCudaReply::Ok);
    let HostCudaReply::Handle(mod_id) = execute_host_cuda_op(HostCudaOp::ModuleLoadData { ptx: ptx.as_bytes().to_vec() }).unwrap() else { panic!("load ptx"); };
    let HostCudaReply::Handle(fn_id) = execute_host_cuda_op(HostCudaOp::ModuleGetFunction { module_id: mod_id, name: "vec_add".into() }).unwrap() else { panic!("get fn"); };
    assert_eq!(
        execute_host_cuda_op(HostCudaOp::LaunchKernel {
            func_id: fn_id,
            grid_dim: [1, 1, 1],
            block_dim: [4, 1, 1],
            shared_mem_bytes: 0,
            args: vec![
                HostCudaArg::DevicePtr(pa),
                HostCudaArg::DevicePtr(pb),
                HostCudaArg::DevicePtr(po),
                HostCudaArg::U32(4),
            ],
        })
        .unwrap(),
        HostCudaReply::Ok
    );
    assert_eq!(execute_host_cuda_op(HostCudaOp::CtxSync).unwrap(), HostCudaReply::Ok);
    let HostCudaReply::Data(out_bytes) = execute_host_cuda_op(HostCudaOp::MemcpyDtoH { dev_ptr: po, size: 16 }).unwrap() else { panic!("dtoh"); };
    let out: Vec<f32> = out_bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&c| f32::from_ne_bytes(c))
        .collect();
    assert_eq!(out, vec![11.5, 22.25, 33.0, 44.75]);
    let _ = execute_host_cuda_op(HostCudaOp::ModuleUnload { module_id: mod_id });
    let _ = execute_host_cuda_op(HostCudaOp::MemFree { dev_ptr: pa });
    let _ = execute_host_cuda_op(HostCudaOp::MemFree { dev_ptr: pb });
    let _ = execute_host_cuda_op(HostCudaOp::MemFree { dev_ptr: po });
}
