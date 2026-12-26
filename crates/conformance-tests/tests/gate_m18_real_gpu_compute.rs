//! Milestone M18 conformance gate:
//! - `seccomp_unotify` BPF filter construction and trapped `/dev/*` path matching
//! - `CudaRpcOp` / `MetalCompute` `minicbor` wire roundtrips
//! - Real Apple Metal MSL compute execution on macOS Apple Silicon GPUs
//! - Real `libcuda.so.1` PTX vector-add execution on Linux CUDA hosts (when hardware is present)

use fabric_linux_ffi::seccomp::{
    AUDIT_ARCH_AARCH64, SECCOMP_RET_ALLOW, SECCOMP_RET_USER_NOTIF, TRAPPED_AARCH64,
    build_devtrap_bpf, is_trapped_device_path,
};
use fabric_schema::guest_rpc::{CudaKernelArg, CudaRpcOp, GuestFleetReq, GuestFleetResp};

#[test]
fn gate_m18_seccomp_filter_and_rpc_wire_roundtrip() {
    let bpf = build_devtrap_bpf(AUDIT_ARCH_AARCH64, &TRAPPED_AARCH64);
    let answers = bpf.map(|instruction| instruction.k);
    assert!(answers.ends_with(&[SECCOMP_RET_USER_NOTIF, SECCOMP_RET_ALLOW]));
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
    use devlease::gpu_rpc::GpuRpcSession;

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
    let bits = |values: [f32; 4]| values.map(f32::to_bits).to_vec();
    let answer = GpuRpcSession::new("mac", [1; 16], Default::default()).serve(GuestFleetReq::MetalCompute {
        msl_source: msl.into(),
        fn_name: "vec_add".into(),
        input_a_bits: bits([1.5, 2.25, 3.0, 4.75]),
        input_b_bits: bits([10.0, 20.0, 30.0, 40.0]),
    });
    match answer {
        GuestFleetResp::MetalComputeResult { executed_on_node, device_name, output_bits } => {
            assert_eq!(executed_on_node, "mac");
            assert!(!device_name.is_empty());
            assert_eq!(output_bits, bits([11.5, 22.25, 33.0, 44.75]));
        }
        // Only a virtual machine has no Metal device.
        GuestFleetResp::Error { message } if message.contains("this Mac has no Metal GPU") => {
            let in_vm = std::process::Command::new("sysctl").args(["-n", "kern.hv_vmm_present"]).output().unwrap();
            assert_eq!(in_vm.stdout, b"1\n", "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
#[cfg(target_os = "linux")]
fn gate_m18_live_cuda_ptx_compute_when_gpu_present() {
    use devlease::cuda::CudaSession;
    use fabric_schema::guest_rpc::CudaRpcReply;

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
    let cuda = CudaSession::open().unwrap();
    let run = |op| cuda.execute(op).unwrap();
    let alloc = || match run(CudaRpcOp::MemAlloc { size: 16 }) {
        CudaRpcReply::MemAllocated(dev_ptr) => dev_ptr,
        other => panic!("{other:?}"),
    };
    let handle = |op| match run(op) {
        CudaRpcReply::Handle(id) => id,
        other => panic!("{other:?}"),
    };
    let bytes = |values: [f32; 4]| values.iter().flat_map(|v| v.to_ne_bytes()).collect::<Vec<u8>>();

    let (a, b, out) = (alloc(), alloc(), alloc());
    for (dev_ptr, values) in [(a, [1.5, 2.25, 3.0, 4.75]), (b, [10.0, 20.0, 30.0, 40.0])] {
        assert_eq!(run(CudaRpcOp::MemcpyHtoD { dev_ptr, data: bytes(values) }), CudaRpcReply::Ok);
    }
    let module_id = handle(CudaRpcOp::ModuleLoadData { ptx: ptx.as_bytes().to_vec() });
    let func_id = handle(CudaRpcOp::ModuleGetFunction { module_id, name: "vec_add".into() });
    let launched = run(CudaRpcOp::LaunchKernel {
        func_id,
        grid_dim: [1, 1, 1],
        block_dim: [4, 1, 1],
        shared_mem_bytes: 0,
        args: vec![
            CudaKernelArg::DevicePtr(a),
            CudaKernelArg::DevicePtr(b),
            CudaKernelArg::DevicePtr(out),
            CudaKernelArg::U32(4),
        ],
    });
    assert_eq!(launched, CudaRpcReply::Ok);
    assert_eq!(run(CudaRpcOp::CtxSync), CudaRpcReply::Ok);
    let sums = run(CudaRpcOp::MemcpyDtoH { dev_ptr: out, size: 16 });
    assert_eq!(sums, CudaRpcReply::Data(bytes([11.5, 22.25, 33.0, 44.75])));
}
