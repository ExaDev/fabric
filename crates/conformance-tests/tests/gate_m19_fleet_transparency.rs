#![cfg(unix)]
//! Gate M19 conformance tests:
//! - Headroom-aware VM right-sizing bounded across eligible failover peers + macOS `vm_stat`
//! - `ExecIsolated` / `ExecIsolatedProcess` / `MetalComputeMulti` / expanded `CudaRpcOp` CBOR roundtrips
//! - Pre-`execve()` `node-bound` CUDA ELF heuristic and `LD_LIBRARY_PATH` stripping
//! - Live macOS multi-buffer Metal 2D compute execution (on macOS hosts)

use fabric_node::daemon_m19::set_cmdline_swap_mb;
use fabric_node::sizing::{HostHeadroomSample, SizingPolicy, compute_headroom_sizing};
use fabric_node::workspace::parse_macos_vm_stat_available_bytes;
use fabric_remexec_preload::{requires_node_bound_cuda_elf, strip_fabric_lib_from_ld_path};
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{
    CudaRpcOp, CudaRpcReply, GuestAgentReq, GuestExecId, GuestFleetReq, GuestFleetResp, RawBuffer,
};

#[test]
fn gate_m19_sizing_and_macos_vm_stat() {
    let sample_vm_stat = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                  1000.
Pages active:                                5000.
Pages inactive:                              2000.
Pages speculative:                            500.
Pages wired down:                             300.
Pages purgeable:                              500.
";
    let avail = parse_macos_vm_stat_available_bytes(sample_vm_stat).unwrap();
    assert_eq!(avail, 4000 * 16_384);

    let gib = |n: u64| n * 1024 * 1024 * 1024;
    let local = HostHeadroomSample {
        node_name: "node-a".into(),
        arch: "aarch64".into(),
        cpu_cores: 12,
        mem_total_bytes: gib(96),
        mem_free_bytes: gib(60),
        psi_mem_bp: 0,
        is_local: true,
    };
    let peers = vec![HostHeadroomSample {
        node_name: "node-b".into(),
        arch: "aarch64".into(),
        cpu_cores: 10,
        mem_total_bytes: gib(32),
        mem_free_bytes: gib(12),
        psi_mem_bp: 0,
        is_local: false,
    }];
    let sized = compute_headroom_sizing("default", &local, &peers, &SizingPolicy::default(), gib(20));
    assert_eq!(sized.vcpus, 4);
    assert_eq!(sized.memory_bytes, gib(8));
    assert!(sized.swap_ceiling_bytes >= gib(20));
    assert_eq!(sized.standby_shadow_reserved_vcpus, 0);
    assert_eq!(sized.standby_shadow_reserved_mem_bytes, 0);
    assert_eq!(
        set_cmdline_swap_mb("quiet fabric.swap_mb=1024 console=hvc0", gib(20)),
        "quiet console=hvc0 fabric.swap_mb=20480"
    );
}

#[test]
fn gate_m19_wire_roundtrips_and_node_bound_heuristic() {
    let argv = vec!["jq".to_string(), "--version".to_string()];
    let cwd = Some("/workspace".to_string());
    let env = vec![("K".to_string(), "V".to_string())];
    let stdin = b"hello".to_vec();
    for req in [
        GuestAgentReq::ExecIsolated {
            argv: argv.clone(),
            cwd: cwd.clone(),
            env: env.clone(),
            stdin: stdin.clone(),
            rootfs_epoch: 42,
        },
        GuestAgentReq::ExecIsolatedProcess {
            argv,
            cwd,
            env,
            stdin,
            rootfs_epoch: 42,
            exec_id: Some(GuestExecId([7; 16])),
            process: Some(ProcessAttributes { uid: 1000, gid: 1001, ..Default::default() }),
        },
    ] {
        let enc = minicbor::to_vec(&req).unwrap();
        let dec: GuestAgentReq = minicbor::decode(&enc).unwrap();
        assert_eq!(dec, req);
    }

    for op in [
        CudaRpcOp::MemGetInfo,
        CudaRpcOp::MemcpyDtoD {
            dst_ptr: 0x100,
            src_ptr: 0x200,
            size: 64,
        },
        CudaRpcOp::MemsetD8 {
            dev_ptr: 0x100,
            value: 7,
            count: 32,
        },
        CudaRpcOp::MemsetD32 {
            dev_ptr: 0x100,
            value: 0xdead_beef,
            count: 8,
        },
    ] {
        let b = minicbor::to_vec(&op).unwrap();
        let d: CudaRpcOp = minicbor::decode(&b).unwrap();
        assert_eq!(d, op);
    }

    let reply = CudaRpcReply::MemInfo {
        free: 64 << 30,
        total: 120 << 30,
    };
    assert_eq!(
        minicbor::decode::<CudaRpcReply>(&minicbor::to_vec(&reply).unwrap()).unwrap(),
        reply
    );

    let mreq = GuestFleetReq::MetalComputeMulti {
        peer: Some("gpu-mac".into()),
        msl_source: "kernel void k() {}".into(),
        fn_name: "k".into(),
        input_buffers: vec![RawBuffer { data: vec![1, 2, 3, 4] }],
        output_buffer_lens: vec![4],
        grid_dim: [1, 1, 1],
        threadgroup_dim: [1, 1, 1],
    };
    assert_eq!(
        minicbor::decode::<GuestFleetReq>(&minicbor::to_vec(&mreq).unwrap()).unwrap(),
        mreq
    );

    let mresp = GuestFleetResp::MetalComputeMultiResult {
        executed_on_node: "gpu-mac".into(),
        device_name: "Apple GPU".into(),
        outputs: vec![RawBuffer { data: vec![5, 6, 7, 8] }],
    };
    assert_eq!(
        minicbor::decode::<GuestFleetResp>(&minicbor::to_vec(&mresp).unwrap()).unwrap(),
        mresp
    );

    let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
    elf.extend_from_slice(b"cudaHostAlloc");
    assert!(requires_node_bound_cuda_elf(&elf));
    assert_eq!(
        strip_fabric_lib_from_ld_path("/run/fabric/lib:/usr/lib/cuda"),
        "/usr/lib/cuda"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn gate_m19_live_metal_multi_buffer_compute() {
    use devlease::metal_compute::{MetalComputeJob, run_metal_compute};
    use fabric_traits::FabricError;

    let msl = r#"
#include <metal_stdlib>
using namespace metal;
kernel void affine(
    device const float* x [[buffer(0)]],
    device const float* scale [[buffer(1)]],
    device const float* bias [[buffer(2)]],
    device float* y [[buffer(3)]],
    uint gid [[thread_position_in_grid]]) {
    y[gid] = x[gid] * scale[gid] + bias[gid];
}
"#;
    let enc_f = |xs: &[f32]| xs.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
    let dec_f = |bs: &[u8]| -> Vec<f32> {
        bs.as_chunks::<4>()
            .0
            .iter()
            .map(|&c| f32::from_le_bytes(c))
            .collect()
    };
    let job = MetalComputeJob {
        msl_source: msl.into(),
        fn_name: "affine".into(),
        inputs: vec![enc_f(&[1.0, 2.0, 3.0]), enc_f(&[2.0, 3.0, 4.0]), enc_f(&[10.0, 20.0, 30.0])],
        output_lens: vec![12],
        grid_dim: [3, 1, 1],
        threadgroup_dim: [3, 1, 1],
    };
    match run_metal_compute(&job) {
        Ok(output) => {
            assert!(!output.device_name.is_empty());
            assert_eq!(dec_f(&output.outputs[0]), vec![12.0, 26.0, 42.0]);
        }
        // Only a virtual machine has no Metal device.
        Err(FabricError::Unsupported(why)) => {
            let in_vm = std::process::Command::new("sysctl").args(["-n", "kern.hv_vmm_present"]).output().unwrap();
            assert_eq!(in_vm.stdout, b"1\n", "{why}");
        }
        Err(err) => panic!("Metal compute failed: {err}"),
    }
}
