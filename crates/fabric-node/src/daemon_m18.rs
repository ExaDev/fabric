//! Milestone M18 daemon methods:
//! - Real remote CUDA Driver API execution (`PeerFrameOp::GpuCudaRpc` -> `libcuda.so.1`)
//! - Real remote Apple Metal compute shader execution (`PeerFrameOp::GpuMetalCompute` -> `objc2-metal`)

use fabric_schema::guest_rpc::{
    CudaKernelArg, CudaRpcOp, CudaRpcReply, GuestFleetReq, GuestFleetResp, RawBuffer,
};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::daemon::{FabricDaemon, PeerEntry, PeerFrameOp};
#[cfg(unix)]
use crate::daemon::write_framed_bytes;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct MetalComputeReq {
    #[n(0)]
    pub msl_source: String,
    #[n(1)]
    pub fn_name: String,
    #[n(2)]
    pub input_a_bits: Vec<u32>,
    #[n(3)]
    pub input_b_bits: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct MetalComputeResp {
    #[n(0)]
    pub executed_on_node: String,
    #[n(1)]
    pub device_name: String,
    #[n(2)]
    pub output_bits: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct MetalComputeMultiReq {
    #[n(0)]
    pub msl_source: String,
    #[n(1)]
    pub fn_name: String,
    #[n(2)]
    pub input_buffers: Vec<RawBuffer>,
    #[n(3)]
    pub output_buffer_lens: Vec<u32>,
    #[n(4)]
    pub grid_dim: [u32; 3],
    #[n(5)]
    pub threadgroup_dim: [u32; 3],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct MetalComputeMultiResp {
    #[n(0)]
    pub executed_on_node: String,
    #[n(1)]
    pub device_name: String,
    #[n(2)]
    pub outputs: Vec<RawBuffer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct CudaRpcEnvelopeResp {
    #[n(0)]
    pub executed_on_node: String,
    #[n(1)]
    pub reply: CudaRpcReply,
}

#[cfg(target_os = "linux")]
fn to_host_cuda_op(op: CudaRpcOp) -> fabric_linux_ffi::cuda_host::HostCudaOp {
    use fabric_linux_ffi::cuda_host::{HostCudaArg, HostCudaOp};
    match op {
        CudaRpcOp::CtxCreate => HostCudaOp::CtxCreate,
        CudaRpcOp::CtxDestroy => HostCudaOp::CtxDestroy,
        CudaRpcOp::CtxSync => HostCudaOp::CtxSync,
        CudaRpcOp::MemAlloc { size } => HostCudaOp::MemAlloc { size },
        CudaRpcOp::MemFree { dev_ptr } => HostCudaOp::MemFree { dev_ptr },
        CudaRpcOp::MemcpyHtoD { dev_ptr, data } => HostCudaOp::MemcpyHtoD { dev_ptr, data },
        CudaRpcOp::MemcpyDtoH { dev_ptr, size } => HostCudaOp::MemcpyDtoH { dev_ptr, size },
        CudaRpcOp::ModuleLoadData { ptx } => HostCudaOp::ModuleLoadData { ptx },
        CudaRpcOp::ModuleUnload { module_id } => HostCudaOp::ModuleUnload { module_id },
        CudaRpcOp::ModuleGetFunction { module_id, name } => {
            HostCudaOp::ModuleGetFunction { module_id, name }
        }
        CudaRpcOp::LaunchKernel {
            func_id,
            grid_dim,
            block_dim,
            shared_mem_bytes,
            args,
        } => HostCudaOp::LaunchKernel {
            func_id,
            grid_dim,
            block_dim,
            shared_mem_bytes,
            args: args
                .into_iter()
                .map(|a| match a {
                    CudaKernelArg::DevicePtr(v) => HostCudaArg::DevicePtr(v),
                    CudaKernelArg::U32(v) => HostCudaArg::U32(v),
                    CudaKernelArg::U64(v) => HostCudaArg::U64(v),
                    CudaKernelArg::F32Bits(v) => HostCudaArg::F32(v),
                })
                .collect(),
        },
        CudaRpcOp::MemGetInfo => HostCudaOp::MemGetInfo,
        CudaRpcOp::MemcpyDtoD {
            dst_ptr,
            src_ptr,
            size,
        } => HostCudaOp::MemcpyDtoD {
            dst_ptr,
            src_ptr,
            size,
        },
        CudaRpcOp::MemsetD8 {
            dev_ptr,
            value,
            count,
        } => HostCudaOp::MemsetD8 {
            dev_ptr,
            value,
            count,
        },
        CudaRpcOp::MemsetD32 {
            dev_ptr,
            value,
            count,
        } => HostCudaOp::MemsetD32 {
            dev_ptr,
            value,
            count,
        },
    }
}

#[cfg(target_os = "linux")]
fn from_host_cuda_reply(reply: fabric_linux_ffi::cuda_host::HostCudaReply) -> CudaRpcReply {
    use fabric_linux_ffi::cuda_host::HostCudaReply;
    match reply {
        HostCudaReply::CtxCreated => CudaRpcReply::CtxCreated,
        HostCudaReply::Ok => CudaRpcReply::Ok,
        HostCudaReply::MemAllocated(ptr) => CudaRpcReply::MemAllocated(ptr),
        HostCudaReply::Data(data) => CudaRpcReply::Data(data),
        HostCudaReply::Handle(h) => CudaRpcReply::Handle(h),
        HostCudaReply::CudaErr(code) => CudaRpcReply::CudaErr(code),
        HostCudaReply::MemInfo { free, total } => CudaRpcReply::MemInfo { free, total },
    }
}

#[cfg(not(target_os = "linux"))]
fn _unused_arg_marker(_arg: &CudaKernelArg) {}

impl FabricDaemon {
    async fn execute_local_cuda_rpc(&self, op: CudaRpcOp) -> FabricResult<CudaRpcReply> {
        #[cfg(target_os = "linux")]
        {
            let host_op = to_host_cuda_op(op);
            let res = tokio::task::spawn_blocking(move || {
                fabric_linux_ffi::cuda_host::execute_host_cuda_op(host_op)
            })
            .await
            .map_err(|e| FabricError::Transport(format!("cuda worker join: {e}")))?
            .map_err(FabricError::Transport)?;
            Ok(from_host_cuda_reply(res))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = op;
            Err(FabricError::Unsupported(
                "local libcuda.so.1 execution requires Linux GPU host".into(),
            ))
        }
    }

    async fn execute_local_metal_compute(
        &self,
        req: MetalComputeReq,
    ) -> FabricResult<MetalComputeResp> {
        #[cfg(target_os = "macos")]
        {
            let node_name = self.identity.node_name.clone();
            let _preempt = devlease::probe_apple_owner_preempt();
            let (device_name, output) = tokio::task::spawn_blocking(move || {
                let a: Vec<f32> = req.input_a_bits.into_iter().map(f32::from_bits).collect();
                let b: Vec<f32> = req.input_b_bits.into_iter().map(f32::from_bits).collect();
                fabric_macos_ffi::metal_compute::run_metal_compute_msl(
                    &req.msl_source,
                    &req.fn_name,
                    &a,
                    &b,
                )
            })
            .await
            .map_err(|e| FabricError::Transport(format!("metal worker join: {e}")))?
            .map_err(FabricError::Transport)?;
            Ok(MetalComputeResp {
                executed_on_node: node_name,
                device_name,
                output_bits: output.into_iter().map(f32::to_bits).collect(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = req;
            Err(FabricError::Unsupported(
                "local Apple Metal compute requires macOS host".into(),
            ))
        }
    }

    async fn execute_local_metal_compute_multi(
        &self,
        req: MetalComputeMultiReq,
    ) -> FabricResult<MetalComputeMultiResp> {
        #[cfg(target_os = "macos")]
        {
            let node_name = self.identity.node_name.clone();
            let _preempt = devlease::probe_apple_owner_preempt();
            let (device_name, outputs) = tokio::task::spawn_blocking(move || {
                let inputs: Vec<Vec<u8>> = req.input_buffers.into_iter().map(|b| b.data).collect();
                let out_lens: Vec<usize> = req
                    .output_buffer_lens
                    .into_iter()
                    .map(|l| l as usize)
                    .collect();
                let grid = [
                    req.grid_dim[0] as usize,
                    req.grid_dim[1] as usize,
                    req.grid_dim[2] as usize,
                ];
                let tg = [
                    req.threadgroup_dim[0] as usize,
                    req.threadgroup_dim[1] as usize,
                    req.threadgroup_dim[2] as usize,
                ];
                fabric_macos_ffi::metal_compute::run_metal_compute_multi(
                    &req.msl_source,
                    &req.fn_name,
                    &inputs,
                    &out_lens,
                    grid,
                    tg,
                )
            })
            .await
            .map_err(|e| FabricError::Transport(format!("metal multi worker join: {e}")))?
            .map_err(FabricError::Transport)?;
            Ok(MetalComputeMultiResp {
                executed_on_node: node_name,
                device_name,
                outputs: outputs.into_iter().map(|data| RawBuffer { data }).collect(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = req;
            Err(FabricError::Unsupported(
                "local Apple Metal compute requires macOS host".into(),
            ))
        }
    }

    async fn find_runtime_peer(&self, runtime_id: &str) -> Option<PeerEntry> {
        let peers: Vec<PeerEntry> = self.peers.lock().await.values().cloned().collect();
        peers.into_iter().find(|entry| {
            entry
                .meta
                .runtimes
                .as_ref()
                .is_some_and(|rts| rts.iter().any(|r| r == runtime_id))
        })
    }

    pub(crate) async fn handle_m18_peer_op(
        &self,
        op: PeerFrameOp,
        payload: &[u8],
    ) -> Option<FabricResult<(PeerFrameOp, Vec<u8>)>> {
        match op {
            PeerFrameOp::GpuCudaRpc => {
                let res = async {
                    let req: CudaRpcOp = minicbor::decode(payload)
                        .map_err(|e| FabricError::InvalidState(format!("decode CudaRpcOp: {e}")))?;
                    let reply = self.execute_local_cuda_rpc(req).await?;
                    let out = CudaRpcEnvelopeResp {
                        executed_on_node: self.identity.node_name.clone(),
                        reply,
                    };
                    let enc = minicbor::to_vec(&out).map_err(|e| {
                        FabricError::InvalidState(format!("encode CudaRpcEnvelopeResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::GpuCudaRpc, enc))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::GpuMetalCompute => {
                let res = async {
                    let req: MetalComputeReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode MetalComputeReq: {e}"))
                    })?;
                    let out = self.execute_local_metal_compute(req).await?;
                    let enc = minicbor::to_vec(&out).map_err(|e| {
                        FabricError::InvalidState(format!("encode MetalComputeResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::GpuMetalCompute, enc))
                }
                .await;
                Some(res)
            }
            PeerFrameOp::GpuMetalComputeMulti => {
                let res = async {
                    let req: MetalComputeMultiReq = minicbor::decode(payload).map_err(|e| {
                        FabricError::InvalidState(format!("decode MetalComputeMultiReq: {e}"))
                    })?;
                    let out = self.execute_local_metal_compute_multi(req).await?;
                    let enc = minicbor::to_vec(&out).map_err(|e| {
                        FabricError::InvalidState(format!("encode MetalComputeMultiResp: {e}"))
                    })?;
                    Ok((PeerFrameOp::GpuMetalComputeMulti, enc))
                }
                .await;
                Some(res)
            }
            _ => None,
        }
    }

    #[cfg(unix)]
    pub(crate) async fn handle_m18_guest_req(
        &self,
        req: GuestFleetReq,
        stream: &mut UnixStream,
    ) -> Result<bool, FabricError> {
        match req {
            GuestFleetReq::CudaRpc { op } => {
                let local_meta = self.local_meta();
                let local_has_cuda = local_meta
                    .runtimes
                    .as_ref()
                    .is_some_and(|rts| rts.iter().any(|r| r == "ext.nvidia/cuda-rpc"));
                let resp = if local_has_cuda {
                    match self.execute_local_cuda_rpc(op).await {
                        Ok(reply) => GuestFleetResp::CudaRpcResult {
                            executed_on_node: local_meta.node_name,
                            reply,
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else if let Some(peer) = self.find_runtime_peer("ext.nvidia/cuda-rpc").await {
                    let enc = minicbor::to_vec(&op).unwrap_or_default();
                    match self
                        .call_peer_entry(&peer, PeerFrameOp::GpuCudaRpc, enc)
                        .await
                    {
                        Ok(r) => match minicbor::decode::<CudaRpcEnvelopeResp>(&r.payload) {
                            Ok(env) => GuestFleetResp::CudaRpcResult {
                                executed_on_node: env.executed_on_node,
                                reply: env.reply,
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: format!("decode CudaRpcEnvelopeResp: {e}"),
                            },
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else {
                    GuestFleetResp::Error {
                        message: "no fleet node exposes ext.nvidia/cuda-rpc".into(),
                    }
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::MetalCompute {
                msl_source,
                fn_name,
                input_a_bits,
                input_b_bits,
            } => {
                let mreq = MetalComputeReq {
                    msl_source,
                    fn_name,
                    input_a_bits,
                    input_b_bits,
                };
                let local_meta = self.local_meta();
                let local_has_metal = local_meta
                    .runtimes
                    .as_ref()
                    .is_some_and(|rts| rts.iter().any(|r| r == "ext.apple/metal-objc2"));
                let resp = if local_has_metal {
                    match self.execute_local_metal_compute(mreq).await {
                        Ok(out) => GuestFleetResp::MetalComputeResult {
                            executed_on_node: out.executed_on_node,
                            device_name: out.device_name,
                            output_bits: out.output_bits,
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else if let Some(peer) = self.find_runtime_peer("ext.apple/metal-objc2").await {
                    let enc = minicbor::to_vec(&mreq).unwrap_or_default();
                    match self
                        .call_peer_entry(&peer, PeerFrameOp::GpuMetalCompute, enc)
                        .await
                    {
                        Ok(r) => match minicbor::decode::<MetalComputeResp>(&r.payload) {
                            Ok(out) => GuestFleetResp::MetalComputeResult {
                                executed_on_node: out.executed_on_node,
                                device_name: out.device_name,
                                output_bits: out.output_bits,
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: format!("decode MetalComputeResp: {e}"),
                            },
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else {
                    GuestFleetResp::Error {
                        message: "no fleet node exposes ext.apple/metal-objc2".into(),
                    }
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            GuestFleetReq::MetalComputeMulti {
                peer,
                msl_source,
                fn_name,
                input_buffers,
                output_buffer_lens,
                grid_dim,
                threadgroup_dim,
            } => {
                let mreq = MetalComputeMultiReq {
                    msl_source,
                    fn_name,
                    input_buffers,
                    output_buffer_lens,
                    grid_dim,
                    threadgroup_dim,
                };
                let local_meta = self.local_meta();
                let local_name = local_meta.node_name.clone();
                let local_has_metal = local_meta
                    .runtimes
                    .as_ref()
                    .is_some_and(|rts| rts.iter().any(|r| r == "ext.apple/metal-objc2"));
                let resp = if let Some(ref target_name) = peer {
                    if target_name == &local_name || target_name == "local" || target_name == "self" {
                        match self.execute_local_metal_compute_multi(mreq).await {
                            Ok(out) => GuestFleetResp::MetalComputeMultiResult {
                                executed_on_node: out.executed_on_node,
                                device_name: out.device_name,
                                outputs: out.outputs,
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: e.to_string(),
                            },
                        }
                    } else {
                        match self.resolve_target_peer(target_name).await {
                            Ok(p) => {
                                let enc = minicbor::to_vec(&mreq).unwrap_or_default();
                                match self
                                    .call_peer_entry(&p, PeerFrameOp::GpuMetalComputeMulti, enc)
                                    .await
                                {
                                    Ok(r) => match minicbor::decode::<MetalComputeMultiResp>(&r.payload) {
                                        Ok(out) => GuestFleetResp::MetalComputeMultiResult {
                                            executed_on_node: out.executed_on_node,
                                            device_name: out.device_name,
                                            outputs: out.outputs,
                                        },
                                        Err(e) => GuestFleetResp::Error {
                                            message: format!("decode MetalComputeMultiResp: {e}"),
                                        },
                                    },
                                    Err(e) => GuestFleetResp::Error {
                                        message: e.to_string(),
                                    },
                                }
                            }
                            Err(e) => GuestFleetResp::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                } else if local_has_metal {
                    match self.execute_local_metal_compute_multi(mreq).await {
                        Ok(out) => GuestFleetResp::MetalComputeMultiResult {
                            executed_on_node: out.executed_on_node,
                            device_name: out.device_name,
                            outputs: out.outputs,
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else if let Some(p) = self.find_runtime_peer("ext.apple/metal-objc2").await {
                    let enc = minicbor::to_vec(&mreq).unwrap_or_default();
                    match self
                        .call_peer_entry(&p, PeerFrameOp::GpuMetalComputeMulti, enc)
                        .await
                    {
                        Ok(r) => match minicbor::decode::<MetalComputeMultiResp>(&r.payload) {
                            Ok(out) => GuestFleetResp::MetalComputeMultiResult {
                                executed_on_node: out.executed_on_node,
                                device_name: out.device_name,
                                outputs: out.outputs,
                            },
                            Err(e) => GuestFleetResp::Error {
                                message: format!("decode MetalComputeMultiResp: {e}"),
                            },
                        },
                        Err(e) => GuestFleetResp::Error {
                            message: e.to_string(),
                        },
                    }
                } else {
                    GuestFleetResp::Error {
                        message: "no fleet node exposes ext.apple/metal-objc2".into(),
                    }
                };
                if let Ok(b) = minicbor::to_vec(&resp) {
                    let _ = write_framed_bytes(stream, &b).await;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
