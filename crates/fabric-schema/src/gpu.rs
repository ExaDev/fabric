//! GPU compute dispatch decision shared by the component that owns the policy and the components that carry it out.
//!
//! `devlease` alone decides. `remexec` and `fabric-node` receive a [`GpuDispatchDecision`] and either follow it or fail, and never choose another path. A bare-host path does not exist here, so no consumer can fall back to one.

use crate::identity::HostId;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// Process sandbox around a workload that shares the host's GPU. A host without its sandbox refuses the workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum GpuSandbox {
    /// Linux mount and namespace sandbox (`bwrap`).
    #[n(0)]
    LinuxBubblewrap,
    /// macOS Darwin sandbox profile (`sandbox-exec`).
    #[n(1)]
    MacosSeatbelt,
}

/// Way in which a GPU workload reaches its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum GpuDispatchPath {
    /// The CUDA calls of an unmodified guest process are carried to the device's host.
    #[n(0)]
    CudaApiRemoting,
    /// An explicit Metal compute request runs on the device's host.
    #[n(1)]
    MetalComputeRpc,
    /// The microVM moves to the device's host, which passes the device through with VFIO under a `node-bound` lease.
    #[n(2)]
    NodeBoundVfioMigration,
    /// The workload runs on the device's host inside a process sandbox. Only a trusted pool under the `SignedArtifactOnly` attestation profile may opt in.
    #[n(3)]
    TrustedPoolSandbox {
        #[n(0)]
        sandbox: GpuSandbox,
    },
}

/// Reason why no path may carry a GPU workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum GpuDispatchRefusal {
    /// No reachable host has a free device of the requested kind.
    #[n(0)]
    NoEligibleDevice,
    /// The workload is confidential, and every available path would expose it to a host.
    #[n(1)]
    ConfidentialWorkload,
    /// Only the sandboxed path is left, and the workload's pool is not trusted or has not opted in.
    #[n(2)]
    PoolNotTrusted,
    /// Only the sandboxed path is left, and the device's host has no working sandbox.
    #[n(3)]
    SandboxUnavailable,
}

/// Decision of the GPU dispatch policy for one workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
pub enum GpuDispatchDecision {
    /// Run on `device_host` through `path`, and through no other path.
    #[n(0)]
    Dispatch {
        #[n(0)]
        device_host: HostId,
        #[n(1)]
        path: GpuDispatchPath,
    },
    /// Do not run the workload on any GPU.
    #[n(1)]
    Refuse {
        #[n(0)]
        reason: GpuDispatchRefusal,
    },
}
