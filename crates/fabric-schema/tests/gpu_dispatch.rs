//! Wire contract of the GPU dispatch decision: every path and refusal survives, and an unknown one is refused.

use fabric_schema::gpu::{GpuDispatchDecision, GpuDispatchPath, GpuDispatchRefusal, GpuSandbox};
use fabric_schema::identity::HostId;

fn dispatch(path: GpuDispatchPath) -> GpuDispatchDecision {
    GpuDispatchDecision::Dispatch {
        device_host: HostId([7; 32]),
        path,
    }
}

#[test]
fn every_decision_survives_the_wire() {
    use GpuDispatchPath::*;
    use GpuDispatchRefusal::*;
    let paths = [
        CudaApiRemoting,
        MetalComputeRpc,
        NodeBoundVfioMigration,
        TrustedPoolSandbox { sandbox: GpuSandbox::LinuxBubblewrap },
        TrustedPoolSandbox { sandbox: GpuSandbox::MacosSeatbelt },
    ];
    let refusals = [NoEligibleDevice, ConfidentialWorkload, PoolNotTrusted, SandboxUnavailable];
    let decisions = paths
        .into_iter()
        .map(dispatch)
        .chain(refusals.into_iter().map(|reason| GpuDispatchDecision::Refuse { reason }));
    let mut seen = std::collections::BTreeSet::new();
    for decision in decisions {
        let wire = minicbor::to_vec(decision).unwrap();
        assert_eq!(minicbor::decode::<GpuDispatchDecision>(&wire).unwrap(), decision);
        assert!(seen.insert(wire), "{decision:?} shares its encoding");
    }
}

/// A consumer older than the policy must fail on a path or sandbox it does not know, never read it as another one.
#[test]
fn an_unknown_path_or_sandbox_is_refused() {
    let path_index = |index: u8| {
        let mut wire = Vec::new();
        minicbor::Encoder::new(&mut wire).array(2).unwrap().u8(index).unwrap().array(0).unwrap();
        wire
    };
    assert_eq!(
        minicbor::decode::<GpuDispatchPath>(&path_index(0)).unwrap(),
        GpuDispatchPath::CudaApiRemoting
    );
    assert!(minicbor::decode::<GpuDispatchPath>(&path_index(4)).is_err());
    assert!(minicbor::decode::<GpuSandbox>(&[1]).is_ok());
    assert!(minicbor::decode::<GpuSandbox>(&[2]).is_err());
}
