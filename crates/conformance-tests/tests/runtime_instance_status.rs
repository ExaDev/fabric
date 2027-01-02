//! `ExecutionRuntime::instance_status` reports the size an instance has now, not the one it was claimed with.

use std::collections::BTreeMap;

use conformance_tests::MockExecutionRuntime;
use fabric_schema::identity::{EntityId, FabricId, HostId};
use fabric_schema::resources::{ResourceScope, VmComputeMetrics};
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeId,
    StatePresenterKind,
};
use fabric_traits::{ExecutionRuntime, FabricError, RuntimeClaimSpec, RuntimeInstanceStatus};
use fabric_vmm::core_vmm::CoreVmmRuntime;
use fabric_vmm::macos_runtimes::{CoreHvfRuntime, CoreVzRuntime};
use fabric_vmm::{CoreKvmRuntime, KvmLevel, LocalSandboxVmmDriver};

const MIB: u64 = 1024 * 1024;

fn claim_of(runtime: &dyn ExecutionRuntime) -> RuntimeClaimSpec {
    RuntimeClaimSpec {
        session_id: [0x51; 16],
        entity_id: EntityId([0x52; 32]),
        runtime_id: runtime.capabilities().runtime_id.clone(),
        artifact_root: ArtifactRoot {
            root_hash: [0x53; 32],
            media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
            size_bytes: 128,
            manifest_cbor: vec![0xa0],
            boot_payload: None,
            extra: BTreeMap::new(),
        },
        presenter_kind: StatePresenterKind::VmAttach,
        liveness_source: LivenessAndIdleSource::HostFlowAndProxy,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        vcpus: 2,
        memory_bytes: 256 * MIB,
        extra: BTreeMap::new(),
    }
}

#[tokio::test]
async fn status_follows_claim_and_resize_on_every_built_in_runtime() {
    let host = HostId([1; 32]);
    let fabric = FabricId([2; 5]);
    let dir = tempfile::tempdir().unwrap();
    let driver = LocalSandboxVmmDriver::open(dir.path(), 0, 4096).unwrap();
    let runtimes: [Box<dyn ExecutionRuntime>; 4] = [
        Box::new(CoreKvmRuntime::new(driver, host, fabric, KvmLevel::Level2FullGuest)),
        Box::new(CoreVmmRuntime::new(host, fabric)),
        Box::new(CoreVzRuntime::new(host, fabric)),
        Box::new(CoreHvfRuntime::new(host, fabric)),
    ];
    for runtime in runtimes {
        let id = runtime.capabilities().runtime_id.as_str().to_string();
        let status = |active_vcpus, memory_bytes| RuntimeInstanceStatus {
            session_id: [0x51; 16],
            active_vcpus,
            memory_bytes,
        };
        let handle = runtime.claim(claim_of(&*runtime)).await.unwrap();
        assert_eq!(runtime.instance_status(&handle).await, Ok(status(2, 256 * MIB)), "{id} claimed");
        runtime.resize(&handle, 5, 512 * MIB).await.unwrap();
        assert_eq!(runtime.instance_status(&handle).await, Ok(status(5, 512 * MIB)), "{id} resized");
        // A VM cannot run without a vCPU, so the status shows the one it kept.
        runtime.resize(&handle, 0, 512 * MIB).await.unwrap();
        assert_eq!(runtime.instance_status(&handle).await, Ok(status(1, 512 * MIB)), "{id} floor");
        runtime.quiesce(&handle).await.unwrap();
        assert!(
            matches!(runtime.instance_status(&handle).await, Err(FabricError::NotFound(_))),
            "{id} released"
        );
    }
}

#[tokio::test]
async fn runtime_that_does_not_size_instances_says_so() {
    let runtime = MockExecutionRuntime::new(
        "ext.example/worker",
        MediaType::RAW_CAS_DIR,
        StatePresenterKind::CasDirect,
        LivenessAndIdleSource::RuntimeReported,
    );
    assert_eq!(runtime.capabilities().runtime_id, RuntimeId::new("ext.example/worker").unwrap());
    let handle = runtime.claim(claim_of(&runtime)).await.unwrap();
    assert!(matches!(
        runtime.instance_status(&handle).await,
        Err(FabricError::Unsupported(_))
    ));
}

#[test]
fn active_vcpus_is_an_instance_metric() {
    let [metric] = VmComputeMetrics::otel_descriptors() else {
        panic!("one metric expected");
    };
    assert_eq!(metric.metric_name, "core.compute.active_vcpus");
    assert_eq!(metric.scope, ResourceScope::Instance);
}
