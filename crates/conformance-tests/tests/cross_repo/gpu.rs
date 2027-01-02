//! GPU work: the policy of `devlease` decides, and `remexec` carries the decision out.

use std::sync::Mutex;

use async_trait::async_trait;
use conformance_tests::detached_process_state;
use devlease::gpu_policy::{
    CudaApiSurface, GpuApi, GpuBinding, GpuOffer, GpuSession, GpuWorkload, classify_cuda_elf, decide_gpu_dispatch,
};
use fabric_schema::gpu::GpuSandbox;
use fabric_schema::identity::HostId;
use fabric_schema::runtime::{
    AttestationProfile, CheckpointAbi, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
};
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use remexec::fleet::InflightOffloads;
use remexec::gpu::{GpuSessionRunner, SessionGpu, run_gpu_exec};
use remexec::peer::{ExecOutput, PeerEnvironment, PeerRunner};

const HOME: HostId = HostId([1; 32]);
const NEAR: HostId = HostId([2; 32]);
const FAR: HostId = HostId([3; 32]);
const VRAM: u64 = 1 << 30;
const SANDBOX: GpuSandbox = GpuSandbox::LinuxBubblewrap;
const SHARED: GpuBinding = GpuBinding::HostDriver { sandbox: Some(SANDBOX) };

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Attach(HostId),
    InSession(SessionGpu),
    OnPeer(HostId, PeerEnvironment),
}

/// A session and its peers, which write down what they are asked to do.
#[derive(Default)]
struct Fleet {
    inflight: InflightOffloads,
    steps: Mutex<Vec<Step>>,
}

impl Fleet {
    fn step(&self, step: Step) -> ExecOutput {
        self.steps.lock().unwrap().push(step);
        ExecOutput { exit_code: 0, stdout: Vec::new(), stderr: Vec::new() }
    }

    /// Decide about `workload` with the numbers of commands that `remexec` counts now, and carry the decision out.
    async fn start(&self, workload: GpuWorkload, session: &GpuSession<'_>, offers: &[(HostId, GpuBinding)]) -> FabricResult<()> {
        let api = match workload {
            GpuWorkload::Cuda(_) => GpuApi::Cuda,
            GpuWorkload::MetalCompute | GpuWorkload::MetalProcess => GpuApi::Metal,
        };
        let offers: Vec<GpuOffer> = offers
            .iter()
            .map(|&(host_id, binding)| {
                GpuOffer { host_id, api, binding, free_vram_bytes: VRAM, inflight: self.inflight.on(host_id) }
            })
            .collect();
        let decision = decide_gpu_dispatch(workload, VRAM, session, &offers)?;
        run_gpu_exec(&decision, self, self, &self.inflight, &train()).await.map(|_| ())
    }

    fn take_steps(&self) -> Vec<Step> {
        std::mem::take(&mut self.steps.lock().unwrap())
    }
}

#[async_trait]
impl GpuSessionRunner for Fleet {
    async fn run(&self, gpu: SessionGpu, _spec: &ExecSpec) -> FabricResult<ExecOutput> {
        Ok(self.step(Step::InSession(gpu)))
    }

    async fn attach_device_on(&self, device_host: HostId) -> FabricResult<()> {
        self.step(Step::Attach(device_host));
        Ok(())
    }
}

#[async_trait]
impl PeerRunner for Fleet {
    async fn run(&self, peer: HostId, environment: PeerEnvironment, _spec: &ExecSpec) -> FabricResult<ExecOutput> {
        assert_eq!(self.inflight.on(peer), 1, "the command counts while it runs");
        Ok(self.step(Step::OnPeer(peer, environment)))
    }
}

fn train() -> ExecSpec {
    ExecSpec {
        argv: vec!["train".into()],
        env: Vec::new(),
        cwd: "/workspace".into(),
        uid: 1000,
        gid: 1000,
        pty: false,
        memoize_hermetic: false,
        trace: None,
        state: detached_process_state(),
    }
}

fn runtime() -> RuntimeCapabilities {
    RuntimeCapabilities {
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        supported_media_types: Vec::new(),
        state_presenters: Vec::new(),
        liveness_and_idle_source: LivenessAndIdleSource::HostFlowAndProxy,
        attestation_profile: AttestationProfile::SignedArtifactOnly,
        max_concurrent_claims: 1,
        extra: Default::default(),
    }
    .with_checkpoint_abi(CheckpointAbi::KvmDirtyRam)
}

fn session(runtime: &RuntimeCapabilities) -> GpuSession<'_> {
    GpuSession {
        host_id: HOME,
        runtime,
        attestation: &runtime.attestation_profile,
        pool_trusted: true,
        native_opt_in: true,
        confidential_state_importable: false,
    }
}

/// `remexec` counts the commands on each host, and `devlease` gives the next one to the host with the fewest.
#[tokio::test]
async fn work_goes_to_the_host_with_the_fewest_commands_in_flight() {
    let runtime = runtime();
    let session = session(&runtime);
    let offers = [(NEAR, SHARED), (FAR, SHARED)];
    let workload = GpuWorkload::Cuda(CudaApiSurface::FullStack);
    let fleet = Fleet::default();
    let on = |host| vec![Step::OnPeer(host, PeerEnvironment::GpuSandbox { sandbox: SANDBOX })];

    fleet.start(workload, &session, &offers).await.unwrap();
    assert_eq!(fleet.take_steps(), on(NEAR));
    let busy = fleet.inflight.begin(NEAR);
    fleet.start(workload, &session, &offers).await.unwrap();
    assert_eq!(fleet.take_steps(), on(FAR));
    drop(busy);
    fleet.start(workload, &session, &offers).await.unwrap();
    assert_eq!(fleet.take_steps(), on(NEAR));
}

/// What a program links to decides whether its calls can go to another host or it has to have the device itself.
#[tokio::test]
async fn the_libraries_of_a_program_decide_how_it_reaches_the_device() {
    let runtime = runtime();
    // Without the consent to run beside other processes on the host of the device.
    let session = GpuSession { native_opt_in: false, ..session(&runtime) };
    let offers = [(NEAR, SHARED), (FAR, GpuBinding::VfioPci { attested: false })];
    let fleet = Fleet::default();
    let by_calls = vec![Step::InSession(SessionGpu::CudaApi { device_host: NEAR })];
    let with_the_device = vec![Step::Attach(FAR), Step::InSession(SessionGpu::PassedThrough)];
    for (program, steps) in
        [(&b"\x7fELF cuMemcpyHtoD_v2"[..], &by_calls), (&b"\x7fELF libtorch_cuda.so"[..], &with_the_device)]
    {
        let surface = classify_cuda_elf(false, program).unwrap();
        fleet.start(GpuWorkload::Cuda(surface), &session, &offers).await.unwrap();
        assert_eq!(&fleet.take_steps(), steps, "{surface:?}");
    }
    let metal = [(NEAR, GpuBinding::HostDriver { sandbox: None })];
    fleet.start(GpuWorkload::MetalCompute, &session, &metal).await.unwrap();
    assert_eq!(fleet.take_steps(), [Step::InSession(SessionGpu::MetalRpc { device_host: NEAR })]);
}

/// No other path stands in for one that the policy rules out.
#[tokio::test]
async fn work_that_the_policy_refuses_runs_nowhere() {
    let runtime = runtime();
    let trusting = session(&runtime);
    let shared_by_strangers = GpuSession { pool_trusted: false, ..trusting };
    let full_stack = GpuWorkload::Cuda(CudaApiSurface::FullStack);
    let without_sandbox = GpuBinding::HostDriver { sandbox: None };
    let fleet = Fleet::default();
    for (session, offers) in [
        (&trusting, &[][..]),
        (&trusting, &[(NEAR, without_sandbox)][..]),
        (&shared_by_strangers, &[(NEAR, SHARED)][..]),
    ] {
        let refused = fleet.start(full_stack, session, offers).await;
        assert!(matches!(refused, Err(FabricError::Denied(_))), "{refused:?}");
        assert_eq!(fleet.take_steps(), []);
    }
}
