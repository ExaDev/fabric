//! The GPU calls of a guest: CUDA driver calls and Metal compute. `devlease` makes them on the host that has the GPU, and this module takes them there.
//!
//! What a microVM allocates with CUDA calls belongs to a session of its own, so that no guest reaches the GPU memory of another. The session stays on one host, because its pointers mean nothing on another, and follows the microVM when that moves. The host of the microVM renews it, and the host with the GPU ends a session that nobody renews.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use devlease::ApplePreemptGate;
use devlease::cuda::CudaSession;
use devlease::gpu_rpc::GpuRpcSession;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::task::JoinSet;

use crate::daemon::{FabricDaemon, PeerFrameOp};

/// How often the host of a microVM renews its session.
const RENEW_INTERVAL: Duration = Duration::from_secs(60);

/// How long a session lives without a renewal or a call. Several renewals have to fail before it ends.
const LEASE: Duration = Duration::from_secs(5 * 60);

#[cfg(unix)]
const CUDA_RUNTIME: &str = "ext.nvidia/cuda-rpc";
#[cfg(unix)]
const METAL_RUNTIME: &str = "ext.apple/metal-objc2";

/// Names a session to the host that serves it. Only who knows the name can use the session, so it is random and never logged.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(transparent)]
pub(crate) struct SessionName(#[cbor(with = "minicbor::bytes")] [u8; 16]);

impl fmt::Debug for SessionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionName(..)")
    }
}

impl SessionName {
    pub(crate) fn random() -> FabricResult<Self> {
        crate::swap_tier::random_bytes().map(Self)
    }
}

/// The session of a microVM and the host that serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct GpuLease {
    #[n(0)]
    host: HostId,
    #[n(1)]
    session: SessionName,
}

/// What a host asks of the one that has the GPU.
#[derive(Debug, Encode, Decode)]
pub(crate) enum GpuSessionReq {
    /// Make a call. One without a session leaves nothing behind.
    #[n(0)]
    Call {
        #[n(0)]
        session: Option<SessionName>,
        #[n(1)]
        request: Box<GuestFleetReq>,
    },
    /// The microVM still runs.
    #[n(1)]
    Renew {
        #[n(0)]
        session: SessionName,
    },
    /// The microVM has ended.
    #[n(2)]
    End {
        #[n(0)]
        session: SessionName,
    },
}

struct Served {
    session: Arc<GpuRpcSession>,
    renewed: Instant,
}

type OpenCuda = Arc<dyn Fn() -> FabricResult<CudaSession> + Send + Sync>;

/// The GPU sessions that this host has to do with.
pub(crate) struct GpuSessions {
    /// Of the microVMs on this host, by their id.
    leases: Mutex<BTreeMap<String, GpuLease>>,
    /// On the GPU of this host.
    served: Mutex<BTreeMap<SessionName, Served>>,
    open_cuda: OpenCuda,
    preempt: Arc<ApplePreemptGate>,
}

impl Default for GpuSessions {
    fn default() -> Self {
        Self::with_cuda(CudaSession::open)
    }
}

/// A panic elsewhere leaves these maps whole, since no change of them spans a call that can panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl GpuSessions {
    fn with_cuda(open_cuda: impl Fn() -> FabricResult<CudaSession> + Send + Sync + 'static) -> Self {
        Self {
            leases: Mutex::default(),
            served: Mutex::default(),
            open_cuda: Arc::new(open_cuda),
            preempt: Arc::default(),
        }
    }

    /// The lease of a microVM of this host, to go with it to another.
    pub(crate) fn lease_of(&self, vm_id_hex: &str) -> Option<GpuLease> {
        lock(&self.leases).get(vm_id_hex).copied()
    }

    /// Record the lease that a microVM came with.
    pub(crate) fn take_over(&self, vm_id_hex: &str, lease: Option<GpuLease>) {
        if let Some(lease) = lease {
            lock(&self.leases).insert(vm_id_hex.to_string(), lease);
        }
    }

    /// Forget the lease of a microVM, whose session this host then no longer renews. It goes on if the microVM took it to another host.
    pub(crate) fn let_go(&self, vm_id_hex: &str) -> Option<GpuLease> {
        lock(&self.leases).remove(vm_id_hex)
    }

    /// The session `name` on the GPU of this host, which starts with its first call.
    fn serving(&self, node_name: &str, name: SessionName, now: Instant) -> Arc<GpuRpcSession> {
        let mut served = lock(&self.served);
        let entry = served.entry(name).or_insert_with(|| Served {
            session: Arc::new(self.open(node_name, name)),
            renewed: now,
        });
        entry.renewed = now;
        Arc::clone(&entry.session)
    }

    fn open(&self, node_name: &str, name: SessionName) -> GpuRpcSession {
        let open_cuda = Arc::clone(&self.open_cuda);
        GpuRpcSession::with_cuda(node_name, name.0, Arc::clone(&self.preempt), move || open_cuda())
    }

    fn renew(&self, name: SessionName, now: Instant) {
        if let Some(served) = lock(&self.served).get_mut(&name) {
            served.renewed = now;
        }
    }

    /// Take out the sessions that nobody has renewed for [`LEASE`]. `Instant` may stand still while this host sleeps, when no renewal reaches it either.
    fn take_expired(&self, now: Instant) -> Vec<Served> {
        let mut served = lock(&self.served);
        served
            .extract_if(.., |_, served| now.saturating_duration_since(served.renewed) >= LEASE)
            .map(|(_, served)| served)
            .collect()
    }
}

/// Give up what was served, which waits for the GPU.
async fn free<T: Send + 'static>(served: T) -> FabricResult<()> {
    tokio::task::spawn_blocking(move || drop(served))
        .await
        .map_err(|e| FabricError::Transport(format!("free a GPU session: {e}")))
}

impl FabricDaemon {
    /// Do what `request` asks on the GPU of this host. Only a call has an answer.
    async fn serve_gpu_session(&self, request: GpuSessionReq) -> FabricResult<Option<GuestFleetResp>> {
        let node_name = &self.identity.node_name;
        let sessions = &self.gpu_sessions;
        match request {
            GpuSessionReq::Call { session, request } => {
                let session = match session {
                    Some(name) => sessions.serving(node_name, name, Instant::now()),
                    None => Arc::new(sessions.open(node_name, SessionName::random()?)),
                };
                // The session may end with this call, so it is dropped there as well.
                let answer = tokio::task::spawn_blocking(move || session.serve(*request)).await;
                answer.map(Some).map_err(|e| FabricError::Transport(format!("join a GPU call: {e}")))
            }
            GpuSessionReq::Renew { session } => {
                sessions.renew(session, Instant::now());
                Ok(None)
            }
            GpuSessionReq::End { session } => {
                let ended = lock(&sessions.served).remove(&session);
                free(ended).await.map(|()| None)
            }
        }
    }

    /// Ask `host`, which may be this one.
    async fn ask_gpu_host(&self, host: HostId, request: GpuSessionReq) -> FabricResult<Option<GuestFleetResp>> {
        if host == self.identity.host_id {
            return self.serve_gpu_session(request).await;
        }
        let peer = self.peers.lock().await.get(&host).cloned();
        let peer = peer.ok_or_else(|| {
            FabricError::NotFound("the host of this GPU session is not a peer any more".into())
        })?;
        let op = PeerFrameOp::GpuSession;
        peer.check_understands(op)?;
        let payload = minicbor::to_vec(&request)
            .map_err(|e| FabricError::InvalidState(format!("encode GpuSessionReq: {e}")))?;
        let reply = self.call_peer_entry(&peer, op, payload).await?;
        minicbor::decode(&reply.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode the answer of a GPU host: {e}")))
    }

    pub(crate) async fn handle_gpu_session(
        &self,
        sender: HostId,
        payload: &[u8],
    ) -> FabricResult<(PeerFrameOp, Vec<u8>)> {
        let request: GpuSessionReq = minicbor::decode(payload)
            .map_err(|e| FabricError::InvalidState(format!("decode GpuSessionReq: {e}")))?;
        // Only a call is new work. What a session has on the GPU stays until the session ends.
        if matches!(request, GpuSessionReq::Call { .. }) {
            self.refuse_overdue_consumer(sender)?;
        }
        let answer = minicbor::to_vec(self.serve_gpu_session(request).await?)
            .map_err(|e| FabricError::InvalidState(format!("encode the answer of a GPU host: {e}")))?;
        Ok((PeerFrameOp::GpuSession, answer))
    }

    /// Make a GPU call of the guest `vm_id_hex` where the GPU is. Every failure is a [`GuestFleetResp::Error`].
    #[cfg(unix)]
    pub(crate) async fn call_gpu(&self, vm_id_hex: Option<&str>, request: GuestFleetReq) -> GuestFleetResp {
        self.try_call_gpu(vm_id_hex, request)
            .await
            .unwrap_or_else(|e| GuestFleetResp::Error { message: e.to_string() })
    }

    #[cfg(unix)]
    async fn try_call_gpu(&self, vm_id_hex: Option<&str>, request: GuestFleetReq) -> FabricResult<GuestFleetResp> {
        let (host, session) = match &request {
            GuestFleetReq::CudaRpc { .. } => {
                let vm = vm_id_hex.ok_or_else(|| {
                    FabricError::Unsupported("only a microVM of this host gets a CUDA session".into())
                })?;
                let lease = self.gpu_lease(vm).await?;
                (lease.host, Some(lease.session))
            }
            GuestFleetReq::MetalComputeMulti { peer: Some(name), .. } => {
                let is_here = name == "local" || name == "self" || self.is_this_node(name).await;
                let host = if is_here {
                    self.identity.host_id
                } else {
                    self.resolve_target_peer(name).await?.meta.host_id
                };
                (host, None)
            }
            _ => (self.host_with(METAL_RUNTIME).await?, None),
        };
        self.ask_gpu_host(host, GpuSessionReq::Call { session, request: Box::new(request) })
            .await?
            .ok_or_else(|| FabricError::InvalidState("a GPU host did not answer a call".into()))
    }

    /// The lease of a microVM of this host. It gets one with its first call, and another if the host of its session is not a peer any more.
    #[cfg(unix)]
    async fn gpu_lease(&self, vm_id_hex: &str) -> FabricResult<GpuLease> {
        let known = self.gpu_sessions.lease_of(vm_id_hex);
        if let Some(lease) = known {
            let is_here = lease.host == self.identity.host_id;
            if is_here || self.peers.lock().await.contains_key(&lease.host) {
                return Ok(lease);
            }
        }
        let new = GpuLease { host: self.host_with(CUDA_RUNTIME).await?, session: SessionName::random()? };
        // Held for the insertion, so that a microVM that stops meanwhile leaves no lease behind.
        let vms = self.vms.lock().await;
        if !vms.contains_key(vm_id_hex) {
            return Err(FabricError::NotFound(format!("vm {vm_id_hex} not found")));
        }
        let mut leases = lock(&self.gpu_sessions.leases);
        // Another call of the same guest may have been first.
        if let Some(lease) = leases.get(vm_id_hex).filter(|lease| Some(**lease) != known) {
            return Ok(*lease);
        }
        leases.insert(vm_id_hex.to_string(), new);
        Ok(new)
    }

    /// This host if it has `runtime`, or else a peer that has it and serves sessions.
    #[cfg(unix)]
    async fn host_with(&self, runtime: &str) -> FabricResult<HostId> {
        let has_it = |meta: &crate::daemon::PeerMeta| meta.runtimes.iter().flatten().any(|id| id == runtime);
        if has_it(&self.local_meta()) {
            return Ok(self.identity.host_id);
        }
        let peers = self.peers.lock().await;
        let with_it: Vec<_> = peers.values().filter(|peer| has_it(&peer.meta)).collect();
        if let Some(peer) = with_it.iter().find(|peer| peer.check_understands(PeerFrameOp::GpuSession).is_ok()) {
            return Ok(peer.meta.host_id);
        }
        // If there are only older ones, say what they lack.
        with_it.first().map_or(Ok(()), |peer| peer.check_understands(PeerFrameOp::GpuSession))?;
        Err(FabricError::NotFound(format!("no fleet node exposes {runtime}")))
    }

    /// End the session of a microVM that has stopped, without waiting for another host. One that does not hear of it ends the session when nobody renews it.
    pub(crate) async fn end_gpu_session(&self, vm_id_hex: &str) -> FabricResult<()> {
        let Some(GpuLease { host, session }) = self.gpu_sessions.let_go(vm_id_hex) else {
            return Ok(());
        };
        let end = GpuSessionReq::End { session };
        if host == self.identity.host_id {
            return self.serve_gpu_session(end).await.map(drop);
        }
        let daemon = self.clone();
        tokio::spawn(async move {
            if let Err(e) = daemon.ask_gpu_host(host, end).await {
                eprintln!("fabricd: end a GPU session on another host: {e}");
            }
        });
        Ok(())
    }

    pub(crate) fn spawn_gpu_session_renewal(&self) {
        let daemon = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = tokio::time::sleep(RENEW_INTERVAL) => {
                        if let Err(e) = daemon.renew_gpu_sessions_once(Instant::now()).await {
                            eprintln!("fabricd: renew GPU sessions: {e}");
                        }
                    }
                }
            }
        });
    }

    /// Renew the sessions of the microVMs here, and end those on the GPU of this host that nobody has renewed.
    async fn renew_gpu_sessions_once(&self, now: Instant) -> FabricResult<()> {
        let leases: Vec<GpuLease> = lock(&self.gpu_sessions.leases).values().copied().collect();
        // All at once, so that a host that does not answer keeps no other session from its renewal.
        let mut renewals = JoinSet::new();
        for GpuLease { host, session } in leases {
            if host == self.identity.host_id {
                self.gpu_sessions.renew(session, now);
                continue;
            }
            let daemon = self.clone();
            renewals.spawn(async move { daemon.ask_gpu_host(host, GpuSessionReq::Renew { session }).await });
        }
        free(self.gpu_sessions.take_expired(now)).await?;
        for renewed in renewals.join_all().await {
            if let Err(e) = renewed {
                eprintln!("fabricd: renew a GPU session on another host: {e}");
            }
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::CStr;
    use std::path::Path;

    use devlease::cuda::{CudaDriver, CudaError, CudaResult, DeviceRange};
    use fabric_schema::guest_rpc::{CudaKernelArg, CudaRpcOp, CudaRpcReply};
    use tokio::net::TcpListener;

    use super::*;
    use crate::daemon::tests::{enrolled_pair_on, track_fake_vm};
    use crate::offload::tests::ask;
    use crate::workspace::LocalHostCapabilities;

    /// The memory of a GPU, by the address of each allocation. Every session of the GPU is on the same memory, as on a real one.
    #[derive(Clone, Default)]
    struct FakeGpu(Arc<Mutex<BTreeMap<u64, Vec<u8>>>>);

    impl FakeGpu {
        fn sessions(&self) -> Arc<GpuSessions> {
            let gpu = self.clone();
            Arc::new(GpuSessions::with_cuda(move || {
                let context = FakeContext { gpu: gpu.clone(), allocations: BTreeSet::new() };
                CudaSession::with_driver(move || Ok(context))
            }))
        }

        fn is_empty(&self) -> bool {
            lock(&self.0).is_empty()
        }

        async fn is_empty_soon(&self) {
            let freed = async {
                while !self.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), freed).await.expect("the GPU memory is freed");
        }
    }

    /// The context of one session. The driver frees what is still in it when the session ends.
    struct FakeContext {
        gpu: FakeGpu,
        allocations: BTreeSet<u64>,
    }

    impl Drop for FakeContext {
        fn drop(&mut self) {
            lock(&self.gpu.0).retain(|address, _| !self.allocations.contains(address));
        }
    }

    impl CudaDriver for FakeContext {
        type Module = ();
        type Function = ();

        fn synchronize(&mut self) -> CudaResult<()> {
            Ok(())
        }

        fn allocate(&mut self, bytes: usize) -> CudaResult<u64> {
            let mut memory = lock(&self.gpu.0);
            let address = memory.last_key_value().map_or(0x1000, |(last, held)| last + held.len() as u64);
            memory.insert(address, vec![0; bytes]);
            self.allocations.insert(address);
            Ok(address)
        }

        fn free(&mut self, range: DeviceRange) -> CudaResult<()> {
            self.allocations.remove(&range.start());
            lock(&self.gpu.0).remove(&range.start()).map(drop).ok_or(CudaError::INVALID_VALUE)
        }

        fn memory_info(&mut self) -> CudaResult<(u64, u64)> {
            Ok((1, 1))
        }

        fn copy_to_device(&mut self, dst: DeviceRange, src: &[u8]) -> CudaResult<()> {
            lock(&self.gpu.0).insert(dst.start(), src.to_vec());
            Ok(())
        }

        fn copy_from_device(&mut self, src: DeviceRange) -> CudaResult<Vec<u8>> {
            lock(&self.gpu.0).get(&src.start()).cloned().ok_or(CudaError::INVALID_VALUE)
        }

        fn copy_on_device(&mut self, _: DeviceRange, _: DeviceRange) -> CudaResult<()> {
            Err(CudaError::INVALID_VALUE)
        }

        fn fill_u8(&mut self, _: DeviceRange, _: u8) -> CudaResult<()> {
            Err(CudaError::INVALID_VALUE)
        }

        fn fill_u32(&mut self, _: DeviceRange, _: u32) -> CudaResult<()> {
            Err(CudaError::INVALID_VALUE)
        }

        fn load_module(&mut self, _: &CStr) -> CudaResult<()> {
            Err(CudaError::INVALID_IMAGE)
        }

        fn unload_module(&mut self, (): ()) -> CudaResult<()> {
            Ok(())
        }

        fn function(&mut self, (): (), _: &str) -> CudaResult<()> {
            Err(CudaError::INVALID_HANDLE)
        }

        fn launch(&mut self, (): (), _: [u32; 3], _: [u32; 3], _: u32, _: &[CudaKernelArg]) -> CudaResult<()> {
            Err(CudaError::INVALID_HANDLE)
        }
    }

    fn with_runtimes(runtimes: &[&str]) -> LocalHostCapabilities {
        LocalHostCapabilities {
            runtimes: runtimes.iter().map(ToString::to_string).collect(),
            gpus: Vec::new(),
            ..LocalHostCapabilities::probe()
        }
    }

    /// The host `a` without a GPU, and the host `b` with `gpu`.
    async fn hosts(dir: &Path, gpu: &FakeGpu) -> [FabricDaemon; 2] {
        let [a, mut b] = enrolled_pair_on(dir, [with_runtimes(&[]), with_runtimes(&[CUDA_RUNTIME])]).await;
        b.gpu_sessions = gpu.sessions();
        // What `b` listens with since its start does not have the fake GPU.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let host = b.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let host = host.clone();
                tokio::spawn(async move { host.serve_peer_stream(stream).await });
            }
        });
        let id = b.identity.host_id;
        let mut peers = a.peers.lock().await;
        let peer = peers.get_mut(&id).unwrap();
        peer.meta.underlays = None;
        peer.meta.listen_addr.clone_from(&addr);
        peer.connect_addr = addr;
        drop(peers);
        [a, b]
    }

    async fn vm(host: &FabricDaemon, dir: &Path, id: u8) -> String {
        track_fake_vm(host, [id; 16], None, dir.join("vsock")).await
    }

    /// What the guest `vm` of `host` gets for a CUDA call, and from which host.
    async fn cuda(host: &FabricDaemon, vm: &str, op: CudaRpcOp) -> (String, CudaRpcReply) {
        match ask(host, Some(vm), &GuestFleetReq::CudaRpc { op }).await {
            GuestFleetResp::CudaRpcResult { executed_on_node, reply } => (executed_on_node, reply),
            other => panic!("{other:?}"),
        }
    }

    const SECRET: &[u8] = b"secret";

    /// Leave [`SECRET`] on the GPU for the guest `vm`, and say where.
    async fn store_secret(host: &FabricDaemon, vm: &str) -> u64 {
        let size = SECRET.len() as u64;
        let (_, CudaRpcReply::MemAllocated(dev_ptr)) = cuda(host, vm, CudaRpcOp::MemAlloc { size }).await else {
            panic!("no GPU memory");
        };
        let (_, stored) = cuda(host, vm, CudaRpcOp::MemcpyHtoD { dev_ptr, data: SECRET.to_vec() }).await;
        assert_eq!(stored, CudaRpcReply::Ok);
        dev_ptr
    }

    fn read(dev_ptr: u64) -> CudaRpcOp {
        CudaRpcOp::MemcpyDtoH { dev_ptr, size: SECRET.len() as u64 }
    }

    fn secret_from(node: &str) -> (String, CudaRpcReply) {
        (node.into(), CudaRpcReply::Data(SECRET.to_vec()))
    }

    fn refused(answer: &GuestFleetResp, why: &str) {
        assert!(matches!(answer, GuestFleetResp::Error { message } if message.contains(why)), "{answer:?}");
    }

    const GET_INFO: GuestFleetReq = GuestFleetReq::CudaRpc { op: CudaRpcOp::MemGetInfo };

    #[tokio::test]
    async fn a_guest_does_not_reach_the_gpu_memory_of_another() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &hosts(tmp.path(), &FakeGpu::default()).await;
        let (one, other) = (vm(a, tmp.path(), 1).await, vm(a, tmp.path(), 2).await);
        let dev_ptr = store_secret(a, &one).await;
        for op in [read(dev_ptr), CudaRpcOp::MemFree { dev_ptr }] {
            let (_, reply) = cuda(a, &other, op).await;
            assert!(matches!(reply, CudaRpcReply::CudaErr(_)), "{reply:?}");
        }
        assert_eq!(cuda(a, &one, read(dev_ptr)).await, secret_from("b"));
    }

    #[tokio::test]
    async fn only_a_microvm_of_this_host_gets_a_cuda_session() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &hosts(tmp.path(), &FakeGpu::default()).await;
        refused(&ask(a, None, &GET_INFO).await, "only a microVM");
        refused(&ask(a, Some("gone"), &GET_INFO).await, "gone");
        assert!(lock(&a.gpu_sessions.leases).is_empty());
        assert!(lock(&b.gpu_sessions.served).is_empty());
    }

    #[tokio::test]
    async fn a_microvm_that_stops_frees_its_gpu_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let gpu = FakeGpu::default();
        let [a, b] = &hosts(tmp.path(), &gpu).await;
        for host in [a, b] {
            let vm = vm(host, tmp.path(), 1).await;
            store_secret(host, &vm).await;
            assert!(!gpu.is_empty());
            // No VMM runs it, which the slots report after the rest has ended.
            let _ = host.stop_local_vm_internal(&vm, false).await;
            gpu.is_empty_soon().await;
            assert!(lock(&host.gpu_sessions.leases).is_empty());
        }
        assert!(lock(&b.gpu_sessions.served).is_empty());
    }

    #[tokio::test]
    async fn a_microvm_that_moves_keeps_its_gpu_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let gpu = FakeGpu::default();
        let [a, b] = &hosts(tmp.path(), &gpu).await;
        // From the host with the GPU to the other one.
        let source = vm(b, tmp.path(), 1).await;
        let dev_ptr = store_secret(b, &source).await;
        let lease = minicbor::to_vec(b.gpu_sessions.lease_of(&source)).unwrap();
        let moved = vm(a, tmp.path(), 2).await;
        a.gpu_sessions.take_over(&moved, minicbor::decode(&lease).unwrap());
        let _ = b.stop_local_vm_after_migration(&source).await;
        assert!(lock(&b.gpu_sessions.leases).is_empty(), "the source renews it no longer");
        assert_eq!(cuda(a, &moved, read(dev_ptr)).await, secret_from("b"));
        let _ = a.stop_local_vm_internal(&moved, false).await;
        gpu.is_empty_soon().await;
    }

    #[tokio::test]
    async fn a_session_ends_when_nobody_renews_it() {
        let tmp = tempfile::tempdir().unwrap();
        let gpu = FakeGpu::default();
        let [a, b] = &hosts(tmp.path(), &gpu).await;
        let vm = vm(a, tmp.path(), 1).await;
        let dev_ptr = store_secret(a, &vm).await;
        let after_call = Instant::now();
        a.renew_gpu_sessions_once(after_call).await.unwrap();
        b.renew_gpu_sessions_once(after_call + LEASE).await.unwrap();
        assert_eq!(cuda(a, &vm, read(dev_ptr)).await, secret_from("b"));

        b.renew_gpu_sessions_once(Instant::now() + LEASE).await.unwrap();
        assert!(gpu.is_empty());
        assert!(lock(&b.gpu_sessions.served).is_empty());
    }

    #[tokio::test]
    async fn a_host_renews_the_sessions_on_its_own_gpu() {
        let tmp = tempfile::tempdir().unwrap();
        let [_a, b] = &hosts(tmp.path(), &FakeGpu::default()).await;
        let vm = vm(b, tmp.path(), 1).await;
        let dev_ptr = store_secret(b, &vm).await;
        b.renew_gpu_sessions_once(Instant::now() + LEASE).await.unwrap();
        assert_eq!(cuda(b, &vm, read(dev_ptr)).await, secret_from("b"));
    }

    #[tokio::test]
    async fn a_guest_stays_with_its_gpu_until_the_host_of_that_has_left() {
        let tmp = tempfile::tempdir().unwrap();
        let [mut a, b] = hosts(tmp.path(), &FakeGpu::default()).await;
        let vm = vm(&a, tmp.path(), 1).await;
        let dev_ptr = store_secret(&a, &vm).await;
        a.host_caps = Arc::new(with_runtimes(&[CUDA_RUNTIME]));
        a.gpu_sessions = {
            let sessions = FakeGpu::default().sessions();
            sessions.take_over(&vm, a.gpu_sessions.lease_of(&vm));
            sessions
        };
        assert_eq!(cuda(&a, &vm, read(dev_ptr)).await, secret_from("b"));

        a.peers.lock().await.remove(&b.identity.host_id);
        let (node, _) = cuda(&a, &vm, CudaRpcOp::MemGetInfo).await;
        assert_eq!(node, "a");
    }

    #[tokio::test]
    async fn an_older_host_gets_no_gpu_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &hosts(tmp.path(), &FakeGpu::default()).await;
        let vm = vm(a, tmp.path(), 1).await;
        a.peers.lock().await.get_mut(&b.identity.host_id).unwrap().meta.capabilities = None;
        refused(&ask(a, Some(&vm), &GET_INFO).await, crate::capabilities::GPU_SESSION);
        assert!(lock(&b.gpu_sessions.served).is_empty());
    }

    #[tokio::test]
    async fn metal_compute_leaves_no_session() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &hosts(tmp.path(), &FakeGpu::default()).await;
        let request = GuestFleetReq::MetalComputeMulti {
            peer: Some("b".into()),
            msl_source: "no shader".into(),
            fn_name: "none".into(),
            input_buffers: Vec::new(),
            output_buffer_lens: Vec::new(),
            grid_dim: [1; 3],
            threadgroup_dim: [1; 3],
        };
        // Neither a host without Metal nor one with it takes this shader.
        refused(&ask(a, None, &request).await, "");
        assert!(lock(&b.gpu_sessions.served).is_empty());
    }

    #[test]
    fn the_name_of_a_session_is_not_logged() {
        let lease = GpuLease { host: HostId([1; 32]), session: SessionName([0xab; 16]) };
        assert!(!format!("{lease:?}").contains("171"));
    }
}
