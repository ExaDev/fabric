//! Live Linux `AF_UNIX` length-prefixed `minicbor` RPC supervisor for out-of-tree
//! `ext.<org>/*` [`ExecutionRuntime`] plugins under `/run/fabric/runtimes/*.sock`.
//!
//! The files of a `cas-direct` claim follow its frame in further messages, see `plugin_files`.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    ArtifactRoot, AttestationProfile, LivenessAndIdleSource, RuntimeCapabilities, RuntimeId,
    StatePresenterKind,
};
use fabric_traits::{
    CheckpointHandle, ExecutionRuntime, FabricError, FabricResult, RuntimeClaimSpec, RuntimeHandle,
};
use minicbor::{Decode, Encode};
use crate::plugin_files::{CasFile, CasFiles, receive_files, send_files};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const MAX_PLUGIN_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WireClaimSpec {
    #[cbor(n(1), with = "minicbor::bytes")]
    session_id: [u8; 16],
    #[n(2)]
    entity_id: EntityId,
    #[n(3)]
    runtime_id: RuntimeId,
    #[n(4)]
    artifact_root: ArtifactRoot,
    #[n(5)]
    presenter_kind: StatePresenterKind,
    #[n(6)]
    liveness_source: LivenessAndIdleSource,
    #[n(7)]
    attestation_profile: AttestationProfile,
    #[n(8)]
    vcpus: u32,
    #[n(9)]
    memory_bytes: u64,
    #[cbor(n(10), with = "fabric_schema::extension_bag")]
    extra: BTreeMap<String, Vec<u8>>,
}

/// One of the files whose descriptors follow a claim, in the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub(crate) struct WireCasFile {
    #[n(1)]
    pub(crate) digest: Digest32,
    #[n(2)]
    pub(crate) size_bytes: u64,
}

impl From<RuntimeClaimSpec> for WireClaimSpec {
    fn from(v: RuntimeClaimSpec) -> Self {
        Self {
            session_id: v.session_id,
            entity_id: v.entity_id,
            runtime_id: v.runtime_id,
            artifact_root: v.artifact_root,
            presenter_kind: v.presenter_kind,
            liveness_source: v.liveness_source,
            attestation_profile: v.attestation_profile,
            vcpus: v.vcpus,
            memory_bytes: v.memory_bytes,
            extra: v.extra,
        }
    }
}

impl From<WireClaimSpec> for RuntimeClaimSpec {
    fn from(v: WireClaimSpec) -> Self {
        Self {
            session_id: v.session_id,
            entity_id: v.entity_id,
            runtime_id: v.runtime_id,
            artifact_root: v.artifact_root,
            presenter_kind: v.presenter_kind,
            liveness_source: v.liveness_source,
            attestation_profile: v.attestation_profile,
            vcpus: v.vcpus,
            memory_bytes: v.memory_bytes,
            extra: v.extra,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WireRuntimeHandle {
    #[cbor(n(1), with = "minicbor::bytes")]
    session_id: [u8; 16],
    #[n(2)]
    runtime_id: RuntimeId,
    #[n(3)]
    host_id: HostId,
    #[cbor(n(4), with = "minicbor::bytes")]
    wg_vip: [u8; 16],
}

impl From<&RuntimeHandle> for WireRuntimeHandle {
    fn from(v: &RuntimeHandle) -> Self {
        Self {
            session_id: v.session_id,
            runtime_id: v.runtime_id.clone(),
            host_id: v.host_id,
            wg_vip: v.wg_vip.octets(),
        }
    }
}

impl From<WireRuntimeHandle> for RuntimeHandle {
    fn from(v: WireRuntimeHandle) -> Self {
        Self {
            session_id: v.session_id,
            runtime_id: v.runtime_id,
            host_id: v.host_id,
            wg_vip: Ipv6Addr::from(v.wg_vip),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WireCheckpointHandle {
    #[cbor(n(1), with = "minicbor::bytes")]
    checkpoint_id: [u8; 16],
    #[n(2)]
    cas_root: Digest32,
    #[n(3)]
    taken_at_boot: BootTime,
}

impl From<CheckpointHandle> for WireCheckpointHandle {
    fn from(v: CheckpointHandle) -> Self {
        Self {
            checkpoint_id: v.checkpoint_id,
            cas_root: v.cas_root,
            taken_at_boot: v.taken_at_boot,
        }
    }
}

impl From<WireCheckpointHandle> for CheckpointHandle {
    fn from(v: WireCheckpointHandle) -> Self {
        Self {
            checkpoint_id: v.checkpoint_id,
            cas_root: v.cas_root,
            taken_at_boot: v.taken_at_boot,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WirePluginError {
    #[n(1)]
    code: u8,
    #[n(2)]
    message: String,
}

impl WirePluginError {
    fn from_fabric(err: FabricError) -> Self {
        let code = match err {
            FabricError::NotFound(_) => 1,
            FabricError::Denied(_) => 2,
            FabricError::InvalidState(_) => 3,
            FabricError::Unsupported(_) => 4,
            FabricError::HeldNodeBound(_) => 5,
            _ => 6,
        };
        Self {
            code,
            message: err.to_string(),
        }
    }

    fn into_fabric(self) -> FabricError {
        match self.code {
            1 => FabricError::NotFound(self.message),
            2 => FabricError::Denied(self.message),
            3 => FabricError::InvalidState(self.message),
            4 => FabricError::Unsupported(self.message),
            5 => FabricError::HeldNodeBound(self.message),
            _ => FabricError::Transport(self.message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
enum PluginRpcRequest {
    #[n(0)]
    GetCapabilities,
    #[n(1)]
    Claim {
        #[n(0)]
        spec: Box<WireClaimSpec>,
        /// Empty unless the artifact is presented as `cas-direct`.
        #[n(1)]
        files: Vec<WireCasFile>,
    },
    #[n(2)]
    Resize {
        #[n(0)]
        handle: WireRuntimeHandle,
        #[n(1)]
        vcpus: u32,
        #[n(2)]
        memory_bytes: u64,
    },
    #[n(3)]
    Checkpoint(#[n(0)] WireRuntimeHandle),
    #[n(4)]
    Quiesce(#[n(0)] WireRuntimeHandle),
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
enum PluginRpcResponse {
    #[n(0)]
    Capabilities(#[n(0)] RuntimeCapabilities),
    #[n(1)]
    Claimed(#[n(0)] WireRuntimeHandle),
    #[n(2)]
    Checkpointed(#[n(0)] WireCheckpointHandle),
    #[n(3)]
    Ack,
    #[n(4)]
    Error(#[n(0)] WirePluginError),
}

async fn write_frame<T: Encode<()>>(stream: &mut UnixStream, msg: &T) -> FabricResult<()> {
    let bytes = minicbor::to_vec(msg)
        .map_err(|e| FabricError::InvalidState(format!("plugin CBOR encode: {e}")))?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| FabricError::InvalidState("plugin frame size overflow".into()))?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| FabricError::Transport(format!("write plugin frame len: {e}")))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| FabricError::Transport(format!("write plugin frame body: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush plugin stream: {e}")))?;
    Ok(())
}

async fn read_frame<T: for<'b> Decode<'b, ()>>(stream: &mut UnixStream) -> FabricResult<T> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read plugin frame len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_PLUGIN_FRAME_BYTES {
        return Err(FabricError::InvalidState(format!(
            "plugin frame exceeds {MAX_PLUGIN_FRAME_BYTES} bytes"
        )));
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| FabricError::Transport(format!("read plugin frame body: {e}")))?;
    minicbor::decode(&body)
        .map_err(|e| FabricError::InvalidState(format!("plugin CBOR decode: {e}")))
}

/// An [`ExecutionRuntime`] that reads artifacts from the files of the host, and so without a mount.
#[async_trait]
pub trait PluginRuntime: ExecutionRuntime {
    /// Claims `spec`, whose artifact is presented as `cas-direct` and consists of `files`. Each file is open for reading only, and has the size it names. The plugin compares the content with the digest before it trusts it.
    async fn claim_with_files(
        &self,
        spec: RuntimeClaimSpec,
        files: Vec<CasFile>,
    ) -> FabricResult<RuntimeHandle>;
}

/// Server wrapping any out-of-tree [`PluginRuntime`] over a real `AF_UNIX` `.sock` endpoint.
#[derive(Debug)]
pub struct PluginServer {
    socket_path: PathBuf,
    accept_task: JoinHandle<()>,
}

impl PluginServer {
    pub fn bind(
        socket_path: impl AsRef<Path>,
        runtime: Arc<dyn PluginRuntime>,
    ) -> FabricResult<Self> {
        let path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| FabricError::Transport(format!("create plugin socket dir: {e}")))?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path).map_err(|e| {
            FabricError::Transport(format!("bind AF_UNIX '{}': {e}", path.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
                FabricError::Transport(format!("chmod AF_UNIX '{}': {e}", path.display()))
            })?;
        }

        let accept_task = tokio::spawn(async move {
            while let Ok((mut stream, _addr)) = listener.accept().await {
                let rt = Arc::clone(&runtime);
                tokio::spawn(async move {
                    let Ok(req) = read_frame::<PluginRpcRequest>(&mut stream).await else {
                        return;
                    };
                    let resp = dispatch_plugin_request(rt.as_ref(), req, &stream).await;
                    let _ = write_frame(&mut stream, &resp).await;
                });
            }
        });

        Ok(Self {
            socket_path: path,
            accept_task,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for PluginServer {
    fn drop(&mut self) {
        self.accept_task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn dispatch_plugin_request(
    rt: &dyn PluginRuntime,
    req: PluginRpcRequest,
    stream: &UnixStream,
) -> PluginRpcResponse {
    match req {
        PluginRpcRequest::GetCapabilities => {
            PluginRpcResponse::Capabilities(rt.capabilities().clone())
        }
        PluginRpcRequest::Claim { spec, files } => match claim(rt, *spec, &files, stream).await {
            Ok(handle) => PluginRpcResponse::Claimed(WireRuntimeHandle::from(&handle)),
            Err(e) => PluginRpcResponse::Error(WirePluginError::from_fabric(e)),
        },
        PluginRpcRequest::Resize {
            handle,
            vcpus,
            memory_bytes,
        } => {
            let h: RuntimeHandle = handle.into();
            match rt.resize(&h, vcpus, memory_bytes).await {
                Ok(()) => PluginRpcResponse::Ack,
                Err(e) => PluginRpcResponse::Error(WirePluginError::from_fabric(e)),
            }
        }
        PluginRpcRequest::Checkpoint(handle) => {
            let h: RuntimeHandle = handle.into();
            match rt.checkpoint(&h).await {
                Ok(ck) => PluginRpcResponse::Checkpointed(ck.into()),
                Err(e) => PluginRpcResponse::Error(WirePluginError::from_fabric(e)),
            }
        }
        PluginRpcRequest::Quiesce(handle) => {
            let h: RuntimeHandle = handle.into();
            match rt.quiesce(&h).await {
                Ok(()) => PluginRpcResponse::Ack,
                Err(e) => PluginRpcResponse::Error(WirePluginError::from_fabric(e)),
            }
        }
    }
}

async fn claim(
    rt: &dyn PluginRuntime,
    spec: WireClaimSpec,
    files: &[WireCasFile],
    stream: &UnixStream,
) -> FabricResult<RuntimeHandle> {
    let spec = RuntimeClaimSpec::from(spec);
    if spec.presenter_kind == StatePresenterKind::CasDirect {
        let files = receive_files(stream, files).await?;
        rt.claim_with_files(spec, files).await
    } else if files.is_empty() {
        rt.claim(spec).await
    } else {
        Err(FabricError::InvalidState(
            "only a cas-direct claim has files".into(),
        ))
    }
}

/// Host client implementing [`ExecutionRuntime`] over a remote plugin `.sock`. It passes the files of a `cas-direct` artifact with the claim.
#[derive(Clone)]
pub struct UnixPluginRuntimeClient {
    socket_path: PathBuf,
    files: Arc<dyn CasFiles>,
    capabilities: RuntimeCapabilities,
}

impl UnixPluginRuntimeClient {
    /// Asks the plugin at `socket_path` for its capabilities. `files` opens the artifacts of later claims.
    pub async fn connect(
        socket_path: impl AsRef<Path>,
        files: Arc<dyn CasFiles>,
    ) -> FabricResult<Self> {
        let path = socket_path.as_ref().to_path_buf();
        let resp = Self::rpc_call(&path, PluginRpcRequest::GetCapabilities, &[]).await?;
        match resp {
            PluginRpcResponse::Capabilities(capabilities) => Ok(Self {
                socket_path: path,
                files,
                capabilities,
            }),
            PluginRpcResponse::Error(err) => Err(err.into_fabric()),
            _ => Err(FabricError::InvalidState(
                "unexpected response during plugin GetCapabilities".into(),
            )),
        }
    }

    async fn rpc_call(
        path: &Path,
        req: PluginRpcRequest,
        files: &[CasFile],
    ) -> FabricResult<PluginRpcResponse> {
        let mut stream = UnixStream::connect(path).await.map_err(|e| {
            FabricError::Transport(format!("connect AF_UNIX '{}': {e}", path.display()))
        })?;
        write_frame(&mut stream, &req).await?;
        send_files(&stream, files).await?;
        read_frame::<PluginRpcResponse>(&mut stream).await
    }
}

#[async_trait]
impl ExecutionRuntime for UnixPluginRuntimeClient {
    fn capabilities(&self) -> &RuntimeCapabilities {
        &self.capabilities
    }

    async fn claim(&self, spec: RuntimeClaimSpec) -> FabricResult<RuntimeHandle> {
        let files = if spec.presenter_kind == StatePresenterKind::CasDirect {
            self.files.open(&spec.artifact_root).await?
        } else {
            Vec::new()
        };
        let request = PluginRpcRequest::Claim {
            spec: Box::new(spec.into()),
            files: files.iter().map(CasFile::wire).collect(),
        };
        match Self::rpc_call(&self.socket_path, request, &files).await? {
            PluginRpcResponse::Claimed(h) => Ok(h.into()),
            PluginRpcResponse::Error(e) => Err(e.into_fabric()),
            _ => Err(FabricError::InvalidState("unexpected plugin Claim reply".into())),
        }
    }

    async fn resize(
        &self,
        handle: &RuntimeHandle,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<()> {
        match Self::rpc_call(
            &self.socket_path,
            PluginRpcRequest::Resize {
                handle: WireRuntimeHandle::from(handle),
                vcpus,
                memory_bytes,
            },
            &[],
        )
        .await?
        {
            PluginRpcResponse::Ack => Ok(()),
            PluginRpcResponse::Error(e) => Err(e.into_fabric()),
            _ => Err(FabricError::InvalidState("unexpected plugin Resize reply".into())),
        }
    }

    async fn checkpoint(&self, handle: &RuntimeHandle) -> FabricResult<CheckpointHandle> {
        match Self::rpc_call(
            &self.socket_path,
            PluginRpcRequest::Checkpoint(WireRuntimeHandle::from(handle)),
            &[],
        )
        .await?
        {
            PluginRpcResponse::Checkpointed(c) => Ok(c.into()),
            PluginRpcResponse::Error(e) => Err(e.into_fabric()),
            _ => Err(FabricError::InvalidState(
                "unexpected plugin Checkpoint reply".into(),
            )),
        }
    }

    async fn quiesce(&self, handle: &RuntimeHandle) -> FabricResult<()> {
        match Self::rpc_call(
            &self.socket_path,
            PluginRpcRequest::Quiesce(WireRuntimeHandle::from(handle)),
            &[],
        )
        .await?
        {
            PluginRpcResponse::Ack => Ok(()),
            PluginRpcResponse::Error(e) => Err(e.into_fabric()),
            _ => Err(FabricError::InvalidState(
                "unexpected plugin Quiesce reply".into(),
            )),
        }
    }
}

/// Discovers and supervises out-of-tree `.sock` runtime plugins under `/run/fabric/runtimes`.
pub struct RuntimePluginSupervisor {
    plugin_dir: PathBuf,
    files: Arc<dyn CasFiles>,
    plugins: Mutex<BTreeMap<RuntimeId, Arc<UnixPluginRuntimeClient>>>,
}

impl RuntimePluginSupervisor {
    /// Every plugin found in `plugin_dir` gets the artifacts of its `cas-direct` claims from `files`.
    pub fn new(plugin_dir: impl AsRef<Path>, files: Arc<dyn CasFiles>) -> Self {
        Self {
            files,
            plugin_dir: plugin_dir.as_ref().to_path_buf(),
            plugins: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn discover_plugins(&self) -> FabricResult<Vec<RuntimeId>> {
        let mut discovered = Vec::new();
        if !self.plugin_dir.exists() {
            return Ok(discovered);
        }
        let entries = std::fs::read_dir(&self.plugin_dir).map_err(|e| {
            FabricError::Transport(format!("scan '{}': {e}", self.plugin_dir.display()))
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("sock") {
                let client = UnixPluginRuntimeClient::connect(&path, Arc::clone(&self.files)).await?;
                let id = client.capabilities().runtime_id.clone();
                let mut map = self.plugins.lock().await;
                map.insert(id.clone(), Arc::new(client));
                discovered.push(id);
            }
        }
        discovered.sort();
        Ok(discovered)
    }

    pub async fn runtime_for(&self, runtime_id: &RuntimeId) -> Option<Arc<UnixPluginRuntimeClient>> {
        let map = self.plugins.lock().await;
        map.get(runtime_id).cloned()
    }

    pub async fn list_runtime_ids(&self) -> Vec<RuntimeId> {
        let map = self.plugins.lock().await;
        map.keys().cloned().collect()
    }
}
