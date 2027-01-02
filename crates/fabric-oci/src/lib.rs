#![forbid(unsafe_code)]
//! Tier C Native OCI Runtime (`FabricOciRuntime`) implementing [`ContainerRuntime`].
//!
//! Maps OCI images (`eStargz`/`Nydus` EROFS DAX vs CVM `dm-verity` vs `CONFIG_FUSE_IO_URING`),
//! optional OCI-packaged `StackRelease` bundles (delegated to Tier A `QuorumStore`),
//! BuildKit `nlink == 1` unshared `tmpfs` secrets (`nosuid,nodev,noexec`), `-EXDEV` `emptyDir`
//! separation, live ConfigMap/Secret swaps, $O(1)$ Merkle `docker commit`, and `1 Pod = 1 microVM`
//! cleanly onto Tiers A and B without leaking OCI types down into Tier A.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::identity::{EntityId, FabricId, HostId, derive_entity_id, derive_wg_vip};
use fabric_schema::lease::{
    Digest32, SecretHandlingPolicy, StackEdgeSpec, StackNodeSpec, StackReleaseSpec,
    VolumeRollbackPolicy,
};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use fabric_traits::{
    ContainerRuntime, EndpointTuple, ExecProcessHandle, ExecSpec, FabricError, FabricResult,
    LoopbackScope, QuorumStore, RouteTableSync, RuntimeHandle,
};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// Artifact provenance admission policy matching Architecture §6 / W8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OciArtifactPolicy {
    Permissive,
    SignedDigestOnly,
}

/// Rootfs / layer backing strategy selected cleanly by Tier C.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OciLayerBacking {
    /// Non-CVM `MS_RDONLY` EROFS over `FUSE_PASSTHROUGH` DAX (`active_map_count > 0` pin).
    FusePassthroughErofsDax { active_map_pinned: bool },
    /// CVM read-only integrity-verified `dm-verity` block image.
    CvmDmVerity,
    /// Writable overlay using `CONFIG_FUSE_IO_URING` with `!writeback_cache` & `!FOPEN_NOFLUSH`.
    FuseIoUringRw {
        writeback_cache: bool,
        fopen_noflush: bool,
    },
}

/// Pod `emptyDir` backing isolated onto a separate superblock (`-EXDEV` on cross-sb rename).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmptyDirMountMode {
    NonCvmFusePassthroughSeparateSb,
    CvmTmpfsOrIoUring,
}

/// Registry entry registered offline/online for deterministic OCI resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRegistryEntry {
    pub image_ref: String,
    pub root_hash: [u8; 32],
    pub signed: bool,
    pub estargz_lazy: bool,
    pub read_only_erofs: bool,
    pub cvm_mode: bool,
    pub size_bytes: u64,
}

/// BuildKit `--mount=type=secret`/SSH mount security specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildkitSecretMount {
    pub target_path: String,
    pub nlink: u64,
    pub nosuid: bool,
    pub nodev: bool,
    pub noexec: bool,
    pub unshared_tmpfs: bool,
    pub excluded_from_cas: bool,
}

impl BuildkitSecretMount {
    /// Enforce BuildKit secret isolation (`nlink == 1`, `nosuid,nodev,noexec`, unshared `tmpfs`, off Layer 2 CAS).
    pub fn validate(&self) -> FabricResult<()> {
        if self.nlink != 1
            || !self.nosuid
            || !self.nodev
            || !self.noexec
            || !self.unshared_tmpfs
            || !self.excluded_from_cas
        {
            return Err(FabricError::Denied(format!(
                "unsafe BuildKit secret mount '{}': requires nlink==1, nosuid, nodev, noexec, unshared tmpfs off CAS",
                self.target_path
            )));
        }
        Ok(())
    }
}

/// Optional OCI-packaged `StackRelease` bundle schema parsed exclusively in Tier C.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciStackNodeBundle {
    pub node_id: String,
    pub runtime_id: String,
    pub image_digest_hex: [u8; 32],
    pub replicas: u32,
    pub volume_rollback: VolumeRollbackPolicy,
    pub secret_policy: SecretHandlingPolicy,
    pub vault_secret_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciStackBundleSpec {
    pub bundle_ref: String,
    pub stack_id: String,
    pub release_epoch: u64,
    pub membership_epoch: u64,
    pub nodes: Vec<OciStackNodeBundle>,
    pub edges: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct OciLayerMetadataCbor {
    #[n(1)]
    image_ref: String,
    #[n(2)]
    rw_writeback_cache: bool,
    #[n(3)]
    rw_fopen_noflush: bool,
    #[n(4)]
    estargz_lazy: bool,
    #[n(5)]
    cvm_mode: bool,
}

/// Active `1 Pod = 1 microVM` sandbox record maintained by Tier C `FabricOciRuntime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMicroVmState {
    pub pod_id: String,
    pub entity_id: EntityId,
    pub wg_vip: Ipv6Addr,
    pub root_hash: [u8; 32],
    pub layer_backing: OciLayerBacking,
    pub empty_dir_mode: EmptyDirMountMode,
    pub l4_offload_disabled: bool,
    pub loopback_scope: LoopbackScope,
    pub bind_mounts: Vec<(String, String)>,
    pub secret_generation: u64,
    pub secrets_tmpfs: BTreeMap<String, Vec<u8>>,
    pub dirty_paths: BTreeSet<String>,
    pub exec_count: u64,
}

#[derive(Debug)]
struct OciRuntimeState {
    local_host: HostId,
    fabric_id: FabricId,
    artifact_policy: OciArtifactPolicy,
    registry_online: bool,
    registry: BTreeMap<String, OciRegistryEntry>,
    layer_backings: BTreeMap<[u8; 32], OciLayerBacking>,
    bundles: BTreeMap<String, String>,
    pods: BTreeMap<String, PodMicroVmState>,
}

/// Tier C OCI/Containerd/Kubernetes bridge implementing [`ContainerRuntime`].
pub struct FabricOciRuntime {
    releases: Arc<dyn QuorumStore>,
    routes: Arc<dyn RouteTableSync>,
    inner: Mutex<OciRuntimeState>,
}

impl FabricOciRuntime {
    /// `releases` admits the stack bundles that are imported. `routes` is the route table of the host, which reserves the published ports.
    pub fn new(
        releases: Arc<dyn QuorumStore>,
        routes: Arc<dyn RouteTableSync>,
        local_host: HostId,
        fabric_id: FabricId,
        artifact_policy: OciArtifactPolicy,
    ) -> Self {
        Self {
            releases,
            routes,
            inner: Mutex::new(OciRuntimeState {
                local_host,
                fabric_id,
                artifact_policy,
                registry_online: true,
                registry: BTreeMap::new(),
                layer_backings: BTreeMap::new(),
                bundles: BTreeMap::new(),
                pods: BTreeMap::new(),
            }),
        }
    }

    pub async fn register_image(&self, entry: OciRegistryEntry) {
        let mut g = self.inner.lock().await;
        g.registry.insert(entry.image_ref.clone(), entry);
    }

    pub async fn set_registry_online(&self, online: bool) {
        let mut g = self.inner.lock().await;
        g.registry_online = online;
    }

    pub async fn register_stack_bundle_json(&self, bundle_ref: &str, bundle: &OciStackBundleSpec) -> FabricResult<()> {
        let raw = serde_json::to_string(bundle)
            .map_err(|e| FabricError::InvalidState(format!("serialize OCI bundle: {e}")))?;
        let mut g = self.inner.lock().await;
        g.bundles.insert(bundle_ref.to_string(), raw);
        Ok(())
    }

    /// Inspect resolved backing strategy (`FusePassthroughErofsDax`, `CvmDmVerity`, or `FuseIoUringRw`).
    pub async fn layer_backing_for(&self, root_hash: [u8; 32]) -> Option<OciLayerBacking> {
        let g = self.inner.lock().await;
        g.layer_backings.get(&root_hash).copied()
    }

    /// Inspect running `1 Pod = 1 microVM` state (secret generation, L4 offload flag, mounts).
    pub async fn pod_state(&self, pod_id: &str) -> Option<PodMicroVmState> {
        let g = self.inner.lock().await;
        g.pods.get(pod_id).cloned()
    }

    /// Mark a path dirty in the pod's overlay so $O(1)$ `commit_merkle` rolls only touched subtrees.
    pub async fn record_pod_write(&self, pod_id: &str, path: &str) -> FabricResult<()> {
        let mut g = self.inner.lock().await;
        let pod = g
            .pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        pod.dirty_paths.insert(path.to_string());
        Ok(())
    }

    /// Enforce separate-superblock `-EXDEV` (`CrossDevice`) on `rename(2)` across `/rootfs` and `/emptydir`.
    pub async fn rename_across_pod_mounts(
        &self,
        pod_id: &str,
        src_path: &str,
        dst_path: &str,
    ) -> FabricResult<()> {
        let g = self.inner.lock().await;
        let _pod = g
            .pods
            .get(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        let src_empty = src_path.starts_with("/emptydir");
        let dst_empty = dst_path.starts_with("/emptydir");
        if src_empty != dst_empty {
            return Err(FabricError::CrossDevice(format!(
                "-EXDEV: cannot rename '{src_path}' -> '{dst_path}' across separate emptyDir superblock"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ContainerRuntime for FabricOciRuntime {
    async fn resolve_oci(&self, image_ref: &str) -> FabricResult<ArtifactRoot> {
        let mut g = self.inner.lock().await;
        if !g.registry_online {
            return Err(FabricError::Transport(format!(
                "disconnected OCI registry -EIO resolving '{image_ref}'"
            )));
        }
        let entry = g.registry.get(image_ref).cloned().ok_or_else(|| {
            FabricError::Transport(format!("OCI image '{image_ref}' missing / registry -EIO"))
        })?;
        if g.artifact_policy == OciArtifactPolicy::SignedDigestOnly && !entry.signed {
            return Err(FabricError::Denied(format!(
                "artifact_policy=signed_digest_only rejected unsigned image '{image_ref}'"
            )));
        }

        let backing = if entry.cvm_mode && entry.read_only_erofs {
            OciLayerBacking::CvmDmVerity
        } else if entry.read_only_erofs {
            OciLayerBacking::FusePassthroughErofsDax {
                active_map_pinned: true,
            }
        } else {
            // CONFIG_FUSE_IO_URING rw invariants: NEVER enable writeback_cache or FOPEN_NOFLUSH!
            OciLayerBacking::FuseIoUringRw {
                writeback_cache: false,
                fopen_noflush: false,
            }
        };
        g.layer_backings.insert(entry.root_hash, backing);

        let manifest_cbor = minicbor::to_vec(&OciLayerMetadataCbor {
            image_ref: entry.image_ref,
            rw_writeback_cache: false,
            rw_fopen_noflush: false,
            estargz_lazy: entry.estargz_lazy,
            cvm_mode: entry.cvm_mode,
        })
        .map_err(|e| FabricError::InvalidState(format!("encode oci meta cbor: {e}")))?;

        Ok(ArtifactRoot {
            root_hash: entry.root_hash,
            media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            size_bytes: entry.size_bytes,
            manifest_cbor,
            boot_payload: None,
            extra: BTreeMap::new(),
        })
    }

    async fn import_oci_stack_bundle(&self, bundle_ref: &str) -> FabricResult<StackReleaseSpec> {
        let json = {
            let g = self.inner.lock().await;
            g.bundles.get(bundle_ref).cloned().ok_or_else(|| {
                FabricError::Transport(format!(
                    "OCI bundle '{bundle_ref}' not reachable (-EIO / disconnected)"
                ))
            })?
        };
        let bundle: OciStackBundleSpec = serde_json::from_str(&json)
            .map_err(|e| FabricError::InvalidState(format!("parse OciStackBundleSpec: {e}")))?;

        let mut nodes = Vec::with_capacity(bundle.nodes.len());
        for n in bundle.nodes {
            let mut extra = BTreeMap::new();
            if let Some(sec_ref) = n.vault_secret_ref {
                extra.insert(
                    format!("{}.oci", StackReleaseSpec::VAULT_SECRET_REF_KEY_PREFIX),
                    sec_ref.into_bytes(),
                );
            }
            nodes.push(StackNodeSpec {
                node_id: n.node_id,
                runtime_id: RuntimeId::new(n.runtime_id)?,
                artifact_root: ArtifactRoot {
                    root_hash: n.image_digest_hex,
                    media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                    size_bytes: 0,
                    manifest_cbor: vec![0xA0],
                    boot_payload: None,
                    extra: BTreeMap::new(),
                },
                replicas: n.replicas,
                volume_rollback: n.volume_rollback,
                secret_policy: n.secret_policy,
                extra,
            });
        }
        let edges = bundle
            .edges
            .into_iter()
            .map(|(from_node, to_node, ready_condition)| StackEdgeSpec {
                from_node,
                to_node,
                ready_condition,
            })
            .collect();

        let spec = StackReleaseSpec {
            stack_id: bundle.stack_id,
            release_epoch: bundle.release_epoch,
            membership_epoch: bundle.membership_epoch,
            nodes,
            edges,
        };
        // Delegate validation & admission directly to Tier A QuorumStore (no OCI leakage!).
        let _topo = self.releases.admit_stack_release(&spec).await?;
        Ok(spec)
    }

    async fn create_pod_microvm(
        &self,
        pod_id: &str,
        root: &ArtifactRoot,
    ) -> FabricResult<RuntimeHandle> {
        let mut g = self.inner.lock().await;
        let entity_id = derive_entity_id(&g.local_host.0, pod_id.as_bytes())?;
        let wg_vip = derive_wg_vip(g.fabric_id, &entity_id);
        let layer_backing = g
            .layer_backings
            .get(&root.root_hash)
            .copied()
            .unwrap_or(OciLayerBacking::FuseIoUringRw {
                writeback_cache: false,
                fopen_noflush: false,
            });
        let empty_dir_mode = if matches!(layer_backing, OciLayerBacking::CvmDmVerity) {
            EmptyDirMountMode::CvmTmpfsOrIoUring
        } else {
            EmptyDirMountMode::NonCvmFusePassthroughSeparateSb
        };

        g.pods.insert(
            pod_id.to_string(),
            PodMicroVmState {
                pod_id: pod_id.to_string(),
                entity_id,
                wg_vip,
                root_hash: root.root_hash,
                layer_backing,
                empty_dir_mode,
                l4_offload_disabled: true,
                loopback_scope: LoopbackScope::Isolated,
                bind_mounts: Vec::new(),
                secret_generation: 0,
                secrets_tmpfs: BTreeMap::new(),
                dirty_paths: BTreeSet::new(),
                exec_count: 0,
            },
        );

        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&entity_id.0[..16]);
        Ok(RuntimeHandle {
            session_id,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM)?,
            host_id: g.local_host,
            wg_vip,
        })
    }

    async fn update_pod_secrets(
        &self,
        pod_id: &str,
        secrets: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<()> {
        let mut g = self.inner.lock().await;
        let pod = g
            .pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        // Live atomic in-memory tmpfs ConfigMap/Secret rotation without rebooting the microVM.
        pod.secrets_tmpfs = secrets;
        pod.secret_generation = pod.secret_generation.saturating_add(1);
        Ok(())
    }

    async fn commit_merkle(&self, pod_id: &str) -> FabricResult<Digest32> {
        let g = self.inner.lock().await;
        let pod = g
            .pods
            .get(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/oci_commit_merkle/v1");
        h.update(&pod.root_hash);
        for p in &pod.dirty_paths {
            h.update(&(p.len() as u32).to_le_bytes());
            h.update(p.as_bytes());
        }
        Ok(Digest32(*h.finalize().as_bytes()))
    }

    async fn exec(&self, pod_id: &str, _spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        let mut g = self.inner.lock().await;
        let host = g.local_host;
        let pod = g
            .pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        pod.exec_count = pod.exec_count.saturating_add(1);
        let mut exec_id = [0u8; 16];
        exec_id[..8].copy_from_slice(&pod.exec_count.to_be_bytes());
        Ok(ExecProcessHandle {
            exec_id,
            remote_host_id: host,
            cutthrough_upgraded: false,
        })
    }

    async fn attach_bind_mount(&self, pod_id: &str, src: &str, dst: &str) -> FabricResult<()> {
        let mut g = self.inner.lock().await;
        let pod = g
            .pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
        pod.bind_mounts.push((src.to_string(), dst.to_string()));
        Ok(())
    }

    async fn publish_port(
        &self,
        pod_id: &str,
        port: u16,
        scope: LoopbackScope,
    ) -> FabricResult<()> {
        let entity_id = {
            let mut g = self.inner.lock().await;
            let pod = g
                .pods
                .get_mut(pod_id)
                .ok_or_else(|| FabricError::NotFound(format!("unknown pod '{pod_id}'")))?;
            pod.loopback_scope = scope;
            pod.entity_id
        };
        let ip = match scope {
            LoopbackScope::Isolated => IpAddr::V6(Ipv6Addr::LOCALHOST),
            LoopbackScope::MeshShared => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let _ = self
            .routes
            .publish_bind(
                entity_id,
                EndpointTuple::Ip {
                    ip,
                    port,
                    protocol: "tcp".into(),
                    v6only: true,
                },
                port == 0,
            )
            .await?;
        Ok(())
    }
}
