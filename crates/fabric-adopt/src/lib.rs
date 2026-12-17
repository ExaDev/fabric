#![forbid(unsafe_code)]
//! Tier B host resource & path adoption bridge (`FabricAdoptBridge`) implementing
//! [`HostAdoptionBridge`]:
//! - Explicit owner `COSE_Sign1` opt-in grants with `BootTime` expiry
//! - Adoption postures (`ReadOnlySnapshot`, `StrictLockstep`, `ReconcileEager`, `ReconcileLazy`)
//! - External host file mutation watcher (`watch_external_mutations`)
//! - Authenticated host socket projection & non-Linux accelerator bridges (`macos://`, `windows://`)
//! - Owner HID / thermal / yield preemption queue (`poll_owner_preempt_signals`)

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::{
    AttestationProfile, LivenessAndIdleSource, MediaType, RuntimeCapabilities, RuntimeId,
    StatePresenterKind,
};
use fabric_traits::{
    AdoptionPosture, FabricError, FabricResult, HostAdoptionBridge, PreemptReason,
};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

pub const ADOPTION_GRANT_AAD: &[u8] = b"fabric/adopt/grant/v1";

/// Signed owner opt-in consent allowing Fabric workloads to access a specific host path/socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct AdoptionGrant {
    #[n(1)]
    pub path_or_socket: String,
    #[n(2)]
    pub allow_socket: bool,
    #[n(3)]
    pub issued_at_boot: BootTime,
    #[n(4)]
    pub expires_at_boot: BootTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdoptedEntry {
    posture: AdoptionPosture,
    file_hashes: BTreeMap<String, [u8; 32]>,
    root_digest: Digest32,
}

/// Host adoption bridge enforcing explicit owner opt-in and owner-preempt priority.
#[derive(Debug, Default)]
pub struct FabricAdoptBridge {
    authorized: Mutex<BTreeMap<String, AdoptionGrant>>,
    adopted: Mutex<BTreeMap<String, AdoptedEntry>>,
    lockstep_mounts: Mutex<Vec<(String, String)>>,
    socket_projections: Mutex<Vec<(String, String)>>,
    preempt_signals: Mutex<VecDeque<PreemptReason>>,
}

impl FabricAdoptBridge {
    /// Verify and record an owner-signed `COSE_Sign1` adoption grant (`BootTime` expiry checked).
    pub fn authorize_grant(
        &self,
        envelope: &CoseSign1Envelope,
        owner_key: &VerifyingKey,
        now_boot: BootTime,
    ) -> FabricResult<AdoptionGrant> {
        envelope.verify_ed25519(owner_key, ADOPTION_GRANT_AAD)?;
        let grant: AdoptionGrant = minicbor::decode(&envelope.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode AdoptionGrant: {e}")))?;
        if grant.expires_at_boot.is_expired_at(now_boot) {
            return Err(FabricError::Denied(format!(
                "adoption grant for '{}' expired at boot {} <= {}",
                grant.path_or_socket,
                grant.expires_at_boot.as_millis(),
                now_boot.as_millis()
            )));
        }
        let mut auth = self
            .authorized
            .lock()
            .map_err(|_| FabricError::Transport("authorized lock poisoned".into()))?;
        auth.insert(grant.path_or_socket.clone(), grant.clone());
        Ok(grant)
    }

    /// Queue a local HID activity, battery/thermal, or explicit owner yield signal.
    pub fn push_owner_preempt_signal(&self, reason: PreemptReason) -> FabricResult<()> {
        let mut sigs = self
            .preempt_signals
            .lock()
            .map_err(|_| FabricError::Transport("preempt_signals lock poisoned".into()))?;
        sigs.push_back(reason);
        Ok(())
    }

    pub fn lockstep_mounts(&self) -> FabricResult<Vec<(String, String)>> {
        let guard = self
            .lockstep_mounts
            .lock()
            .map_err(|_| FabricError::Transport("lockstep_mounts lock poisoned".into()))?;
        Ok(guard.clone())
    }

    pub fn socket_projections(&self) -> FabricResult<Vec<(String, String)>> {
        let guard = self
            .socket_projections
            .lock()
            .map_err(|_| FabricError::Transport("socket_projections lock poisoned".into()))?;
        Ok(guard.clone())
    }

    fn require_grant(&self, target: &str, require_socket: bool) -> FabricResult<AdoptionGrant> {
        let now = BootTime::now();
        let auth = self
            .authorized
            .lock()
            .map_err(|_| FabricError::Transport("authorized lock poisoned".into()))?;
        let grant = auth.get(target).ok_or_else(|| {
            FabricError::Denied(format!(
                "host path/socket '{target}' lacks explicit COSE_Sign1 owner opt-in grant"
            ))
        })?;
        if grant.expires_at_boot.is_expired_at(now) {
            return Err(FabricError::Denied(format!(
                "adoption grant for '{target}' expired"
            )));
        }
        if require_socket && !grant.allow_socket {
            return Err(FabricError::Denied(format!(
                "grant for '{target}' does not permit socket projection"
            )));
        }
        Ok(grant.clone())
    }
}

#[async_trait]
impl HostAdoptionBridge for FabricAdoptBridge {
    async fn adopt_path(&self, host_path: &str, posture: AdoptionPosture) -> FabricResult<Digest32> {
        self.require_grant(host_path, false)?;
        let (file_hashes, root_digest) = scan_tree_hashes(Path::new(host_path))?;

        let mut adopted = self
            .adopted
            .lock()
            .map_err(|_| FabricError::Transport("adopted lock poisoned".into()))?;
        adopted.insert(
            host_path.to_string(),
            AdoptedEntry {
                posture,
                file_hashes,
                root_digest,
            },
        );
        Ok(root_digest)
    }

    async fn watch_external_mutations(&self, host_path: &str) -> FabricResult<Vec<String>> {
        self.require_grant(host_path, false)?;
        let (new_hashes, new_root) = scan_tree_hashes(Path::new(host_path))?;

        let mut adopted = self
            .adopted
            .lock()
            .map_err(|_| FabricError::Transport("adopted lock poisoned".into()))?;
        let entry = adopted.get_mut(host_path).ok_or_else(|| {
            FabricError::NotFound(format!("path '{host_path}' is not currently adopted"))
        })?;

        let mut changed = Vec::new();
        for (rel, new_h) in &new_hashes {
            match entry.file_hashes.get(rel) {
                Some(old_h) if old_h == new_h => {}
                _ => changed.push(rel.clone()),
            }
        }
        for old_rel in entry.file_hashes.keys() {
            if !new_hashes.contains_key(old_rel) {
                changed.push(old_rel.clone());
            }
        }
        changed.sort();
        changed.dedup();

        entry.file_hashes = new_hashes;
        entry.root_digest = new_root;
        Ok(changed)
    }

    async fn mount_io_uring_lockstep(
        &self,
        host_path: &str,
        mount_point: &str,
    ) -> FabricResult<()> {
        self.require_grant(host_path, false)?;
        {
            let adopted = self
                .adopted
                .lock()
                .map_err(|_| FabricError::Transport("adopted lock poisoned".into()))?;
            let entry = adopted.get(host_path).ok_or_else(|| {
                FabricError::NotFound(format!("path '{host_path}' must be adopted before lockstep"))
            })?;
            if entry.posture == AdoptionPosture::ReadOnlySnapshot {
                return Err(FabricError::Denied(format!(
                    "path '{host_path}' adopted as ReadOnlySnapshot rejects io_uring lockstep"
                )));
            }
        }
        let mut mounts = self
            .lockstep_mounts
            .lock()
            .map_err(|_| FabricError::Transport("lockstep_mounts lock poisoned".into()))?;
        mounts.push((host_path.to_string(), mount_point.to_string()));
        Ok(())
    }

    async fn project_host_socket(&self, host_sock: &str, guest_sock: &str) -> FabricResult<()> {
        self.require_grant(host_sock, true)?;
        let mut projs = self
            .socket_projections
            .lock()
            .map_err(|_| FabricError::Transport("socket_projections lock poisoned".into()))?;
        projs.push((host_sock.to_string(), guest_sock.to_string()));
        Ok(())
    }

    async fn bridge_non_linux_accel(&self, endpoint: &str) -> FabricResult<RuntimeCapabilities> {
        let mut extra = BTreeMap::new();
        extra.insert("bridge_endpoint".into(), endpoint.as_bytes().to_vec());

        if endpoint.starts_with("macos://") {
            extra.insert("backend_sdk".into(), b"objc2-metal".to_vec());
            Ok(RuntimeCapabilities {
                runtime_id: RuntimeId::new("ext.apple/metal-objc2")?,
                supported_media_types: vec![MediaType(
                    "application/vnd.apple.metal.library+cas".into(),
                )],
                state_presenters: vec![StatePresenterKind::CasDirect],
                liveness_and_idle_source: LivenessAndIdleSource::RuntimeReported,
                attestation_profile: AttestationProfile::SignedWorkerQuote,
                max_concurrent_claims: 16,
                extra,
            })
        } else if endpoint.starts_with("windows://") {
            extra.insert("backend_sdk".into(), b"windows-rs-directml".to_vec());
            Ok(RuntimeCapabilities {
                runtime_id: RuntimeId::new("ext.microsoft/directml-winrs")?,
                supported_media_types: vec![MediaType(
                    "application/vnd.microsoft.directml.tensor+cas".into(),
                )],
                state_presenters: vec![StatePresenterKind::CasDirect],
                liveness_and_idle_source: LivenessAndIdleSource::RuntimeReported,
                attestation_profile: AttestationProfile::SignedWorkerQuote,
                max_concurrent_claims: 16,
                extra,
            })
        } else {
            Err(FabricError::Unsupported(format!(
                "unsupported non-Linux accelerator bridge scheme '{endpoint}'"
            )))
        }
    }

    async fn poll_owner_preempt_signals(&self) -> FabricResult<Option<PreemptReason>> {
        let mut sigs = self
            .preempt_signals
            .lock()
            .map_err(|_| FabricError::Transport("preempt_signals lock poisoned".into()))?;
        Ok(sigs.pop_front())
    }
}

fn scan_tree_hashes(root: &Path) -> FabricResult<(BTreeMap<String, [u8; 32]>, Digest32)> {
    if !root.exists() {
        return Err(FabricError::NotFound(format!(
            "host adoption path '{}' does not exist",
            root.display()
        )));
    }

    let mut files = BTreeMap::new();
    if root.is_file() {
        let data = fs::read(root)
            .map_err(|e| FabricError::Transport(format!("read '{}': {e}", root.display())))?;
        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        files.insert(name, *blake3::hash(&data).as_bytes());
    } else {
        collect_dir_hashes(root, root, &mut files)?;
    }

    let mut merkle = blake3::Hasher::new();
    merkle.update(b"fabric/adopt/tree/v1");
    for (rel, digest) in &files {
        merkle.update(&(rel.len() as u32).to_le_bytes());
        merkle.update(rel.as_bytes());
        merkle.update(digest);
    }
    Ok((files, Digest32(*merkle.finalize().as_bytes())))
}

fn collect_dir_hashes(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, [u8; 32]>,
) -> FabricResult<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| FabricError::Transport(format!("read_dir '{}': {e}", dir.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FabricError::Transport(format!("dir entry '{}': {e}", dir.display())))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_dir_hashes(base, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| FabricError::InvalidState(format!("strip_prefix: {e}")))?
                .to_string_lossy()
                .to_string();
            let bytes = fs::read(&path)
                .map_err(|e| FabricError::Transport(format!("read '{}': {e}", path.display())))?;
            out.insert(rel, *blake3::hash(&bytes).as_bytes());
        }
    }
    Ok(())
}
