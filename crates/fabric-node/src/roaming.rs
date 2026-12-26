//! Roaming session mobility (`fabric untether` / `fabric tether`), collision-free
//! `wg_vip` + `SecondaryFleetBinding` (`IFA_F_DEPRECATED`), PQ DEK promotion, and
//! `@offline` 3-way merge / 2-way conflict preservation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ed25519_dalek::VerifyingKey;
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{
    EntityId, FabricId, SecondaryFleetBinding, derive_entity_id, derive_wg_vip,
};
use fabric_schema::lease::Digest32;
use fabric_schema::runtime::AttestationProfile;
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const FLEET_INVITE_AAD: &[u8] = b"fabric/roaming/fleet-invite/v1";

/// Policy governing whether a local-first or untethered session may join a fleet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinPolicy {
    Manual,
    AutoOnTrustedFleet { allowed_fleets: BTreeSet<FabricId> },
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoamingPhase {
    LocalFirstStandalone,
    UntetheredOffline,
    TetheredToFleet,
}

/// Purpose of the key that a session key is encrypted with, which is derived from the key encryption key.
const DEK_WRAP: &str = "fabric/roaming/dek-wrap";

/// The key of a session, encrypted with a key encryption key and bound to the session, the scope and the epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDekEnvelope {
    /// Whose key encryption key it is encrypted with.
    pub kek_scope: String,
    /// One more after each time that it was encrypted anew.
    pub key_epoch: u64,
    nonce: [u8; 12],
    wrapped_dek: Vec<u8>,
}

impl SessionDekEnvelope {
    /// Encrypt `dek`, the key of the session `session_id`, with `kek`.
    pub fn seal(
        dek: &[u8; 32],
        kek: &[u8; 32],
        session_id: [u8; 16],
        kek_scope: String,
        key_epoch: u64,
    ) -> FabricResult<Self> {
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce)
            .map_err(|e| FabricError::InvalidState(format!("no randomness for a nonce: {e}")))?;
        let aad = Self::aad(session_id, &kek_scope, key_epoch);
        let wrapped_dek = Self::cipher(kek)
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: &aad })
            .map_err(|e| FabricError::InvalidState(format!("encrypt a session key: {e}")))?;
        Ok(Self { kek_scope, key_epoch, nonce, wrapped_dek })
    }

    /// The key of the session `session_id`. Fails with `Denied` when `kek` or the session is another one.
    pub fn open(&self, kek: &[u8; 32], session_id: [u8; 16]) -> FabricResult<Zeroizing<[u8; 32]>> {
        let aad = Self::aad(session_id, &self.kek_scope, self.key_epoch);
        let opened = Self::cipher(kek)
            .decrypt(Nonce::from_slice(&self.nonce), Payload { msg: &self.wrapped_dek, aad: &aad })
            .map(Zeroizing::new)
            .map_err(|_| FabricError::Denied("a session key does not open".into()))?;
        let mut dek = Zeroizing::new([0; 32]);
        dek.copy_from_slice(&opened);
        Ok(dek)
    }

    fn cipher(kek: &[u8; 32]) -> Aes256Gcm {
        let key = Zeroizing::new(blake3::derive_key(DEK_WRAP, kek));
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key))
    }

    fn aad(session_id: [u8; 16], kek_scope: &str, key_epoch: u64) -> Vec<u8> {
        [&session_id[..], &key_epoch.to_le_bytes(), kek_scope.as_bytes()].concat()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntetherReceipt {
    pub session_id: [u8; 16],
    pub phase: RoamingPhase,
    pub hydrated_cas_root: Digest32,
    pub untethered_at_boot: BootTime,
    #[serde(default)]
    pub stripped_vault_secret_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineSyncReport {
    pub merged_paths: Vec<String>,
    pub conflict_paths: Vec<String>,
    pub new_cas_root: Digest32,
    #[serde(default)]
    pub used_two_way_post_ttl_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TetherReceipt {
    pub session_id: [u8; 16],
    pub phase: RoamingPhase,
    pub secondary_binding: SecondaryFleetBinding,
    pub new_dek_scope: String,
    pub new_key_epoch: u64,
    pub sync_report: OfflineSyncReport,
    pub tethered_at_boot: BootTime,
}

pub const DEFAULT_OFFLINE_RETENTION_TTL_MS: u64 = 86_400_000;

#[derive(Debug, Clone)]
pub struct RoamingSessionState {
    pub session_id: [u8; 16],
    pub entity_id: EntityId,
    pub standalone_fabric_id: FabricId,
    pub standalone_wg_vip: [u8; 16],
    pub active_wg_vip: [u8; 16],
    pub phase: RoamingPhase,
    pub join_policy: JoinPolicy,
    pub attestation_profile: AttestationProfile,
    pub signed_digest_only: bool,
    pub artifact_signed: bool,
    pub node_bound_held: bool,
    pub dek_envelope: SessionDekEnvelope,
    pub base_snapshot: BTreeMap<String, Vec<u8>>,
    pub local_overlay: BTreeMap<String, Vec<u8>>,
    pub fleet_updates: BTreeMap<String, Vec<u8>>,
    pub offline_retention_ttl_ms: u64,
    pub untethered_at_boot: Option<BootTime>,
    pub vault_secret_refs: Vec<String>,
}

/// Manages local-first creation, `untether` (hydrate + detach), and `tether` (join + `@offline` sync).
#[derive(Debug, Default)]
pub struct RoamingSessionManager {
    sessions: Mutex<BTreeMap<[u8; 16], RoamingSessionState>>,
}

impl RoamingSessionManager {
    #[allow(clippy::too_many_arguments)]
    pub fn register_session(
        &self,
        session_id: [u8; 16],
        hw_pubkey: &[u8],
        standalone_fabric_id: FabricId,
        join_policy: JoinPolicy,
        attestation_profile: AttestationProfile,
        signed_digest_only: bool,
        artifact_signed: bool,
        node_bound_held: bool,
        standalone_kek: &[u8; 32],
        plaintext_dek: &[u8; 32],
        initial_files: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<RoamingSessionState> {
        let entity_id = derive_entity_id(hw_pubkey, &session_id)?;
        let vip = derive_wg_vip(standalone_fabric_id, &entity_id).octets();
        let state = RoamingSessionState {
            session_id,
            entity_id,
            standalone_fabric_id,
            standalone_wg_vip: vip,
            active_wg_vip: vip,
            phase: RoamingPhase::LocalFirstStandalone,
            join_policy,
            attestation_profile,
            signed_digest_only,
            artifact_signed,
            node_bound_held,
            dek_envelope: SessionDekEnvelope::seal(
                plaintext_dek,
                standalone_kek,
                session_id,
                standalone_scope(standalone_fabric_id),
                1,
            )?,
            base_snapshot: initial_files.clone(),
            local_overlay: initial_files,
            fleet_updates: BTreeMap::new(),
            offline_retention_ttl_ms: DEFAULT_OFFLINE_RETENTION_TTL_MS,
            untethered_at_boot: None,
            vault_secret_refs: Vec::new(),
        };
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        guard.insert(session_id, state.clone());
        Ok(state)
    }

    pub fn set_offline_retention_ttl(
        &self,
        session_id: [u8; 16],
        ttl_ms: u64,
    ) -> FabricResult<()> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
        sess.offline_retention_ttl_ms = ttl_ms;
        Ok(())
    }

    pub fn set_vault_secret_refs(
        &self,
        session_id: [u8; 16],
        refs: Vec<String>,
    ) -> FabricResult<()> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
        sess.vault_secret_refs = refs;
        Ok(())
    }

    pub fn get_session(&self, session_id: [u8; 16]) -> FabricResult<RoamingSessionState> {
        let guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        guard
            .get(&session_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))
    }

    pub fn untether(&self, session_id: [u8; 16], now_boot: BootTime) -> FabricResult<UntetherReceipt> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;

        if matches!(
            sess.attestation_profile,
            AttestationProfile::HardwareTeeQuote { .. }
        ) {
            return Err(FabricError::Denied(
                "cannot untether hardware-attested Confidential VM to untrusted endpoint".into(),
            ));
        }
        if sess.signed_digest_only && !sess.artifact_signed {
            return Err(FabricError::Denied(
                "signed_digest_only session rejects unsigned artifact during untether".into(),
            ));
        }
        if sess.node_bound_held {
            return Err(FabricError::HeldNodeBound(
                "held node-bound device prevents untether until evacuated".into(),
            ));
        }

        sess.base_snapshot = sess.local_overlay.clone();
        sess.fleet_updates = sess.local_overlay.clone();
        sess.phase = RoamingPhase::UntetheredOffline;
        sess.untethered_at_boot = Some(now_boot);
        let stripped_vault_secret_refs = std::mem::take(&mut sess.vault_secret_refs);
        let hydrated_cas_root = hash_tree(&sess.local_overlay);

        Ok(UntetherReceipt {
            session_id,
            phase: sess.phase,
            hydrated_cas_root,
            untethered_at_boot: now_boot,
            stripped_vault_secret_refs,
        })
    }

    /// Encrypt the key of a session of a fleet, which is encrypted with `fleet_kek`, with `standalone_kek` again.
    ///
    /// Fails with `Denied`, and changes nothing, when it is encrypted with another key.
    pub fn take_key_home(
        &self,
        session_id: [u8; 16],
        fleet_kek: &[u8; 32],
        standalone_kek: &[u8; 32],
    ) -> FabricResult<()> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
        sess.dek_envelope = SessionDekEnvelope::seal(
            &*sess.dek_envelope.open(fleet_kek, session_id)?,
            standalone_kek,
            session_id,
            standalone_scope(sess.standalone_fabric_id),
            sess.dek_envelope.key_epoch.saturating_add(1),
        )?;
        Ok(())
    }

    /// Hydrate session overlay files durably to `hydration_dir` (`F_FULLFSYNC` on APFS) on untether.
    pub fn untether_to_disk(
        &self,
        session_id: [u8; 16],
        hydration_dir: &Path,
        now_boot: BootTime,
    ) -> FabricResult<UntetherReceipt> {
        let receipt = self.untether(session_id, now_boot)?;
        let snapshot = self.get_session(session_id)?;
        write_tree_durable(hydration_dir, &snapshot.local_overlay)?;
        Ok(receipt)
    }

    pub fn record_offline_edit(
        &self,
        session_id: [u8; 16],
        rel_path: &str,
        content: Vec<u8>,
    ) -> FabricResult<()> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
        sess.local_overlay.insert(rel_path.to_string(), content);
        Ok(())
    }

    pub fn record_fleet_edit(
        &self,
        session_id: [u8; 16],
        rel_path: &str,
        content: Vec<u8>,
    ) -> FabricResult<()> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
        sess.fleet_updates.insert(rel_path.to_string(), content);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tether(
        &self,
        session_id: [u8; 16],
        target_fabric_id: FabricId,
        explicit_user_approval: bool,
        fleet_invite: &CoseSign1Envelope,
        fleet_verifying_key: &VerifyingKey,
        standalone_kek: &[u8; 32],
        fleet_kek: &[u8; 32],
        now_boot: BootTime,
    ) -> FabricResult<TetherReceipt> {
        fleet_invite.verify_ed25519(fleet_verifying_key, FLEET_INVITE_AAD)?;
        if fleet_invite.payload != target_fabric_id.0 {
            return Err(FabricError::Denied(
                "fleet invitation payload mismatches target_fabric_id".into(),
            ));
        }

        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
        let sess = guard
            .get_mut(&session_id)
            .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;

        match &sess.join_policy {
            JoinPolicy::Never => {
                return Err(FabricError::Denied(
                    "session JoinPolicy::Never prohibits fleet tether".into(),
                ));
            }
            JoinPolicy::Manual => {
                if !explicit_user_approval {
                    return Err(FabricError::Denied(
                        "JoinPolicy::Manual requires explicit operator approval".into(),
                    ));
                }
            }
            JoinPolicy::AutoOnTrustedFleet { allowed_fleets } => {
                if !allowed_fleets.contains(&target_fabric_id) {
                    return Err(FabricError::Denied(format!(
                        "target fleet '{}' is not in AutoOnTrustedFleet allowlist",
                        target_fabric_id.to_hex()
                    )));
                }
            }
        }

        if sess.signed_digest_only && !sess.artifact_signed {
            return Err(FabricError::Denied(
                "signed_digest_only session rejects unsigned artifact on tether".into(),
            ));
        }

        // Before anything changes, since the key opens only with the right one.
        let new_epoch = sess.dek_envelope.key_epoch.saturating_add(1);
        let new_scope = format!("fleet:{}", target_fabric_id.to_hex());
        sess.dek_envelope = SessionDekEnvelope::seal(
            &*sess.dek_envelope.open(standalone_kek, session_id)?,
            fleet_kek,
            session_id,
            new_scope.clone(),
            new_epoch,
        )?;

        // Collision-free target fleet wg_vip + IFA_F_DEPRECATED transition binding.
        let fleet_vip = derive_wg_vip(target_fabric_id, &sess.entity_id).octets();
        let secondary_binding = SecondaryFleetBinding {
            standalone_ula: sess.standalone_wg_vip,
            standalone_deprecated: true,
            target_fabric_id,
            fleet_wg_vip: fleet_vip,
        };
        sess.active_wg_vip = fleet_vip;

        // `@offline` 3-way merge against base_snapshot OR 2-way conflict fallback past retention TTL.
        let past_ttl = sess.untethered_at_boot.is_some_and(|at| {
            now_boot.as_millis().saturating_sub(at.as_millis()) > sess.offline_retention_ttl_ms
        });
        let sync_report = if past_ttl {
            two_way_post_ttl_reconcile(&mut sess.local_overlay, &sess.fleet_updates)
        } else {
            three_way_reconcile(&sess.base_snapshot, &mut sess.local_overlay, &sess.fleet_updates)
        };
        sess.base_snapshot = sess.local_overlay.clone();
        sess.fleet_updates = sess.local_overlay.clone();
        sess.phase = RoamingPhase::TetheredToFleet;

        Ok(TetherReceipt {
            session_id,
            phase: sess.phase,
            secondary_binding,
            new_dek_scope: new_scope,
            new_key_epoch: new_epoch,
            sync_report,
            tethered_at_boot: now_boot,
        })
    }

    /// Scan local edits from `hydration_dir`, reconcile against fleet updates, and flush durably.
    #[allow(clippy::too_many_arguments)]
    pub fn tether_from_disk(
        &self,
        session_id: [u8; 16],
        hydration_dir: &Path,
        target_fabric_id: FabricId,
        explicit_user_approval: bool,
        fleet_invite: &CoseSign1Envelope,
        fleet_verifying_key: &VerifyingKey,
        standalone_kek: &[u8; 32],
        fleet_kek: &[u8; 32],
        now_boot: BootTime,
    ) -> FabricResult<TetherReceipt> {
        if hydration_dir.exists() {
            let disk_tree = read_tree_from_disk(hydration_dir)?;
            let mut guard = self
                .sessions
                .lock()
                .map_err(|_| FabricError::Transport("sessions lock poisoned".into()))?;
            let sess = guard
                .get_mut(&session_id)
                .ok_or_else(|| FabricError::NotFound("unknown roaming session".into()))?;
            sess.local_overlay = disk_tree;
        }
        let receipt = self.tether(
            session_id,
            target_fabric_id,
            explicit_user_approval,
            fleet_invite,
            fleet_verifying_key,
            standalone_kek,
            fleet_kek,
            now_boot,
        )?;
        let snapshot = self.get_session(session_id)?;
        write_tree_durable(hydration_dir, &snapshot.local_overlay)?;
        Ok(receipt)
    }
}

fn three_way_reconcile(
    base: &BTreeMap<String, Vec<u8>>,
    local: &mut BTreeMap<String, Vec<u8>>,
    remote: &BTreeMap<String, Vec<u8>>,
) -> OfflineSyncReport {
    let mut keys = BTreeSet::new();
    keys.extend(base.keys().cloned());
    keys.extend(local.keys().cloned());
    keys.extend(remote.keys().cloned());

    let mut merged_paths = Vec::new();
    let mut conflict_paths = Vec::new();

    for path in keys {
        let b = base.get(&path);
        let l = local.get(&path).cloned();
        let r = remote.get(&path).cloned();

        if l == r {
            continue;
        }
        if l.as_ref() == b {
            // Unchanged locally, edited in fleet -> take fleet edit.
            match r {
                Some(rv) => {
                    local.insert(path.clone(), rv);
                    merged_paths.push(path);
                }
                None => {
                    local.remove(&path);
                    merged_paths.push(path);
                }
            }
        } else if r.as_ref() == b {
            // Edited only locally -> keep local edit cleanly.
            merged_paths.push(path);
        } else {
            // Both sides diverged relative to base -> preserve local file AND save deterministic 2-way conflict sibling so zero data is ever silently lost.
            if let Some(rv) = r {
                local.insert(format!("{path}.offline-conflict"), rv);
            }
            conflict_paths.push(path);
        }
    }

    let new_cas_root = hash_tree(local);
    OfflineSyncReport {
        merged_paths,
        conflict_paths,
        new_cas_root,
        used_two_way_post_ttl_fallback: false,
    }
}

fn two_way_post_ttl_reconcile(
    local: &mut BTreeMap<String, Vec<u8>>,
    remote: &BTreeMap<String, Vec<u8>>,
) -> OfflineSyncReport {
    let mut keys = BTreeSet::new();
    keys.extend(local.keys().cloned());
    keys.extend(remote.keys().cloned());

    let mut merged_paths = Vec::new();
    let mut conflict_paths = Vec::new();

    for path in keys {
        if path.ends_with(".offline-conflict") {
            continue;
        }
        match (local.get(&path).cloned(), remote.get(&path).cloned()) {
            (Some(lv), Some(rv)) if lv == rv => {}
            (Some(_), Some(rv)) => {
                local.insert(format!("{path}.offline-conflict"), rv);
                conflict_paths.push(path);
            }
            (None, Some(rv)) => {
                local.insert(path.clone(), rv);
                merged_paths.push(path);
            }
            (Some(_), None) => {
                merged_paths.push(path);
            }
            (None, None) => {}
        }
    }

    let new_cas_root = hash_tree(local);
    OfflineSyncReport {
        merged_paths,
        conflict_paths,
        new_cas_root,
        used_two_way_post_ttl_fallback: true,
    }
}

fn durable_sync_file(file: &fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        match rustix::fs::fcntl_fullfsync(file).map_err(std::io::Error::from) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::Unsupported
                    || e.kind() == std::io::ErrorKind::InvalidInput =>
            {
                file.sync_all()
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

fn write_tree_durable(root: &Path, tree: &BTreeMap<String, Vec<u8>>) -> FabricResult<()> {
    fs::create_dir_all(root)
        .map_err(|e| FabricError::Transport(format!("create hydration dir '{}': {e}", root.display())))?;
    for (rel, bytes) in tree {
        let dest = root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                FabricError::Transport(format!("create parent '{}': {e}", parent.display()))
            })?;
        }
        let tmp = dest.with_extension("fabric-tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| FabricError::Transport(format!("open tmp '{}': {e}", tmp.display())))?;
            f.write_all(bytes)
                .map_err(|e| FabricError::Transport(format!("write tmp '{}': {e}", tmp.display())))?;
            durable_sync_file(&f)
                .map_err(|e| FabricError::Transport(format!("sync tmp '{}': {e}", tmp.display())))?;
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            FabricError::Transport(format!("rename '{}' -> '{}': {e}", tmp.display(), dest.display()))
        })?;
    }
    Ok(())
}

fn read_tree_from_disk(root: &Path) -> FabricResult<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    collect_disk_tree(root, root, &mut files)?;
    Ok(files)
}

fn collect_disk_tree(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> FabricResult<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| FabricError::Transport(format!("read_dir '{}': {e}", dir.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FabricError::Transport(format!("dir entry '{}': {e}", dir.display())))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_disk_tree(base, &p, out)?;
        } else if p.is_file() {
            let ext = p.extension().and_then(|e| e.to_str());
            if ext == Some("fabric-tmp") {
                continue;
            }
            let rel = p
                .strip_prefix(base)
                .map_err(|e| FabricError::InvalidState(format!("strip_prefix: {e}")))?
                .to_string_lossy()
                .to_string();
            let data = fs::read(&p)
                .map_err(|e| FabricError::Transport(format!("read '{}': {e}", p.display())))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}

fn standalone_scope(fabric: FabricId) -> String {
    format!("standalone:{}", fabric.to_hex())
}

fn hash_tree(files: &BTreeMap<String, Vec<u8>>) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fabric/roaming/cas-tree");
    for (k, v) in files {
        hasher.update(&(k.len() as u32).to_le_bytes());
        hasher.update(k.as_bytes());
        hasher.update(&(v.len() as u64).to_le_bytes());
        hasher.update(v);
    }
    Digest32(*hasher.finalize().as_bytes())
}
