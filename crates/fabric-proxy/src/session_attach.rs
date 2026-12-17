//! Interactive & read-only session attachment modes (`observer`, `co-driver`, `fork-only`),
//! co-driver `fabric audit` trail, secret-stripping forks, and CVM `SW`/`VKMS` DTLS/SRTP media.

use std::collections::BTreeMap;
use std::sync::Mutex;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult, LoopbackScope};
use serde::{Deserialize, Serialize};

/// Attachment capability posture for `fabric session.attach`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttachMode {
    Observer,
    CoDriver,
    ForkOnly,
}

/// Co-driver attribution record surfaced under `fabric audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoDriverAuditEntry {
    pub session_id: [u8; 16],
    pub actor: HostId,
    pub observed_at_boot: BootTime,
    pub action: String,
    pub payload_digest: Digest32,
}

/// Isolated handle spawned by `session.attach --mode=fork-only`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkOnlyHandle {
    pub forked_session_id: [u8; 16],
    pub loopback_scope: LoopbackScope,
    pub egress_blocked: bool,
    pub stripped_secret_keys: Vec<String>,
    pub retained_env: BTreeMap<String, String>,
}

/// Enforces `observer` read-only isolation, `co-driver` audit logging, and `fork-only` sanitization.
#[derive(Debug, Default)]
pub struct SessionAttachController {
    attachments: Mutex<BTreeMap<([u8; 16], HostId), AttachMode>>,
    audits: Mutex<Vec<CoDriverAuditEntry>>,
}

impl SessionAttachController {
    pub fn attach(
        &self,
        session_id: [u8; 16],
        actor: HostId,
        mode: AttachMode,
    ) -> FabricResult<()> {
        let mut guard = self
            .attachments
            .lock()
            .map_err(|_| FabricError::Transport("attach lock poisoned".into()))?;
        guard.insert((session_id, actor), mode);
        Ok(())
    }

    pub fn send_input(
        &self,
        session_id: [u8; 16],
        actor: HostId,
        input: &[u8],
        now_boot: BootTime,
    ) -> FabricResult<()> {
        let mode = {
            let guard = self
                .attachments
                .lock()
                .map_err(|_| FabricError::Transport("attach lock poisoned".into()))?;
            guard
                .get(&(session_id, actor))
                .copied()
                .ok_or_else(|| FabricError::Denied("actor not attached to session".into()))?
        };
        match mode {
            AttachMode::Observer | AttachMode::ForkOnly => Err(FabricError::Denied(format!(
                "AttachMode::{mode:?} blocks interactive input injection"
            ))),
            AttachMode::CoDriver => {
                let mut audits = self
                    .audits
                    .lock()
                    .map_err(|_| FabricError::Transport("audit lock poisoned".into()))?;
                audits.push(CoDriverAuditEntry {
                    session_id,
                    actor,
                    observed_at_boot: now_boot,
                    action: "pty.input".into(),
                    payload_digest: Digest32(*blake3::hash(input).as_bytes()),
                });
                Ok(())
            }
        }
    }

    pub fn send_pty_sigwinch(
        &self,
        session_id: [u8; 16],
        actor: HostId,
        rows: u16,
        cols: u16,
        now_boot: BootTime,
    ) -> FabricResult<()> {
        let mode = {
            let guard = self
                .attachments
                .lock()
                .map_err(|_| FabricError::Transport("attach lock poisoned".into()))?;
            guard
                .get(&(session_id, actor))
                .copied()
                .ok_or_else(|| FabricError::Denied("actor not attached to session".into()))?
        };
        match mode {
            AttachMode::Observer | AttachMode::ForkOnly => Err(FabricError::Denied(format!(
                "AttachMode::{mode:?} blocks PTY SIGWINCH resize"
            ))),
            AttachMode::CoDriver => {
                let mut digests_in = Vec::with_capacity(4);
                digests_in.extend_from_slice(&rows.to_le_bytes());
                digests_in.extend_from_slice(&cols.to_le_bytes());
                let mut audits = self
                    .audits
                    .lock()
                    .map_err(|_| FabricError::Transport("audit lock poisoned".into()))?;
                audits.push(CoDriverAuditEntry {
                    session_id,
                    actor,
                    observed_at_boot: now_boot,
                    action: format!("pty.sigwinch:{rows}x{cols}"),
                    payload_digest: Digest32(*blake3::hash(&digests_in).as_bytes()),
                });
                Ok(())
            }
        }
    }

    pub fn spawn_fork_only(
        &self,
        parent_session_id: [u8; 16],
        actor: HostId,
        parent_env: &BTreeMap<String, String>,
    ) -> FabricResult<ForkOnlyHandle> {
        self.attach(parent_session_id, actor, AttachMode::ForkOnly)?;

        let mut h = blake3::Hasher::new();
        h.update(b"fabric/proxy/fork-only");
        h.update(&parent_session_id);
        h.update(&actor.0);
        let mut forked_session_id = [0u8; 16];
        forked_session_id.copy_from_slice(&h.finalize().as_bytes()[0..16]);

        let mut stripped_secret_keys = Vec::new();
        let mut retained_env = BTreeMap::new();
        for (k, v) in parent_env {
            if k.starts_with("vault_secret_ref") {
                stripped_secret_keys.push(k.clone());
            } else {
                retained_env.insert(k.clone(), v.clone());
            }
        }

        Ok(ForkOnlyHandle {
            forked_session_id,
            loopback_scope: LoopbackScope::Isolated,
            egress_blocked: true,
            stripped_secret_keys,
            retained_env,
        })
    }

    pub fn audit_entries(&self) -> FabricResult<Vec<CoDriverAuditEntry>> {
        let guard = self
            .audits
            .lock()
            .map_err(|_| FabricError::Transport("audit lock poisoned".into()))?;
        Ok(guard.clone())
    }
}

/// Supported low-latency media codecs transported over virtual channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaCodec {
    Av1,
    H264,
    Opus,
}

/// Verifies confidential VM scanout/audio constraints (`SW`/`VKMS` only + DTLS/SRTP + attested peer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvmMediaChannel {
    pub codec: MediaCodec,
    pub sw_vkms_only: bool,
    pub dtls_srtp_encrypted: bool,
    pub peer_attested: bool,
}

impl CvmMediaChannel {
    pub fn validate(&self) -> FabricResult<()> {
        if !self.sw_vkms_only {
            return Err(FabricError::Denied(
                "CVM media requires SW/VKMS virtual scanout; host 3D command-stream forbidden"
                    .into(),
            ));
        }
        if !self.dtls_srtp_encrypted {
            return Err(FabricError::Denied(
                "CVM media requires DTLS/SRTP transport encryption".into(),
            ));
        }
        if !self.peer_attested {
            return Err(FabricError::Denied(
                "CVM media requires verified peer quote attestation".into(),
            ));
        }
        Ok(())
    }
}
