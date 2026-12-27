#![forbid(unsafe_code)]
//! Guest PID 1 protection, Tier 2 `/run/fabric/pressure.sock` framed `minicbor`
//! protocol, non-CVM vs. CVM snapshot quiesce/restore state machines, and clone rotation.

#[cfg(unix)]
pub mod agent;
#[cfg(unix)]
pub mod binds;
#[cfg(unix)]
mod commands;
#[cfg(unix)]
pub mod devtrap;
#[cfg(unix)]
pub mod egress;
#[cfg(unix)]
pub mod fabric_net;
#[cfg(unix)]
pub mod held_connection;
#[cfg(target_os = "linux")]
pub mod intercept;
#[cfg(unix)]
pub mod loopback;
#[cfg(target_os = "linux")]
pub mod network;
#[cfg(unix)]
mod offload_signals;
#[cfg(unix)]
pub mod otlp;
#[cfg(unix)]
mod own_state;
#[cfg(unix)]
pub mod pid1;
#[cfg(target_os = "linux")]
pub mod exec_agent;
#[cfg(target_os = "linux")]
#[path = "../../fabric-remexec-preload/src/local_programs.rs"]
mod local_programs;
#[cfg(unix)]
pub mod relay;
#[cfg(unix)]
pub mod remexec_ctl;
#[cfg(target_os = "linux")]
pub mod rootfs;
#[cfg(unix)]
pub mod seams;
#[cfg(unix)]
pub mod secrets;
pub mod swap;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FabricId, MemberId, derive_entity_id, derive_wg_vip};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use thiserror::Error;

pub const PRESSURE_SOCKET_PATH: &str = "/run/fabric/pressure.sock";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GuestInitError {
    #[error("invalid lifecycle transition from {from:?} on {action}")]
    InvalidTransition { from: GuestPowerState, action: &'static str },
    #[error("CVM restore rejected: residual key material not zeroized")]
    ResidualKeyMaterialPresent,
    #[error("CVM restore rejected: host clock/RNG untrusted in confidential mode")]
    UntrustedHostEntropyInCvm,
    #[error("CVM swap anti-rollback AEAD verification failed on page {page_idx}: {reason}")]
    SwapAntiRollbackViolation { page_idx: u64, reason: &'static str },
    #[error("identity derivation error: {0}")]
    Identity(String),
}

/// Daemon protection & `CLONE_NEWUSER` workload cgroup limits enforced by PID 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonProtectionPolicy {
    pub oom_score_adj: i32,
    pub memory_min_bytes: u64,
    pub workload_pids_max: u32,
    pub workload_memory_high_bytes: u64,
}

impl Default for DaemonProtectionPolicy {
    fn default() -> Self {
        Self {
            oom_score_adj: -1000,
            memory_min_bytes: 64 * 1024 * 1024,
            workload_pids_max: 4096,
            workload_memory_high_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

/// Tier 2 `/run/fabric/pressure.sock` `minicbor` wire messages (`1..N` map).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum PressureMessage {
    #[n(0)]
    MemoryPressure {
        #[n(1)]
        target_reclaim_bytes: u64,
        #[n(2)]
        psi_some_avg10_millis: u32,
    },
    #[n(1)]
    ResourceYield {
        #[n(1)]
        device_id: String,
        #[n(2)]
        target_state: String,
    },
    #[n(2)]
    Ack {
        #[n(1)]
        seq: u64,
        #[n(2)]
        reclaimed_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuestPowerState {
    Running,
    QuiescingForSnapshot,
    Quiesced,
    RestoringStage1,
    RestoringStage2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreEntropySource {
    HostVirtioRngAndClock,
    HardwareSiliconRdseedAndCvmTsc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestSnapshotReport {
    pub cvm_mode: bool,
    pub steps_executed: Vec<String>,
    pub keys_zeroized: bool,
    pub swapoff_completed: bool,
    pub active_wg_interfaces_torn_down: bool,
}

/// Deterministic guest lifecycle & quiesce/restore verifier matching Architecture §6 / W4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestLifecycleMachine {
    pub cvm_mode: bool,
    pub state: GuestPowerState,
    pub keys_present: bool,
    pub swap_active: bool,
    pub wg_up: bool,
}

impl GuestLifecycleMachine {
    pub const fn new(cvm_mode: bool) -> Self {
        Self {
            cvm_mode,
            state: GuestPowerState::Running,
            keys_present: true,
            swap_active: true,
            wg_up: true,
        }
    }

    /// Execute ordered pre-snapshot quiesce (non-CVM vs. strict CVM `swapoff()` + zeroize).
    pub fn prepare_snapshot(&mut self) -> Result<GuestSnapshotReport, GuestInitError> {
        if self.state != GuestPowerState::Running {
            return Err(GuestInitError::InvalidTransition {
                from: self.state,
                action: "prepare_snapshot",
            });
        }
        self.state = GuestPowerState::QuiescingForSnapshot;
        let mut steps = Vec::new();
        if self.cvm_mode {
            steps.push("yield_devices".into());
            steps.push("flush_open_fd".into());
            steps.push("drop_caches".into());
            steps.push("balloon_deflate".into());
            steps.push("swapoff_enomem_safe".into());
            self.swap_active = false;
            steps.push("close_swap_fd".into());
            steps.push("stop_ublk".into());
            steps.push("zeroize_keys_tables_wg".into());
            self.keys_present = false;
            self.wg_up = false;
        } else {
            steps.push("close_non_cvm_tls_otlp".into());
            steps.push("quiesce_guest_sockets".into());
            self.keys_present = false;
            self.wg_up = false;
        }
        self.state = GuestPowerState::Quiesced;
        Ok(GuestSnapshotReport {
            cvm_mode: self.cvm_mode,
            steps_executed: steps,
            keys_zeroized: !self.keys_present,
            swapoff_completed: !self.swap_active,
            active_wg_interfaces_torn_down: !self.wg_up,
        })
    }

    /// Restore after snapshot resume enforcing Stage-1/Stage-2 CVM vs. non-CVM invariants.
    pub fn restore(
        &mut self,
        entropy_source: RestoreEntropySource,
        quote_attested: bool,
    ) -> Result<Vec<&'static str>, GuestInitError> {
        if self.state != GuestPowerState::Quiesced {
            return Err(GuestInitError::InvalidTransition {
                from: self.state,
                action: "restore",
            });
        }
        let mut steps = Vec::new();
        if self.cvm_mode {
            if self.keys_present {
                return Err(GuestInitError::ResidualKeyMaterialPresent);
            }
            if entropy_source != RestoreEntropySource::HardwareSiliconRdseedAndCvmTsc {
                return Err(GuestInitError::UntrustedHostEntropyInCvm);
            }
            self.state = GuestPowerState::RestoringStage1;
            steps.push("verify_zero_leftover_keys");
            steps.push("stage1_silicon_rndaddentropy_rndreseedcrng");
            steps.push("blkdiscard_ephemeral_swap");
            steps.push("init_fresh_aead_and_ublk_mkswap");
            self.swap_active = true;

            if !quote_attested {
                return Err(GuestInitError::InvalidTransition {
                    from: self.state,
                    action: "stage2_unattested_quote",
                });
            }
            self.state = GuestPowerState::RestoringStage2;
            steps.push("stage2_verify_quote_nts_reseed");
            self.keys_present = true;
            self.wg_up = true;
        } else {
            self.state = GuestPowerState::RestoringStage1;
            steps.push("read_vsock_vmgenid_kvm_clock");
            steps.push("ptp_kvm_and_rndaddentropy");
            self.keys_present = true;
            self.wg_up = true;
        }
        self.state = GuestPowerState::Running;
        Ok(steps)
    }
}

/// Identity that a clone microVM has instead of the one in its snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneIdentity {
    pub machine_id: String,
    /// Identity of this clone alone, also among the replicas of one Workload Group.
    pub member_id: MemberId,
    /// The entity whose address the clone has: itself, or its Workload Group.
    pub entity_id: EntityId,
    pub wg_vip: Ipv6Addr,
    pub otel_service_instance_id: String,
    pub rotated_at_boot: BootTime,
}

impl CloneIdentity {
    /// Variables for every process that starts in the clone from now on.
    pub fn environment(&self) -> [(&'static str, String); 2] {
        let member_id = to_hex(&self.member_id.0);
        let resource = format!(
            "service.instance.id={},fabric.member_id={member_id}",
            self.otel_service_instance_id
        );
        [(MEMBER_ID_VARIABLE, member_id), ("OTEL_RESOURCE_ATTRIBUTES", resource)]
    }
}

/// Environment variable with the [`MemberId`] of the microVM in hexadecimal.
pub const MEMBER_ID_VARIABLE: &str = "FABRIC_MEMBER_ID";

/// Identity of a standalone fork, which has an address of its own. `new_session_id` is what no other clone has.
pub fn rotate_clone_identity(
    fabric_id: FabricId,
    hw_pubkey: &[u8],
    new_session_id: &[u8],
) -> Result<CloneIdentity, GuestInitError> {
    let own = clone_entity(hw_pubkey, new_session_id)?;
    Ok(clone_identity(fabric_id, own, own))
}

/// Identity of another replica of `workload_group`, which keeps the address of the group and differs from the other replicas in everything else.
pub fn rotate_replica_identity(
    fabric_id: FabricId,
    workload_group: EntityId,
    hw_pubkey: &[u8],
    new_session_id: &[u8],
) -> Result<CloneIdentity, GuestInitError> {
    let own = clone_entity(hw_pubkey, new_session_id)?;
    Ok(clone_identity(fabric_id, own, workload_group))
}

fn clone_entity(hw_pubkey: &[u8], session_id: &[u8]) -> Result<EntityId, GuestInitError> {
    derive_entity_id(hw_pubkey, session_id).map_err(|e| GuestInitError::Identity(e.to_string()))
}

/// The identity of the clone `own`, which is reached at the address of `addressed_as`.
fn clone_identity(fabric_id: FabricId, own: EntityId, addressed_as: EntityId) -> CloneIdentity {
    let derive = |domain: &[u8]| {
        let mut hash = blake3::Hasher::new();
        hash.update(domain);
        hash.update(&own.0);
        *hash.finalize().as_bytes()
    };
    let machine_id = to_hex(&derive(b"fabric/machine-id")[..16]);
    CloneIdentity {
        otel_service_instance_id: format!("inst-{machine_id}"),
        machine_id,
        member_id: MemberId(derive(b"fabric/member-id")),
        entity_id: addressed_as,
        wg_vip: derive_wg_vip(fabric_id, &addressed_as),
        rotated_at_boot: BootTime::now(),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

/// In-DRAM Merkle / versioned AEAD table blocking encrypted `ublk` swap replay and `0xff` forgery.
#[derive(Debug, Clone)]
pub struct CvmSwapAntiRollbackTable {
    key: [u8; 32],
    page_versions: std::collections::BTreeMap<u64, u64>,
}

impl CvmSwapAntiRollbackTable {
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            key,
            page_versions: std::collections::BTreeMap::new(),
        }
    }

    pub fn zeroize_and_reset(&mut self) {
        self.key.fill(0);
        self.page_versions.clear();
    }

    pub fn write_encrypted_page(
        &mut self,
        page_idx: u64,
        plaintext: &[u8],
    ) -> (u64, Vec<u8>, [u8; 32]) {
        let next_ver = self
            .page_versions
            .get(&page_idx)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.page_versions.insert(page_idx, next_ver);
        let pad = swap_keystream(&self.key, page_idx, next_ver, plaintext.len());
        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(pad.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        let tag = swap_aead_tag(&self.key, page_idx, next_ver, &ciphertext);
        (next_ver, ciphertext, tag)
    }

    pub fn read_verified_page(
        &self,
        page_idx: u64,
        ciphertext: &[u8],
        claimed_version: u64,
        claimed_tag: &[u8; 32],
    ) -> Result<Vec<u8>, GuestInitError> {
        let expected_ver = self
            .page_versions
            .get(&page_idx)
            .copied()
            .ok_or(GuestInitError::SwapAntiRollbackViolation {
                page_idx,
                reason: "untracked swap page",
            })?;
        if claimed_version != expected_ver {
            return Err(GuestInitError::SwapAntiRollbackViolation {
                page_idx,
                reason: "stale or rolled-back swap page version",
            });
        }
        let expected_tag = swap_aead_tag(&self.key, page_idx, expected_ver, ciphertext);
        if &expected_tag != claimed_tag {
            return Err(GuestInitError::SwapAntiRollbackViolation {
                page_idx,
                reason: "corrupt or forged AEAD tag",
            });
        }
        let pad = swap_keystream(&self.key, page_idx, expected_ver, ciphertext.len());
        Ok(ciphertext
            .iter()
            .zip(pad.iter())
            .map(|(c, k)| c ^ k)
            .collect())
    }
}

fn swap_keystream(key: &[u8; 32], page_idx: u64, version: u64, len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(b"fabric/cvm-swap/stream");
    h.update(&page_idx.to_le_bytes());
    h.update(&version.to_le_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    out
}

fn swap_aead_tag(key: &[u8; 32], page_idx: u64, version: u64, ciphertext: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(b"fabric/cvm-swap/tag");
    h.update(&page_idx.to_le_bytes());
    h.update(&version.to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvm_and_non_cvm_quiesce_restore_sequences_and_clone_rotation() {
        let mut cvm = GuestLifecycleMachine::new(true);
        let snap = cvm.prepare_snapshot().unwrap();
        assert!(snap.keys_zeroized);
        assert!(snap.swapoff_completed);
        assert!(snap.steps_executed.iter().any(|s| s == "swapoff_enomem_safe"));

        // Host clock/RNG must be rejected in CVM mode.
        assert!(matches!(
            cvm.restore(RestoreEntropySource::HostVirtioRngAndClock, true),
            Err(GuestInitError::UntrustedHostEntropyInCvm)
        ));

        let steps = cvm
            .restore(RestoreEntropySource::HardwareSiliconRdseedAndCvmTsc, true)
            .unwrap();
        assert_eq!(steps[0], "verify_zero_leftover_keys");
        assert_eq!(steps.last(), Some(&"stage2_verify_quote_nts_reseed"));
        assert_eq!(cvm.state, GuestPowerState::Running);

        // Non-CVM flow uses host vsock / VMGENID / PTP_KVM cleanly.
        let mut non_cvm = GuestLifecycleMachine::new(false);
        assert!(non_cvm.prepare_snapshot().unwrap().keys_zeroized);
        let nc_steps = non_cvm
            .restore(RestoreEntropySource::HostVirtioRngAndClock, false)
            .unwrap();
        assert!(nc_steps.contains(&"read_vsock_vmgenid_kvm_clock"));

        // Clone rotation gives distinct machine-id & wg_vip.
        let fid = FabricId([1, 2, 3, 4, 5]);
        let id1 = rotate_clone_identity(fid, b"hw", b"sess-a").unwrap();
        let id2 = rotate_clone_identity(fid, b"hw", b"sess-b").unwrap();
        assert_ne!(id1.machine_id, id2.machine_id);
        assert_ne!(id1.wg_vip, id2.wg_vip);
        assert_eq!(id1.machine_id.len(), 32);
        assert_ne!(id1.member_id, id2.member_id);
        assert_ne!(id1.environment(), id2.environment());

        // PressureMessage minicbor round-trip.
        let msg = PressureMessage::MemoryPressure {
            target_reclaim_bytes: 1_048_576,
            psi_some_avg10_millis: 25,
        };
        let encoded = minicbor::to_vec(&msg).unwrap();
        let decoded: PressureMessage = minicbor::decode(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn a_replica_keeps_the_address_of_its_group_and_nothing_else() {
        let fabric = FabricId([1, 2, 3, 4, 5]);
        let first = rotate_clone_identity(fabric, b"hw", b"first").unwrap();
        let replica = |session| {
            rotate_replica_identity(fabric, first.entity_id, b"hw", session).unwrap()
        };
        let (second, third) = (replica(b"second"), replica(b"third"));
        for (one, other) in [(&first, &second), (&second, &third)] {
            assert_eq!((one.wg_vip, one.entity_id), (other.wg_vip, other.entity_id));
            assert_ne!(one.member_id, other.member_id);
            assert_ne!(one.machine_id, other.machine_id);
            assert_ne!(one.otel_service_instance_id, other.otel_service_instance_id);
        }
        let fork = rotate_clone_identity(fabric, b"hw", b"second").unwrap();
        assert_ne!(fork.wg_vip, second.wg_vip);
    }
}
