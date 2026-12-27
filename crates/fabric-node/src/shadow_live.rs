//! Opt-in non-CVM `ha_mode = shadow_live` 1-to-1 Active/Shadow Remus-style safety policy,
//! host-side epoch output buffer, dirty-rate divergence detector, and status reporting (`M20-2`/`M20-3`).

use std::collections::VecDeque;
use std::time::Duration;

use fabric_schema::lease::Digest32;
use fabric_schema::runtime::HaMode;
use fabric_schema::shadow_timing::SHADOW_RECOVERY_LIMIT_MS;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use overwire::{DIRECT_LINK_RTT, UnderlayTier};
use serde::{Deserialize, Serialize};

/// Strict admission threshold for direct-link 1-to-1 `shadow_live` replication (`< 2 ms`).
pub const MAX_SHADOW_RTT_US: u64 = DIRECT_LINK_RTT.as_micros() as u64;

/// The fewest failure domains of which one can be lost and a majority remains.
pub const MIN_SHADOW_DOMAINS: u32 = 3;

/// Input parameters evaluated before enabling `ha_mode = shadow_live`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowLivePolicy {
    pub confidential: bool,
    pub underlay_tier: UnderlayTier,
    pub rtt_us: u64,
    pub bmc_pdu_fence: bool,
    pub lan_witness_domains: u32,
    pub max_witness_rtt_us: u64,
    pub t_max_shadow_ms: u64,
    /// Storage domains that hosts within reach declare, each counted once.
    pub lan_storage_domains: u32,
    pub writable_layer2: bool,
    /// The VM holds something of this host that cannot follow it to another, such as a passed-through device.
    pub node_bound_lease: bool,
}

/// Admission decision enforcing all `shadow_live` split-brain and durability invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowLiveAdmission {
    pub admitted: bool,
    pub effective_ha_mode: HaMode,
    pub local_exdev_scratch_disabled: bool,
    pub reason: String,
}

/// Evaluate whether `ha_mode = shadow_live` is safe for the target pair and cluster topology.
///
/// Rules enforced unconditionally:
/// - Confidential VMs (`confidential == true`) are excluded (fall back to `DefaultNonLockstep`).
/// - Link RTT must be strictly `< 2 ms` over a direct underlay (`DirectThunderbolt` or `DirectLan`).
/// - A VM that holds a node-bound lease is excluded until it yields the lease.
/// - `lan_witness_domains >= 3`, also with a BMC/PDU fence, because a power-off has to be attested by a majority.
/// - Fencing requires either `bmc_pdu_fence == true` OR (`max_witness_rtt_us < 2 ms` and `t_max_shadow_ms < 1 s`).
/// - Writable Layer 2 storage requires `>= 3` `< 2 ms` LAN storage domains pinning the 3-node HRW sub-quorum, also with a BMC/PDU fence (`2+1` is permitted for stateless/read-only Layer 2 only).
/// - When admitted, local `-EXDEV` scratch is disabled so every write traverses epoch-mirrored state.
pub fn evaluate_shadow_live_admission(policy: &ShadowLivePolicy) -> ShadowLiveAdmission {
    let reject = |reason: &str| ShadowLiveAdmission {
        admitted: false,
        effective_ha_mode: HaMode::DefaultNonLockstep,
        local_exdev_scratch_disabled: false,
        reason: reason.to_string(),
    };

    if policy.confidential {
        return reject("confidential VMs are excluded from shadow_live; falling back to T_max");
    }
    if !matches!(
        policy.underlay_tier,
        UnderlayTier::DirectThunderbolt | UnderlayTier::DirectLan
    ) {
        return reject("shadow_live requires a direct LAN or Thunderbolt underlay; falling back to T_max");
    }
    if policy.rtt_us >= MAX_SHADOW_RTT_US {
        return reject("shadow_live requires RTT < 2 ms direct link; falling back to T_max");
    }
    if policy.node_bound_lease {
        return reject("a VM with a node-bound lease has no standby until it yields the lease; falling back to T_max");
    }
    if policy.lan_witness_domains < MIN_SHADOW_DOMAINS {
        return reject("shadow_live requires >= 3 LAN witness domains, with a BMC/PDU fence too; falling back to T_max");
    }
    if policy.writable_layer2 && policy.lan_storage_domains < MIN_SHADOW_DOMAINS {
        return reject(
            "writable Layer 2 under shadow_live requires >= 3 < 2 ms LAN storage domains (2+1 is read-only/stateless only); falling back to T_max",
        );
    }
    if !policy.bmc_pdu_fence {
        if policy.max_witness_rtt_us >= MAX_SHADOW_RTT_US {
            return reject(
                "WAN witness (RTT >= 2 ms) cannot fence shadow_live; falling back to T_max",
            );
        }
        if policy.t_max_shadow_ms == 0 || policy.t_max_shadow_ms >= SHADOW_RECOVERY_LIMIT_MS {
            return reject(
                "shadow_live requires T_max_shadow strictly < 1000 ms; falling back to T_max",
            );
        }
    }

    ShadowLiveAdmission {
        admitted: true,
        effective_ha_mode: HaMode::ShadowLive,
        local_exdev_scratch_disabled: true,
        reason: "admitted".to_string(),
    }
}

/// Why a shadow can no longer be promoted. That a host has a BMC or PDU is no evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceEvidence {
    /// A majority of the voters granted the end of the session.
    WitnessMajority,
    /// A BMC or PDU reported that it has powered the host of the shadow off.
    PowerOffCompleted,
}

/// Outbound side-effect held in the host-side Remus epoch buffer until shadow ACKs `epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BufferedIntent {
    OutboundPacket(Vec<u8>),
    CasPutRoot(Digest32),
    SwapStreamExtent { extent_idx: u64, digest: Digest32 },
}

/// Recommended flow-control response after comparing the backlog of an epoch with what the link can clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DivergenceAction {
    Healthy,
    StunVcpusBriefly,
    DegradePendingWitness,
}

/// Host-side Remus epoch buffer withholding externally visible outputs until shadow ACK `epoch_k`.
#[derive(Debug, Default)]
pub struct ShadowEpochBuffer {
    pub committed_epoch: u64,
    pending: VecDeque<(u64, BufferedIntent)>,
    pub dirty_rate_bps: u64,
    consecutive_diverged: u32,
    pub degradation_pending: bool,
}

impl ShadowEpochBuffer {
    pub fn new(initial_epoch: u64) -> Self {
        Self {
            committed_epoch: initial_epoch,
            pending: VecDeque::new(),
            dirty_rate_bps: 0,
            consecutive_diverged: 0,
            degradation_pending: false,
        }
    }

    /// Buffer an outbound packet, `CasLeaseStore` `PUT_ROOT`, or `SwapStream` extent for `epoch`.
    pub fn push(&mut self, epoch: u64, intent: BufferedIntent) {
        self.pending.push_back((epoch, intent));
    }

    pub fn buffered_count(&self) -> usize {
        self.pending.len()
    }

    /// Commit shadow ACK for `epoch_k`, releasing strictly entries with `epoch <= epoch_k`.
    pub fn commit_epoch_ack(&mut self, epoch_k: u64) -> Vec<BufferedIntent> {
        if epoch_k > self.committed_epoch {
            self.committed_epoch = epoch_k;
        }
        let mut released = Vec::new();
        while let Some((ep, _)) = self.pending.front() {
            if *ep <= epoch_k {
                if let Some((_, item)) = self.pending.pop_front() {
                    released.push(item);
                }
            } else {
                break;
            }
        }
        released
    }

    /// Update the moving average of the dirty rate, and flag that the link has not kept up with the guest for several epochs in a row.
    ///
    /// The epoch carried `dirty_bytes`, which the guest changed within `period`. `keeps_up` says whether the link clears that much within the longest interval between two epochs.
    pub fn record_epoch_transfer(&mut self, dirty_bytes: u64, period: Duration, keeps_up: bool) -> DivergenceAction {
        let millis = u64::try_from(period.as_millis()).unwrap_or(u64::MAX).max(1);
        let sample_bps = dirty_bytes.saturating_mul(8_000) / millis;
        self.dirty_rate_bps = if self.dirty_rate_bps == 0 {
            sample_bps
        } else {
            (self.dirty_rate_bps.saturating_mul(3).saturating_add(sample_bps)) / 4
        };
        if !keeps_up {
            self.consecutive_diverged = self.consecutive_diverged.saturating_add(1);
            if self.consecutive_diverged >= 3 {
                self.degradation_pending = true;
                DivergenceAction::DegradePendingWitness
            } else {
                DivergenceAction::StunVcpusBriefly
            }
        } else {
            self.consecutive_diverged = 0;
            self.degradation_pending = false;
            DivergenceAction::Healthy
        }
    }

    /// Step down to `DefaultNonLockstep` on `fence`, which shows that the shadow is never promoted.
    ///
    /// # Errors
    ///
    /// `Denied` without a fence. The outbound buffer then stays held.
    pub fn try_degrade_to_default(&mut self, fence: Option<FenceEvidence>) -> FabricResult<()> {
        if fence.is_none() {
            return Err(FabricError::Denied(
                "refusing unilateral shadow_live degradation without a witness majority or a completed BMC/PDU kill".into(),
            ));
        }
        self.degradation_pending = false;
        Ok(())
    }
}

/// Wire status snapshot returned by `fabric vm shadow-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ShadowLiveStatus {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub ha_mode: HaMode,
    #[n(2)]
    pub role: String,
    #[n(3)]
    pub shadow_peer: String,
    #[n(4)]
    pub committed_epoch: u64,
    #[n(5)]
    pub last_ack_boot_ms: u64,
    #[n(6)]
    pub rtt_us: u64,
    #[n(7)]
    pub t_max_shadow_ms: u64,
    #[n(8)]
    pub witness_quorum_ok: bool,
    #[n(9)]
    pub lan_storage_domains: u32,
    #[n(10)]
    pub local_exdev_scratch_disabled: bool,
    #[n(11)]
    pub buffered_outbound_count: u64,
    #[n(12)]
    pub dirty_rate_bps: u64,
    #[n(13)]
    pub degraded_reason: Option<String>,
    #[n(14)]
    pub promoted: bool,
    #[n(15)]
    pub rto_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_lan_policy() -> ShadowLivePolicy {
        ShadowLivePolicy {
            confidential: false,
            underlay_tier: UnderlayTier::DirectLan,
            rtt_us: 400,
            bmc_pdu_fence: false,
            lan_witness_domains: 3,
            max_witness_rtt_us: 600,
            t_max_shadow_ms: 600,
            lan_storage_domains: 3,
            writable_layer2: true,
            node_bound_lease: false,
        }
    }

    #[test]
    fn admission_enforces_all_shadow_live_safety_invariants() {
        let ok = evaluate_shadow_live_admission(&valid_lan_policy());
        assert!(ok.admitted);
        assert_eq!(ok.effective_ha_mode, HaMode::ShadowLive);
        assert!(ok.local_exdev_scratch_disabled);

        let mut cvm = valid_lan_policy();
        cvm.confidential = true;
        assert!(!evaluate_shadow_live_admission(&cvm).admitted);

        let mut high_rtt = valid_lan_policy();
        high_rtt.rtt_us = 2_000;
        assert!(!evaluate_shadow_live_admission(&high_rtt).admitted);

        let mut wan = valid_lan_policy();
        wan.underlay_tier = UnderlayTier::Wan;
        assert!(!evaluate_shadow_live_admission(&wan).admitted);

        let mut two_plus_one_rw = valid_lan_policy();
        two_plus_one_rw.lan_storage_domains = 2;
        two_plus_one_rw.writable_layer2 = true;
        assert!(!evaluate_shadow_live_admission(&two_plus_one_rw).admitted);

        let mut two_plus_one_ro = two_plus_one_rw;
        two_plus_one_ro.writable_layer2 = false;
        assert!(evaluate_shadow_live_admission(&two_plus_one_ro).admitted);

        let mut two_node = valid_lan_policy();
        two_node.lan_witness_domains = 2;
        assert!(!evaluate_shadow_live_admission(&two_node).admitted);

        let mut wan_witness = valid_lan_policy();
        wan_witness.max_witness_rtt_us = 5_000;
        assert!(!evaluate_shadow_live_admission(&wan_witness).admitted);
    }

    #[test]
    fn a_power_fence_replaces_neither_the_third_witness_nor_the_third_storage_domain() {
        let fenced = ShadowLivePolicy { bmc_pdu_fence: true, ..valid_lan_policy() };
        assert!(evaluate_shadow_live_admission(&fenced).admitted);

        let two_storage_domains = ShadowLivePolicy { lan_storage_domains: 2, ..fenced.clone() };
        assert!(!evaluate_shadow_live_admission(&two_storage_domains).admitted);
        let without_writes = ShadowLivePolicy { writable_layer2: false, ..two_storage_domains };
        assert!(evaluate_shadow_live_admission(&without_writes).admitted);

        let bare_pair = ShadowLivePolicy { lan_witness_domains: 2, writable_layer2: false, ..fenced };
        assert!(!evaluate_shadow_live_admission(&bare_pair).admitted);
    }

    #[test]
    fn a_vm_with_a_node_bound_lease_gets_no_standby() {
        for bmc_pdu_fence in [false, true] {
            let bound = ShadowLivePolicy { bmc_pdu_fence, node_bound_lease: true, ..valid_lan_policy() };
            let refused = evaluate_shadow_live_admission(&bound);
            assert!(!refused.admitted);
            assert!(refused.reason.contains("node-bound"), "{}", refused.reason);
        }
    }

    #[test]
    fn epoch_buffer_holds_until_ack_and_blocks_unilateral_degradation() {
        let mut buf = ShadowEpochBuffer::new(1);
        buf.push(2, BufferedIntent::OutboundPacket(vec![1, 2, 3]));
        buf.push(2, BufferedIntent::CasPutRoot(Digest32([7; 32])));
        buf.push(
            3,
            BufferedIntent::SwapStreamExtent {
                extent_idx: 4,
                digest: Digest32([9; 32]),
            },
        );
        assert_eq!(buf.buffered_count(), 3);
        assert!(buf.commit_epoch_ack(1).is_empty());
        let rel = buf.commit_epoch_ack(2);
        assert_eq!(rel.len(), 2);
        assert_eq!(buf.committed_epoch, 2);
        assert_eq!(buf.buffered_count(), 1);

        assert_eq!(
            buf.record_epoch_transfer(10_000_000, Duration::from_millis(10), false),
            DivergenceAction::StunVcpusBriefly
        );
        assert_eq!(
            buf.record_epoch_transfer(10_000_000, Duration::from_millis(10), false),
            DivergenceAction::StunVcpusBriefly
        );
        assert_eq!(
            buf.record_epoch_transfer(10_000_000, Duration::from_millis(10), false),
            DivergenceAction::DegradePendingWitness
        );
        assert!(buf.try_degrade_to_default(None).is_err());
        assert_eq!(buf.buffered_count(), 1);
        assert!(buf.try_degrade_to_default(Some(FenceEvidence::WitnessMajority)).is_ok());
    }
}
