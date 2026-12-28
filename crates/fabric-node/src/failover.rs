//! `standby_shadow` `P3` election, gossiped `ClusterVmLease` records, `T_max` automatic host-loss
//! failover, and startup anti-split-brain arbitration.

use std::time::Duration;

use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::vm_lease::Decided;

/// Default lease expiry window (`T_max`) before automatic failover triggers (`10 s`).
pub const DEFAULT_VM_LEASE_TTL_MS: u64 = 10_000;
/// How often the owner of a lease renews it with the peers.
pub(crate) const LEASE_RENEWAL_INTERVAL: Duration = Duration::from_secs(2);

/// What a persistent VM that does not run is waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum SessionPhase {
    /// It starts for the next connection.
    #[n(0)]
    Dormant,
    /// The owner of the lease was elected to start it.
    #[n(1)]
    Waking,
}

/// Gossiped cluster-wide lease anchoring a persistent VM to one active owner and one `standby_shadow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct ClusterVmLease {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub wg_vip: String,
    #[n(2)]
    pub owner_host_id: HostId,
    #[n(3)]
    pub owner_node: String,
    #[n(4)]
    pub owner_arch: String,
    #[n(5)]
    pub epoch: u64,
    #[n(6)]
    pub fencing_token: u64,
    #[n(7)]
    pub lease_ttl_ms: u64,
    #[n(8)]
    pub standby_shadow_node: Option<String>,
    #[n(9)]
    pub latest_disk_root: Option<Digest32>,
    #[n(10)]
    pub workspace_id: Option<String>,
    #[n(11)]
    pub persistent: bool,
    #[n(12)]
    pub unmodified: bool,
    #[n(13)]
    pub enable_gpu: bool,
    #[n(14)]
    pub vcpus: u32,
    #[n(15)]
    pub memory_bytes: u64,
    #[n(16)]
    pub active_vm_id_hex: Option<String>,
    #[cbor(n(17), with = "minicbor::bytes")]
    pub workspace_manifest_cbor: Vec<u8>,
    /// `None` while the VM is to run. A host that does not know this field takes the VM of a lost owner over and starts it.
    #[n(18)]
    pub phase: Option<SessionPhase>,
    /// Who decides which host has the VM. None from a host that does not know of them.
    #[n(19)]
    #[serde(default)]
    pub decided: Option<Decided>,
}

/// Deterministic Rendezvous (`HRW(wg_vip, epoch)`) selection over candidate hosts.
pub fn hrw_select_host(wg_vip: &str, epoch: u64, candidates: &[(HostId, String)]) -> Option<(HostId, String)> {
    let mut best: Option<(u64, HostId, String)> = None;
    for (hid, name) in candidates {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"fabric/vm_hrw/v1");
        hasher.update(wg_vip.as_bytes());
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&hid.0);
        let dig = hasher.finalize();
        let score = u64::from_le_bytes(dig.as_bytes()[0..8].try_into().unwrap_or([0; 8]));
        match best {
            None => best = Some((score, *hid, name.clone())),
            Some((bs, bh, _)) if score > bs || (score == bs && *hid < bh) => {
                best = Some((score, *hid, name.clone()));
            }
            _ => {}
        }
    }
    best.map(|(_, hid, name)| (hid, name))
}

/// Elect the deterministic `standby_shadow` peer (same arch, distinct from `owner_host_id`).
pub fn elect_standby_shadow(
    wg_vip: &str,
    epoch: u64,
    owner_host_id: HostId,
    candidates: &[(HostId, String, String)], // (host_id, node_name, arch)
    required_arch: &str,
) -> Option<String> {
    let eligible: Vec<(HostId, String)> = candidates
        .iter()
        .filter(|(hid, _, arch)| *hid != owner_host_id && arch == required_arch)
        .map(|(hid, name, _)| (*hid, name.clone()))
        .collect();
    hrw_select_host(wg_vip, epoch, &eligible).map(|(_, name)| name)
}

/// Decide whether `local_host_id` is the single deterministic failover winner for an expired lease.
pub fn should_take_over_expired_lease(
    lease: &ClusterVmLease,
    local_host_id: HostId,
    local_name: &str,
    local_arch: &str,
    surviving_peers: &[(HostId, String, String)], // healthy peers excluding dead owner
    elapsed_since_seen_ms: u64,
) -> bool {
    if !lease.persistent || lease.owner_host_id == local_host_id || local_arch != lease.owner_arch {
        return false;
    }
    if elapsed_since_seen_ms < lease.lease_ttl_ms {
        return false;
    }
    let mut eligible = vec![(local_host_id, local_name.to_string())];
    for (hid, name, arch) in surviving_peers {
        if *hid != lease.owner_host_id && *hid != local_host_id && *arch == lease.owner_arch {
            eligible.push((*hid, name.clone()));
        }
    }
    let next_epoch = lease.epoch.saturating_add(1);
    hrw_select_host(&lease.wg_vip, next_epoch, &eligible)
        .is_some_and(|(winner_id, _)| winner_id == local_host_id)
}

impl ClusterVmLease {
    /// The lease after its owner stopped the VM for good. Its epoch replaces the lease on every host, and no host takes it over.
    #[must_use]
    pub fn revoked(self) -> Self {
        Self {
            epoch: self.epoch.saturating_add(1),
            fencing_token: 1,
            persistent: false,
            active_vm_id_hex: None,
            standby_shadow_node: None,
            phase: None,
            ..self
        }
    }

    /// The lease while its owner keeps the VM still and may not answer. It has run out, so another host takes it over as soon as the owner is gone.
    #[must_use]
    pub fn freed(self) -> Self {
        Self {
            fencing_token: self.fencing_token.saturating_add(1),
            lease_ttl_ms: 0,
            active_vm_id_hex: None,
            ..self
        }
    }

    /// The lease with which its owner says that the VM `vm_id_hex` goes on. It replaces that of [`Self::freed`], but not that of a host which took the VM over.
    #[must_use]
    pub fn claimed(self, vm_id_hex: String) -> Self {
        Self {
            fencing_token: self.fencing_token.saturating_add(1),
            lease_ttl_ms: DEFAULT_VM_LEASE_TTL_MS,
            active_vm_id_hex: Some(vm_id_hex),
            ..self
        }
    }

    /// Whether every host that has both keeps this one.
    pub fn replaces(&self, other: &Self) -> bool {
        (self.epoch, self.fencing_token) > (other.epoch, other.fencing_token)
    }

    pub fn is_revoked(&self) -> bool {
        !self.persistent && self.active_vm_id_hex.is_none()
    }
}

/// Startup anti-split-brain check: returns `true` if an active remote lease already owns `vm_name`
/// on a different host with `epoch >= local_epoch`.
pub fn remote_lease_blocks_local_boot(
    local_host_id: HostId,
    local_epoch: u64,
    remote_lease: &ClusterVmLease,
) -> bool {
    !remote_lease.is_revoked()
        && remote_lease.owner_host_id != local_host_id
        && remote_lease.epoch >= local_epoch
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> HostId {
        HostId([b; 32])
    }

    fn sample_lease(owner: HostId) -> ClusterVmLease {
        ClusterVmLease {
            vm_name: "default".into(),
            wg_vip: "fd00::42".into(),
            owner_host_id: owner,
            owner_node: "node-a".into(),
            owner_arch: "aarch64".into(),
            epoch: 3,
            fencing_token: 7,
            lease_ttl_ms: 10_000,
            standby_shadow_node: None,
            latest_disk_root: None,
            workspace_id: Some("fleet-default".into()),
            persistent: true,
            unmodified: false,
            enable_gpu: false,
            vcpus: 2,
            memory_bytes: 1_073_741_824,
            active_vm_id_hex: None,
            workspace_manifest_cbor: Vec::new(),
            phase: None,
            decided: None,
        }
    }

    #[test]
    fn failover_elects_exactly_one_surviving_same_arch_peer_after_t_max() {
        let dead = h(1);
        let p2 = h(2);
        let p3 = h(3);
        let x86 = h(4);
        let lease = sample_lease(dead);

        // Before T_max nobody takes over.
        assert!(!should_take_over_expired_lease(
            &lease,
            p2,
            "node-b",
            "aarch64",
            &[(p3, "node-c".into(), "aarch64".into())],
            9_999,
        ));
        // Wrong arch never takes over.
        assert!(!should_take_over_expired_lease(
            &lease,
            x86,
            "node-x",
            "x86_64",
            &[(p2, "node-b".into(), "aarch64".into())],
            15_000,
        ));
        // Exactly one of p2 / p3 wins after T_max.
        let b_wins = should_take_over_expired_lease(
            &lease,
            p2,
            "node-b",
            "aarch64",
            &[(p3, "node-c".into(), "aarch64".into())],
            12_000,
        );
        let c_wins = should_take_over_expired_lease(
            &lease,
            p3,
            "node-c",
            "aarch64",
            &[(p2, "node-b".into(), "aarch64".into())],
            12_000,
        );
        assert_ne!(b_wins, c_wins);
    }

    #[test]
    fn a_free_lease_goes_to_another_host_at_once_or_back_to_its_owner() {
        let lease = sample_lease(h(1));
        let takes = |lease: &ClusterVmLease| should_take_over_expired_lease(lease, h(2), "b", &lease.owner_arch, &[], 0);
        assert!(!takes(&lease));

        let freed = lease.clone().freed();
        assert!(freed.replaces(&lease) && !freed.is_revoked());
        assert!(takes(&freed));

        let claimed = freed.clone().claimed("00".into());
        assert!(claimed.replaces(&freed) && !takes(&claimed));
        assert_eq!(claimed.lease_ttl_ms, DEFAULT_VM_LEASE_TTL_MS);
        let taken = ClusterVmLease { owner_host_id: h(2), epoch: freed.epoch + 1, fencing_token: 1, ..freed };
        assert!(taken.replaces(&claimed));
    }

    #[test]
    fn startup_anti_split_brain_guard() {
        let lease = sample_lease(h(2));
        assert!(remote_lease_blocks_local_boot(h(1), 3, &lease));
        assert!(!remote_lease_blocks_local_boot(h(1), 4, &lease));
        assert!(!remote_lease_blocks_local_boot(h(2), 3, &lease));
    }
}
