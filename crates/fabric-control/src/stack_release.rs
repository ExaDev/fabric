//! Tier A runtime-neutral `StackRelease` rollout leases (`HRW(stack_id, membership_epoch)`),
//! `release_epoch` fences, `volume_rollback` semantics, and `fabric stack fork` secret stripping.
//!
//! Strictly free of OCI types, `VmmDriver`, and `std::time::Instant`.

use std::collections::BTreeMap;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{SecretHandlingPolicy, StackReleaseSpec, VolumeRollbackPolicy};
use fabric_traits::{FabricError, FabricResult};

/// Lifecycle state of an admitted `StackRelease` rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutStatus {
    Admitted,
    Upgrading,
    Active,
    FailedPreUpgrade,
    RolledBack,
}

/// Persisted Tier A rollout state tracked by `ControlQuorum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackRolloutRecord {
    pub stack_id: String,
    pub release_epoch: u64,
    pub membership_epoch: u64,
    pub hrw_owner: HostId,
    pub topo_order: Vec<String>,
    pub status: RolloutStatus,
    pub lease_expires_at_boot: BootTime,
    pub rolled_back_volumes: Vec<String>,
    pub retained_volumes: Vec<String>,
}

/// Tier A rollout & fork controller managing `StackReleaseSpec` state transitions.
#[derive(Debug, Default)]
pub struct StackRolloutController {
    rollouts: BTreeMap<String, StackRolloutRecord>,
}

impl StackRolloutController {
    /// Admit & execute a `StackRelease` upgrade behind an `HRW(stack_id, membership_epoch)`
    /// lease capped by `local_epoch_e_expiry_ms` and guarded by monotonic `release_epoch`.
    pub fn begin_upgrade(
        &mut self,
        spec: &StackReleaseSpec,
        candidates: &[HostId],
        now_boot: BootTime,
        local_epoch_e_expiry_ms: u64,
        pre_upgrade_ok: bool,
    ) -> FabricResult<StackRolloutRecord> {
        let topo_order = spec.validate_acyclic()?;
        let hrw_owner = spec
            .hrw_owner(candidates)
            .ok_or_else(|| FabricError::Denied("no HRW owner candidates for StackRelease".into()))?;

        if let Some(prev) = self.rollouts.get(&spec.stack_id) {
            if spec.release_epoch <= prev.release_epoch {
                return Err(FabricError::InvalidState(format!(
                    "stale release_epoch {} <= active {} for stack '{}'",
                    spec.release_epoch, prev.release_epoch, spec.stack_id
                )));
            }
            if prev.status == RolloutStatus::Upgrading {
                return Err(FabricError::InvalidState(format!(
                    "concurrent rollout already Upgrading for stack '{}'",
                    spec.stack_id
                )));
            }
        }

        let capped_ms = now_boot
            .as_millis()
            .saturating_add(15_000)
            .min(local_epoch_e_expiry_ms);
        let lease_expires_at_boot = BootTime::from_millis(capped_ms);

        let mut rec = StackRolloutRecord {
            stack_id: spec.stack_id.clone(),
            release_epoch: spec.release_epoch,
            membership_epoch: spec.membership_epoch,
            hrw_owner,
            topo_order,
            status: RolloutStatus::Upgrading,
            lease_expires_at_boot,
            rolled_back_volumes: Vec::new(),
            retained_volumes: Vec::new(),
        };

        if !pre_upgrade_ok {
            rec.status = RolloutStatus::FailedPreUpgrade;
            for node in &spec.nodes {
                match node.volume_rollback {
                    VolumeRollbackPolicy::RollbackWithStack
                    | VolumeRollbackPolicy::SnapshotBeforeCutover => {
                        rec.rolled_back_volumes.push(node.node_id.clone());
                    }
                    VolumeRollbackPolicy::RetainAcrossRollout => {
                        rec.retained_volumes.push(node.node_id.clone());
                    }
                }
            }
            rec.status = RolloutStatus::RolledBack;
        } else {
            rec.status = RolloutStatus::Active;
        }

        self.rollouts.insert(spec.stack_id.clone(), rec.clone());
        Ok(rec)
    }

    /// Fork a `StackReleaseSpec`, stripping `vault_secret_ref*` entries under
    /// `SecretHandlingPolicy::ForkStrip` and forcing `egress = blocked` and
    /// `loopback_scope = isolated` across every forked node.
    pub fn fork_stack_release(spec: &StackReleaseSpec, new_stack_id: &str) -> StackReleaseSpec {
        let mut forked = spec.cloned_with_fork_strip();
        forked.stack_id = new_stack_id.to_string();
        for node in &mut forked.nodes {
            if node.secret_policy == SecretHandlingPolicy::ForkStrip {
                node.extra
                    .retain(|k, _| !k.starts_with(StackReleaseSpec::VAULT_SECRET_REF_KEY_PREFIX));
            }
            node.extra.insert("egress".into(), b"blocked".to_vec());
            node.extra
                .insert("loopback_scope".into(), b"isolated".to_vec());
        }
        forked
    }

    pub fn query(&self, stack_id: &str) -> Option<&StackRolloutRecord> {
        self.rollouts.get(stack_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fabric_schema::lease::{StackEdgeSpec, StackNodeSpec};
    use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};

    fn host(b: u8) -> HostId {
        HostId([b; 32])
    }

    fn base_stack(release_epoch: u64) -> StackReleaseSpec {
        let mut db_extra = BTreeMap::new();
        db_extra.insert("vault_secret_ref.db_pass".into(), b"secret://prod/db".to_vec());
        let mut art_extra = BTreeMap::new();
        art_extra.insert("vault_secret_ref.signing".into(), b"secret://prod/key".to_vec());
        let art = ArtifactRoot {
            root_hash: [0x11; 32],
            media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
            size_bytes: 512,
            manifest_cbor: vec![0xA0],
            boot_payload: None,
            extra: art_extra,
        };
        StackReleaseSpec {
            stack_id: "shop-prod".into(),
            release_epoch,
            membership_epoch: 4,
            nodes: vec![
                StackNodeSpec {
                    node_id: "pg".into(),
                    runtime_id: RuntimeId::new("core.kvm").unwrap(),
                    artifact_root: art.clone(),
                    replicas: 1,
                    volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: db_extra,
                },
                StackNodeSpec {
                    node_id: "web".into(),
                    runtime_id: RuntimeId::new("ext.custom/edge").unwrap(),
                    artifact_root: art,
                    replicas: 2,
                    volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: BTreeMap::new(),
                },
            ],
            edges: vec![StackEdgeSpec {
                from_node: "pg".into(),
                to_node: "web".into(),
                ready_condition: "pg_isready".into(),
            }],
        }
    }

    #[test]
    fn rollout_hrw_monotonic_fence_rollback_and_fork_strip() {
        let mut ctrl = StackRolloutController::default();
        let candidates = [host(1), host(2), host(3)];
        let s1 = base_stack(1);
        let r1 = ctrl
            .begin_upgrade(&s1, &candidates, BootTime::from_millis(1_000), 10_000, true)
            .unwrap();
        assert_eq!(r1.status, RolloutStatus::Active);
        assert_eq!(r1.lease_expires_at_boot, BootTime::from_millis(10_000));
        assert_eq!(r1.topo_order, vec!["pg".to_string(), "web".to_string()]);

        // Stale epoch rejected cleanly!
        assert!(ctrl
            .begin_upgrade(&s1, &candidates, BootTime::from_millis(2_000), 20_000, true)
            .is_err());

        // Pre-upgrade failure rolls back `web` while retaining `pg`!
        let s2 = base_stack(2);
        let r2 = ctrl
            .begin_upgrade(&s2, &candidates, BootTime::from_millis(2_000), 20_000, false)
            .unwrap();
        assert_eq!(r2.status, RolloutStatus::RolledBack);
        assert_eq!(r2.rolled_back_volumes, vec!["web".to_string()]);
        assert_eq!(r2.retained_volumes, vec!["pg".to_string()]);

        // Fork strips `vault_secret_ref*` and enforces `egress = blocked` + `loopback_scope = isolated`!
        let forked = StackRolloutController::fork_stack_release(&s2, "shop-staging");
        assert_eq!(forked.stack_id, "shop-staging");
        for node in &forked.nodes {
            assert!(!node.extra.keys().any(|k| k.starts_with("vault_secret_ref")));
            assert!(
                !node
                    .artifact_root
                    .extra
                    .keys()
                    .any(|k| k.starts_with("vault_secret_ref"))
            );
            assert_eq!(node.extra.get("egress").map(Vec::as_slice), Some(b"blocked".as_slice()));
            assert_eq!(
                node.extra.get("loopback_scope").map(Vec::as_slice),
                Some(b"isolated".as_slice())
            );
        }
    }
}
