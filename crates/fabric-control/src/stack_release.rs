//! Tier A runtime-neutral `StackRelease` rollout leases (`HRW(stack_id, membership_epoch)`),
//! `release_epoch` fences, `volume_rollback` semantics, and `fabric stack fork` secret stripping.
//!
//! Strictly free of OCI types, `VmmDriver`, and `std::time::Instant`.

use std::collections::BTreeMap;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{SecretHandlingPolicy, StackReleaseSpec, VolumeRollbackPolicy};
use fabric_traits::{FabricError, FabricResult};

/// The longest rollout lease. Another host may take a rollout over once its lease has run out.
const ROLLOUT_LEASE_MS: u64 = 15_000;

/// Where the rollout of a release has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutStatus {
    /// Admitted, while the release before it is still the active one.
    Upgrading,
    Active,
    /// Given up before cutover. The release before it stays the active one.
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
    /// Admit the rollout of `spec` and lease it to its `HRW(stack_id, membership_epoch)` owner until `local_epoch_e_expiry_ms` at the latest. End it with [`Self::commit_upgrade`] or [`Self::abort_upgrade`].
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] if `release_epoch` is not above that of the last rollout, or if that one still runs under its lease.
    pub fn begin_upgrade(
        &mut self,
        spec: &StackReleaseSpec,
        candidates: &[HostId],
        now_boot: BootTime,
        local_epoch_e_expiry_ms: u64,
    ) -> FabricResult<StackRolloutRecord> {
        let topo_order = spec.validate_acyclic()?;
        let hrw_owner = spec
            .hrw_owner(candidates)
            .ok_or_else(|| FabricError::Denied("no HRW owner candidates for StackRelease".into()))?;

        if let Some(prev) = self.rollouts.get(&spec.stack_id) {
            if spec.release_epoch <= prev.release_epoch {
                return Err(FabricError::InvalidState(format!(
                    "stale release_epoch {} <= {} of stack '{}'",
                    spec.release_epoch, prev.release_epoch, spec.stack_id
                )));
            }
            if prev.status == RolloutStatus::Upgrading
                && !prev.lease_expires_at_boot.is_expired_at(now_boot)
            {
                return Err(FabricError::InvalidState(format!(
                    "a rollout of stack '{}' is under way",
                    spec.stack_id
                )));
            }
        }

        let capped_ms = now_boot
            .as_millis()
            .saturating_add(ROLLOUT_LEASE_MS)
            .min(local_epoch_e_expiry_ms);
        let rec = StackRolloutRecord {
            stack_id: spec.stack_id.clone(),
            release_epoch: spec.release_epoch,
            membership_epoch: spec.membership_epoch,
            hrw_owner,
            topo_order,
            status: RolloutStatus::Upgrading,
            lease_expires_at_boot: BootTime::from_millis(capped_ms),
            rolled_back_volumes: Vec::new(),
            retained_volumes: Vec::new(),
        };
        self.rollouts.insert(spec.stack_id.clone(), rec.clone());
        Ok(rec)
    }

    /// Make the release that is being rolled out the active one.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] if `release_epoch` is not what is being rolled out, which it no longer is after another host took the rollout over.
    pub fn commit_upgrade(
        &mut self,
        stack_id: &str,
        release_epoch: u64,
    ) -> FabricResult<StackRolloutRecord> {
        let rec = self.under_way(stack_id, release_epoch)?;
        rec.status = RolloutStatus::Active;
        Ok(rec.clone())
    }

    /// Give up the rollout of `spec`, and say which volumes go back with it and which stay as they are.
    ///
    /// # Errors
    ///
    /// As for [`Self::commit_upgrade`].
    pub fn abort_upgrade(&mut self, spec: &StackReleaseSpec) -> FabricResult<StackRolloutRecord> {
        let rec = self.under_way(&spec.stack_id, spec.release_epoch)?;
        rec.status = RolloutStatus::RolledBack;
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
        Ok(rec.clone())
    }

    fn under_way(
        &mut self,
        stack_id: &str,
        release_epoch: u64,
    ) -> FabricResult<&mut StackRolloutRecord> {
        self.rollouts
            .get_mut(stack_id)
            .filter(|rec| {
                rec.status == RolloutStatus::Upgrading && rec.release_epoch == release_epoch
            })
            .ok_or_else(|| {
                FabricError::InvalidState(format!(
                    "release_epoch {release_epoch} of stack '{stack_id}' is not being rolled out"
                ))
            })
    }

    /// Take `spec` as the active release, as a control plane does that learns of it from what it stored.
    pub(crate) fn restore(&mut self, spec: &StackReleaseSpec, owner: HostId) -> FabricResult<()> {
        let rec = StackRolloutRecord {
            stack_id: spec.stack_id.clone(),
            release_epoch: spec.release_epoch,
            membership_epoch: spec.membership_epoch,
            hrw_owner: owner,
            topo_order: spec.validate_acyclic()?,
            status: RolloutStatus::Active,
            lease_expires_at_boot: BootTime::from_millis(0),
            rolled_back_volumes: Vec::new(),
            retained_volumes: Vec::new(),
        };
        self.rollouts.insert(spec.stack_id.clone(), rec);
        Ok(())
    }

    pub(crate) fn forget(&mut self, stack_id: &str) {
        self.rollouts.remove(stack_id);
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
        let at = BootTime::from_millis;
        let s1 = base_stack(1);
        let r1 = ctrl.begin_upgrade(&s1, &candidates, at(1_000), 10_000).unwrap();
        assert_eq!(r1.status, RolloutStatus::Upgrading);
        assert_eq!(r1.lease_expires_at_boot, at(10_000));
        assert_eq!(r1.topo_order, vec!["pg".to_string(), "web".to_string()]);
        assert_eq!(ctrl.commit_upgrade("shop-prod", 1).unwrap().status, RolloutStatus::Active);
        assert!(ctrl.commit_upgrade("shop-prod", 1).is_err());

        // An epoch is used once.
        assert!(ctrl.begin_upgrade(&s1, &candidates, at(2_000), 20_000).is_err());

        // A release that is given up takes `web` back and leaves `pg` as it is.
        let s2 = base_stack(2);
        ctrl.begin_upgrade(&s2, &candidates, at(2_000), 20_000).unwrap();
        let r2 = ctrl.abort_upgrade(&s2).unwrap();
        assert_eq!(r2.status, RolloutStatus::RolledBack);
        assert_eq!(r2.rolled_back_volumes, vec!["web".to_string()]);
        assert_eq!(r2.retained_volumes, vec!["pg".to_string()]);
        assert!(ctrl.commit_upgrade("shop-prod", 2).is_err());

        // Another host takes a rollout over when its lease has run out, and the first can no longer commit it.
        ctrl.begin_upgrade(&base_stack(3), &candidates, at(3_000), 5_000).unwrap();
        assert!(ctrl.begin_upgrade(&base_stack(4), &candidates, at(4_000), 9_000).is_err());
        ctrl.begin_upgrade(&base_stack(4), &candidates, at(5_000), 9_000).unwrap();
        assert!(ctrl.commit_upgrade("shop-prod", 3).is_err());
        ctrl.commit_upgrade("shop-prod", 4).unwrap();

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
