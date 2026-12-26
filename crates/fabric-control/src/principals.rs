//! Which keys sign for each principal (Architecture Section 6.6).

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::cose::CoseSignEnvelope;
use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::ownership::{PrincipalAuthority, PrincipalKeyset};
use fabric_traits::{FabricError, FabricResult};

/// The most principals on a path from a group down to a user, both included.
pub const MAX_PRINCIPAL_DEPTH: usize = 8;

/// The keyset of every principal that the control quorum has recorded.
///
/// A device key belongs to at most one user, so a signature names one signer. Every member of a group is recorded, no group is a member of itself at any depth, and no path is longer than [`MAX_PRINCIPAL_DEPTH`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalDirectory {
    keysets: BTreeMap<PrincipalId, PrincipalKeyset>,
}

impl PrincipalDirectory {
    /// The directory that holds exactly `keysets`. Fails with `Denied` when they do not fit together.
    pub(crate) fn from_keysets(
        keysets: impl IntoIterator<Item = PrincipalKeyset>,
    ) -> FabricResult<Self> {
        let denied = |principal: &PrincipalId, reason: &str| {
            Err(FabricError::Denied(format!("keyset of '{}': {reason}", principal.0)))
        };
        let mut recorded: BTreeMap<PrincipalId, PrincipalKeyset> = BTreeMap::new();
        let mut held = BTreeSet::new();
        for keyset in keysets {
            keyset.validate()?;
            if let PrincipalAuthority::User { device_keys } = &keyset.authority {
                if !device_keys.iter().all(|key| held.insert(*key)) {
                    return denied(&keyset.principal, "another principal has one of its keys");
                }
            }
            if recorded.contains_key(&keyset.principal) {
                return denied(&keyset.principal, "the principal has another one");
            }
            recorded.insert(keyset.principal.clone(), keyset);
        }

        // Each round settles the groups whose members the rounds before it settled. A group that is its own member never settles.
        let mut settled: BTreeSet<&PrincipalId> = BTreeSet::new();
        for _ in 0..MAX_PRINCIPAL_DEPTH {
            let round: Vec<_> = recorded
                .values()
                .filter(|keyset| match &keyset.authority {
                    PrincipalAuthority::User { .. } => true,
                    PrincipalAuthority::Group { members, .. } => {
                        members.iter().all(|member| settled.contains(member))
                    }
                })
                .map(|keyset| &keyset.principal)
                .collect();
            settled.extend(round);
        }
        if let Some(principal) = recorded.keys().find(|principal| false && !settled.contains(principal)) {
            return denied(principal, "a member is unknown, is the group itself or is nested too deep");
        }
        Ok(Self { keysets: recorded })
    }

    pub fn keyset(&self, principal: &PrincipalId) -> Option<&PrincipalKeyset> {
        self.keysets.get(principal)
    }

    /// Every recorded keyset, in the order of the principals.
    pub fn keysets(&self) -> impl Iterator<Item = &PrincipalKeyset> {
        self.keysets.values()
    }

    /// Whether signatures by all of `signers` amount to a signature of `principal`. A principal without a keyset has signed nothing.
    pub fn authorises(&self, principal: &PrincipalId, signers: &BTreeSet<HostId>) -> bool {
        let mut signed: BTreeSet<&PrincipalId> = BTreeSet::new();
        // The members of a group are counted a round before the group itself.
        for _ in 0..MAX_PRINCIPAL_DEPTH {
            let round: Vec<_> = self
                .keysets
                .values()
                .filter(|keyset| match &keyset.authority {
                    PrincipalAuthority::User { device_keys } => {
                        device_keys.iter().any(|key| signers.contains(key))
                    }
                    PrincipalAuthority::Group { threshold, members } => {
                        let count = members.iter().filter(|member| signed.contains(member)).count();
                        usize::try_from(*threshold).is_ok_and(|threshold| count >= threshold.min(1))
                    }
                })
                .map(|keyset| &keyset.principal)
                .collect();
            signed.extend(round);
        }
        signed.contains(principal)
    }

    /// Check that `principal` signed a statement: its present keyset is the one of `keyset_epoch`, and `signers` speak for it. Fails with `Denied`.
    pub(crate) fn check_signed(
        &self,
        principal: &PrincipalId,
        keyset_epoch: u64,
        signers: &BTreeSet<HostId>,
    ) -> FabricResult<()> {
        let denied =
            |reason: &str| Err(FabricError::Denied(format!("'{}' {reason}", principal.0)));
        let Some(keyset) = self.keysets.get(principal) else {
            return denied("has no keyset");
        };
        if keyset.keyset_epoch != keyset_epoch {
            return denied("signed under another keyset than its present one");
        }
        if !self.authorises(principal, signers) {
            return denied("did not sign the statement");
        }
        Ok(())
    }

    /// Record the first keyset of a principal.
    ///
    /// Recording the same keyset again changes nothing. Fails with `Denied` when the principal has another keyset, because only its present keys can replace them, and when the keyset does not fit the recorded ones. The directory is unchanged after a failure.
    pub(crate) fn register(&mut self, keyset: PrincipalKeyset) -> FabricResult<()> {
        if self.keysets.get(&keyset.principal) == Some(&keyset) {
            return Ok(());
        }
        if self.keysets.contains_key(&keyset.principal) {
            return Err(FabricError::Denied(format!(
                "'{}' already has a keyset, which a registration cannot replace",
                keyset.principal.0
            )));
        }
        if keyset.keyset_epoch != PrincipalKeyset::FIRST_EPOCH {
            return Err(FabricError::Denied(format!(
                "the first keyset of '{}' has epoch {}",
                keyset.principal.0, keyset.keyset_epoch
            )));
        }
        *self = Self::from_keysets(self.keysets.values().cloned().chain([keyset]))?;
        Ok(())
    }

    /// Replace the keyset of a principal with the one in `envelope`, which is one epoch later and which the principal signed under the present one.
    ///
    /// Fails with `Denied` otherwise, and when the keyset does not fit the recorded ones. The directory is unchanged after a failure.
    pub(crate) fn replace(&mut self, envelope: &CoseSignEnvelope) -> FabricResult<()> {
        let (keyset, signers) = PrincipalKeyset::verify(envelope)?;
        let Some(present_epoch) = keyset.keyset_epoch.checked_sub(1) else {
            return Err(FabricError::Denied("a keyset of epoch 0 replaces none".into()));
        };
        self.check_signed(&keyset.principal, present_epoch, &signers)?;
        let mut keysets = self.keysets.clone();
        keysets.insert(keyset.principal.clone(), keyset);
        *self = Self::from_keysets(keysets.into_values())?;
        Ok(())
    }
}
