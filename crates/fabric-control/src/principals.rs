//! Which keys sign for each principal (Architecture Section 6.6).

use std::collections::{BTreeMap, BTreeSet};

use fabric_schema::identity::{HostId, PrincipalId};
use fabric_schema::ownership::{PrincipalAuthority, PrincipalKeyset};
use fabric_traits::{FabricError, FabricResult};

/// The keyset of every principal that the control quorum has recorded.
///
/// A device key belongs to at most one principal, so a signature names one signer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalDirectory {
    keysets: BTreeMap<PrincipalId, PrincipalKeyset>,
}

impl PrincipalDirectory {
    pub fn keyset(&self, principal: &PrincipalId) -> Option<&PrincipalKeyset> {
        self.keysets.get(principal)
    }

    /// Every recorded keyset, in the order of the principals.
    pub fn keysets(&self) -> impl Iterator<Item = &PrincipalKeyset> {
        self.keysets.values()
    }

    /// Whether signatures by all of `signers` amount to a signature of `principal`. A principal without a keyset has signed nothing.
    pub fn authorises(&self, principal: &PrincipalId, signers: &BTreeSet<HostId>) -> bool {
        self.keysets.get(principal).is_some_and(|keyset| match &keyset.authority {
            PrincipalAuthority::User { device_keys } => {
                device_keys.iter().any(|key| signers.contains(key))
            }
        })
    }

    /// Record the first keyset of a principal.
    ///
    /// Recording the same keyset again changes nothing. Fails with `Denied` when the principal has another keyset, because only its present keys can replace them, or when another principal has one of the keys. The directory is unchanged after a failure.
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
        self.insert(keyset)
    }

    /// Insert a keyset of any epoch for a principal that has none.
    pub(crate) fn insert(&mut self, keyset: PrincipalKeyset) -> FabricResult<()> {
        keyset.validate()?;
        let PrincipalAuthority::User { device_keys } = &keyset.authority;
        if let Some(holder) = self.keysets.values().find(|recorded| {
            let PrincipalAuthority::User { device_keys: held } = &recorded.authority;
            recorded.principal == keyset.principal || held.iter().any(|key| device_keys.contains(key))
        }) {
            return Err(FabricError::Denied(format!(
                "the keyset of '{}' conflicts with the one of '{}'",
                keyset.principal.0, holder.principal.0
            )));
        }
        self.keysets.insert(keyset.principal.clone(), keyset);
        Ok(())
    }
}
