//! Which principal owns each enrolled machine (Architecture Section 6.6).

use std::collections::BTreeMap;

use fabric_schema::identity::{HostId, MachineOwnership, PrincipalId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

/// The owners bound to host keys at Day-0 enrolment, at most one for each host.
///
/// A host that was enrolled without an owner is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MachineOwnershipRegistry {
    owners: BTreeMap<HostId, MachineOwnership>,
}

/// Stored form of a [`MachineOwnershipRegistry`]: a CBOR map with integer keys, additive as for [`MachineOwnership`].
#[derive(Encode, Decode)]
#[cbor(map)]
struct StoredRegistry {
    #[n(1)]
    owners: Vec<MachineOwnership>,
}

impl MachineOwnershipRegistry {
    /// Bind `owner` to `host_id` as its Day-0 owner.
    ///
    /// Binding the recorded owner again changes nothing. Fails with `Denied` when the host has another owner, because only that owner can transfer it, and with `Schema` when `owner` is not a valid principal. The registry is unchanged after a failure.
    pub fn bind_at_enrolment(&mut self, host_id: HostId, owner: PrincipalId) -> FabricResult<()> {
        owner.validate()?;
        match self.owners.get(&host_id) {
            Some(recorded) if recorded.owner_principal == owner => Ok(()),
            Some(recorded) => Err(FabricError::Denied(format!(
                "the host is already owned by '{}', and an enrolment cannot change the owner to '{}'",
                recorded.owner_principal.0, owner.0
            ))),
            None => {
                self.owners.insert(
                    host_id,
                    MachineOwnership {
                        host_id,
                        owner_principal: owner,
                        ownership_epoch: MachineOwnership::DAY0_EPOCH,
                    },
                );
                Ok(())
            }
        }
    }

    /// Every bound owner, in host order.
    pub fn owners(&self) -> impl Iterator<Item = &MachineOwnership> {
        self.owners.values()
    }

    pub fn to_cbor(&self) -> FabricResult<Vec<u8>> {
        let stored = StoredRegistry { owners: self.owners.values().cloned().collect() };
        minicbor::to_vec(&stored)
            .map_err(|e| FabricError::InvalidState(format!("encode machine owners: {e}")))
    }

    /// Read what [`Self::to_cbor`] wrote. Fails when a record names an invalid principal or an epoch before Day 0, or when a host is in more than one.
    pub fn from_cbor(bytes: &[u8]) -> FabricResult<Self> {
        let invalid = |e: String| FabricError::InvalidState(format!("machine owners: {e}"));
        let stored: StoredRegistry =
            minicbor::decode(bytes).map_err(|e| invalid(format!("decode: {e}")))?;
        let mut owners = BTreeMap::new();
        for record in stored.owners {
            record.owner_principal.validate()?;
            if record.ownership_epoch < MachineOwnership::DAY0_EPOCH {
                return Err(invalid(format!("ownership epoch {} is before Day 0", record.ownership_epoch)));
            }
            if owners.insert(record.host_id, record).is_some() {
                return Err(invalid("a host has more than one record".into()));
            }
        }
        Ok(Self { owners })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: HostId = HostId([1; 32]);
    const OTHER: HostId = HostId([2; 32]);

    fn principal(name: &str) -> PrincipalId {
        PrincipalId(name.into())
    }

    fn ownership(host_id: HostId, owner: &str, ownership_epoch: u64) -> MachineOwnership {
        MachineOwnership { host_id, owner_principal: principal(owner), ownership_epoch }
    }

    fn stored(owners: Vec<MachineOwnership>) -> Vec<u8> {
        minicbor::to_vec(StoredRegistry { owners }).unwrap()
    }

    #[test]
    fn an_enrolment_binds_the_owner_of_epoch_one_and_never_changes_it() {
        let mut registry = MachineOwnershipRegistry::default();
        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        registry.bind_at_enrolment(OTHER, principal("bob")).unwrap();
        let bound = registry.clone();
        let records: Vec<_> = bound.owners().cloned().collect();
        assert_eq!(records, [ownership(HOST, "alice", 1), ownership(OTHER, "bob", 1)]);

        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        assert!(matches!(
            registry.bind_at_enrolment(HOST, principal("bob")),
            Err(FabricError::Denied(message)) if message.contains("already owned by 'alice'")
        ));
        assert!(matches!(
            registry.bind_at_enrolment(HostId([3; 32]), principal("Alice")),
            Err(FabricError::Schema(_))
        ));
        assert_eq!(registry, bound);
    }

    #[test]
    fn the_stored_owners_read_back_as_written() {
        let mut registry = MachineOwnershipRegistry::default();
        registry.bind_at_enrolment(HOST, principal("alice")).unwrap();
        registry.bind_at_enrolment(OTHER, principal("alice")).unwrap();
        let read = MachineOwnershipRegistry::from_cbor(&registry.to_cbor().unwrap()).unwrap();
        assert_eq!(read, registry);
    }

    #[test]
    fn stored_owners_that_no_enrolment_wrote_are_refused() {
        let valid = stored(vec![ownership(HOST, "alice", 2)]);
        MachineOwnershipRegistry::from_cbor(&valid).unwrap();

        for (bytes, case) in [
            (Vec::new(), "an empty file"),
            (valid[..valid.len() - 1].to_vec(), "a truncated file"),
            (stored(vec![ownership(HOST, "", 1)]), "an empty owner"),
            (stored(vec![ownership(HOST, "alice", 0)]), "epoch zero"),
            (stored(vec![ownership(HOST, "alice", 1), ownership(HOST, "bob", 1)]), "two owners of one host"),
        ] {
            assert!(MachineOwnershipRegistry::from_cbor(&bytes).is_err(), "{case} is accepted");
        }
    }
}
