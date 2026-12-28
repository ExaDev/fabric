//! A fabric of machines with owners, and a scheduler that follows them.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_control::ControlQuorum;
use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_sched::admission::PlacementScope;
use fabric_sched::{
    FabricScheduler, HostCapacityProfile, ScheduledWorkload, StoragePoolHeadroom, StorageUse, SynchronicityClass,
    WorkloadPlacementRequest,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId, MachineOwnership, PoolPath, PrincipalId};
use fabric_schema::lease::Digest32;
use fabric_schema::ownership::{
    MachineBudget, MachineEnrolmentProof, MachineOwnershipCertificate, MachinePools, MachineRevocation,
    PrincipalAuthority, PrincipalKeyset, statement_digest,
};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};

/// CPU and memory of each machine, all of it free.
pub const MACHINE_CPU: u64 = 8_000;
pub const MACHINE_MEM: u64 = 8_000;

pub const START: BootTime = BootTime::from_millis(0);

const VOTER: u8 = 100;

/// A principal with one device.
#[derive(Clone, Copy)]
pub struct Owner {
    pub name: &'static str,
    device: u8,
}

pub const ALICE: Owner = Owner { name: "alice", device: 10 };
pub const BOB: Owner = Owner { name: "bob", device: 20 };

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn machine(seed: u8) -> HostId {
    HostId(key(seed).verifying_key().to_bytes())
}

pub fn principal(owner: Owner) -> PrincipalId {
    PrincipalId(owner.name.into())
}

/// The refusal in `outcome`, which has to be one.
pub fn refused<T: std::fmt::Debug>(outcome: FabricResult<T>) -> String {
    match outcome {
        Err(FabricError::Denied(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The records of the control quorum about machines.
pub struct Records {
    quorum: ControlQuorum,
    pub registry: MachineOwnershipRegistry,
    machines: Vec<u8>,
}

fn quorum(machines: &[u8]) -> ControlQuorum {
    let trusted: BTreeMap<_, _> = machines.iter().map(|seed| (machine(*seed), key(*seed).verifying_key())).collect();
    ControlQuorum::new(machine(VOTER), vec![machine(VOTER)], trusted)
}

/// The answer of the machine `prover` to `challenge`, for which `owner` asked.
pub fn proof_of(prover: u8, owner: Owner, challenge: [u8; 32]) -> CoseSign1Envelope {
    let proof = MachineEnrolmentProof { host_id: machine(prover), owner_principal: principal(owner), challenge };
    proof.sign(&key(prover)).unwrap()
}

impl Records {
    /// Records that know `machines` and both principals, and no owner yet.
    pub fn new(machines: &[u8]) -> Self {
        let mut records =
            Self { quorum: quorum(machines), registry: MachineOwnershipRegistry::default(), machines: machines.to_vec() };
        for owner in [ALICE, BOB] {
            let keyset = PrincipalKeyset {
                principal: principal(owner),
                keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
                authority: PrincipalAuthority::User { device_keys: vec![machine(owner.device)] },
            };
            records.quorum.register_principal(&mut records.registry, keyset).unwrap();
        }
        records
    }

    /// The same with every machine enrolled for Alice.
    pub fn owned_by_alice(machines: &[u8]) -> Self {
        let mut records = Self::new(machines);
        for seed in machines {
            records.enrol(*seed, ALICE).unwrap();
        }
        records
    }

    /// Write the registry and read it back into a quorum that has just started.
    pub fn restart(&mut self) {
        self.registry = MachineOwnershipRegistry::from_cbor(&self.registry.to_cbor().unwrap()).unwrap();
        self.quorum = quorum(&self.machines);
        self.quorum.load_revocations(&self.registry).unwrap();
    }

    /// Have the scheduler follow what is on the disk.
    pub fn publish(&mut self, scheduler: &mut FabricScheduler) {
        self.restart();
        scheduler.follow_owners(&self.registry);
    }

    pub fn challenge(&self, seed: u8) -> [u8; 32] {
        self.quorum.issue_enrolment_challenge(machine(seed)).unwrap()
    }

    /// Enrol the machine `seed` for `owner` with a proof that `prover` signs over `challenge`.
    pub fn enrol_with(&mut self, seed: u8, owner: Owner, prover: u8, challenge: [u8; 32]) -> FabricResult<MachineOwnership> {
        let proof = proof_of(prover, owner, challenge);
        self.enrol_after(seed, owner, &proof, &proof)
    }

    /// Enrol the machine `seed` with `proof` and a certificate that `owner` signs, which follows the proof `followed`.
    pub fn enrol_after(
        &mut self,
        seed: u8,
        owner: Owner,
        proof: &CoseSign1Envelope,
        followed: &CoseSign1Envelope,
    ) -> FabricResult<MachineOwnership> {
        let certificate = MachineOwnershipCertificate {
            host_id: machine(seed),
            owner_principal: principal(owner),
            ownership_epoch: MachineOwnership::DAY0_EPOCH,
            follows: statement_digest(&followed.payload),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        }
        .sign(&[&key(owner.device)])?;
        self.quorum.enrol_machine(&mut self.registry, proof, certificate)
    }

    pub fn enrol(&mut self, seed: u8, owner: Owner) -> FabricResult<MachineOwnership> {
        let challenge = self.challenge(seed);
        self.enrol_with(seed, owner, seed, challenge)
    }

    /// Digest of the present certificate, which every statement about the machine follows.
    pub fn present(&self, seed: u8) -> Digest32 {
        statement_digest(&self.registry.certificate(&machine(seed)).unwrap().payload)
    }

    /// Give the machine to `to` with a certificate that `signer` signs.
    pub fn transfer(&mut self, seed: u8, to: Owner, signer: Owner) -> FabricResult<MachineOwnership> {
        let present = self.registry.owners().find(|owned| owned.host_id == machine(seed)).unwrap();
        let certificate = MachineOwnershipCertificate {
            host_id: machine(seed),
            owner_principal: principal(to),
            ownership_epoch: present.ownership_epoch + 1,
            follows: self.present(seed),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        }
        .sign(&[&key(signer.device)])?;
        self.quorum.transfer_machine(&mut self.registry, certificate, &[], 0)
    }

    pub fn revoke(&mut self, seed: u8, signer: Owner) -> FabricResult<HostId> {
        let revocation = MachineRevocation {
            host_id: machine(seed),
            follows: self.present(seed),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        }
        .sign(&[&key(signer.device)])?;
        self.quorum.revoke_machine(&mut self.registry, revocation, &[], 0)
    }

    /// The next budget of the machine, signed by `signer`.
    pub fn set_budget(&mut self, seed: u8, signer: Owner, cpu_millis: Option<u64>, mem_bytes: Option<u64>) -> FabricResult<()> {
        let last = self.registry.budgets().find(|budget| budget.host_id == machine(seed));
        let budget = MachineBudget {
            host_id: machine(seed),
            follows: self.present(seed),
            revision: last.map_or(1, |last| last.revision + 1),
            cpu_millis,
            mem_bytes,
            owner_preempt: false,
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        }
        .sign(&[&key(signer.device)])?;
        self.quorum.set_machine_budget(&mut self.registry, budget, &[], 0)
    }

    /// Put the machine in exactly the groups `pools`, with the first such statement of `signer`.
    pub fn set_pools(&mut self, seed: u8, signer: Owner, pools: &[&str]) -> FabricResult<()> {
        let pools = MachinePools {
            host_id: machine(seed),
            follows: self.present(seed),
            revision: 1,
            pools: pools.iter().map(|path| PoolPath((*path).into())).collect(),
            signer_keyset_epoch: PrincipalKeyset::FIRST_EPOCH,
        }
        .sign(&[&key(signer.device)])?;
        self.quorum.set_machine_pools(&mut self.registry, pools, &[], 0)
    }
}

pub fn runtime() -> RuntimeId {
    RuntimeId::new(RuntimeId::CORE_VMM).unwrap()
}

/// What the machine `seed` says of itself.
pub fn profile(seed: u8) -> HostCapacityProfile {
    HostCapacityProfile {
        host_id: machine(seed),
        supported_runtimes: vec![runtime()],
        arch: "aarch64".into(),
        cpu_abi_profile: "armv8.2-a".into(),
        silicon: None,
        region: "region-a".into(),
        fault_domain: FaultDomainTuple {
            site: "site-a".into(),
            host: format!("machine-{seed}"),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        },
        cpu_total_millis: MACHINE_CPU,
        cpu_free_millis: MACHINE_CPU,
        mem_total_bytes: MACHINE_MEM,
        mem_free_bytes: MACHINE_MEM,
        storage_pools: vec![StoragePoolHeadroom::standard(1)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 0,
        peer_link_tiers: BTreeMap::new(),
    }
}

pub fn scheduler(machines: &[u8]) -> FabricScheduler {
    let mut scheduler = FabricScheduler::new();
    machines.iter().for_each(|seed| scheduler.upsert_host(profile(*seed)));
    scheduler
}

pub fn entity(id: u8) -> EntityId {
    EntityId([id; 32])
}

/// The workload `id` on the machine `seed`.
pub fn workload(id: u8, seed: u8, class: SynchronicityClass, cpu_millis: u64, mem_bytes: u64) -> ScheduledWorkload {
    ScheduledWorkload {
        entity_id: entity(id),
        tenant_id: "tenant".into(),
        host_id: machine(seed),
        runtime_id: runtime(),
        synchronicity: class,
        cpu_millis,
        mem_bytes,
    }
}

/// The machine that takes a batch workload of `cpu_millis`, if one does.
pub fn chosen(scheduler: &FabricScheduler, cpu_millis: u64, scope: &PlacementScope) -> Option<HostId> {
    let request = WorkloadPlacementRequest {
        entity_id: entity(200),
        tenant_id: "tenant".into(),
        runtime_id: runtime(),
        synchronicity: SynchronicityClass::ElasticBatch,
        required_arch: "aarch64".into(),
        required_abi: "armv8.2-a".into(),
        cpu_millis,
        mem_bytes: 1,
        storage_bytes: 0,
        storage_use: StorageUse::ColdChunks,
        residency_allow: vec![],
        anti_affinity_sites: vec![],
        preferred_peer: None,
        queued_since_boot: START,
    };
    match scheduler.choose_host(&request, scope, START) {
        Ok(decision) => Some(decision.host_id),
        Err(FabricError::Denied(_)) => None,
        Err(other) => panic!("unexpected failure: {other}"),
    }
}
