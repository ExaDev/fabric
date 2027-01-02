//! The scheduler of this daemon. It lives as long as the daemon and records every microVM that takes room on this host, so that what the owner of the host allows limits all of them together.
//!
//! Each host decides on its own room, because only it knows all that runs there. A host that looks for one for a microVM goes by the [`GuestOffer`] of each peer and by what the owners of the peers stated to it, and the chosen peer decides again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fabric_control::machine_ownership::MachineOwnershipRegistry;
use fabric_sched::admission::{Demand, PlacementScope};
use fabric_sched::silicon_gate::MovingGuest;
use fabric_sched::{
    ArbiterClaim, FabricScheduler, GangPlacementSpec, GangReservation, HostCapacityProfile, ScheduledWorkload, StoragePoolHeadroom, StorageUse,
    SynchronicityClass, WorkloadPlacementRequest,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cpu_abi::GuestOrigin;
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId, derive_entity_id};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

use crate::daemon::{DaemonVmInfo, FabricDaemon, PeerEntry, PeerMeta, PersistentVmRecord};
use crate::offload::is_warm_vm;
use crate::usage_receipts::BootArtefact;

/// The tenant of every microVM of the fleet.
const TENANT: &str = "fleet-vm";

/// The site of every host of the fleet, whose gangs and device slots one host at a time arbitrates.
pub(crate) const SITE: &str = "fleet";

/// The instruction set of every host in a request for any.
const ANY_ARCH: &str = "any";

/// What a host still takes, as it tells its peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct GuestOffer {
    /// The host takes no guest: its owner has taken it back, or its key is revoked.
    #[n(0)]
    pub closed: bool,
    /// What its microVMs take, in thousandths of a processor.
    #[n(1)]
    pub cpu_used_millis: u64,
    #[n(2)]
    pub mem_used_bytes: u64,
    /// What the budget of the owner leaves. Without a budget it is the whole host, whose processors and memory microVMs share.
    #[n(3)]
    pub cpu_room_millis: u64,
    #[n(4)]
    pub mem_room_bytes: u64,
}

/// What a microVM of this size asks of a host.
pub(crate) fn demand(vcpus: u32, memory_bytes: u64) -> Demand {
    Demand { cpu_millis: u64::from(vcpus) * 1_000, mem_bytes: memory_bytes }
}

/// The larger of two sizes in each dimension.
pub(crate) fn larger(a: Demand, b: Demand) -> Demand {
    Demand { cpu_millis: a.cpu_millis.max(b.cpu_millis), mem_bytes: a.mem_bytes.max(b.mem_bytes) }
}

/// The processors that fit whole in `room`.
pub(crate) fn whole_vcpus(room: Demand) -> u32 {
    u32::try_from(room.cpu_millis / 1_000).unwrap_or(u32::MAX)
}

/// Stands for a microVM that is not recorded, only asked about.
const ASKED: EntityId = EntityId([0; 32]);

/// What [`HostScheduler::choose`] looks for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wanted<'a> {
    /// The instruction set, or `None` for any.
    pub(crate) arch: Option<&'a str>,
    pub(crate) gpu: bool,
    pub(crate) demand: Demand,
    /// The guest that goes on running there, or `None` for one that boots.
    pub(crate) moving: Option<&'a MovingGuest>,
}

/// The scope of a guest of the fleet, which uses no grant.
fn scope(moving: Option<&MovingGuest>) -> PlacementScope {
    PlacementScope { moving: moving.cloned(), ..PlacementScope::default() }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HostScheduler(Arc<Mutex<State>>);

#[derive(Debug, Default)]
struct State {
    sched: FabricScheduler,
    /// Rooms given so far, which makes the id of the next one.
    given: u64,
}

impl State {
    /// The id of the next room on `host_id`.
    fn next_entity(&self, host_id: HostId) -> FabricResult<EntityId> {
        derive_entity_id(&host_id.0, &self.given.to_le_bytes())
            .map_err(|error| FabricError::InvalidState(format!("id of a workload: {error}")))
    }

    /// Take over what the peer says of itself. All that runs there counts as one workload.
    fn hear(&mut self, peer: &PeerMeta, any_arch: bool) -> FabricResult<()> {
        let entity_id = EntityId(peer.host_id.0);
        self.sched.finish(entity_id);
        let mut profile = profile(peer, any_arch);
        if let Some(offer) = &peer.guests {
            profile.cpu_free_millis = profile.cpu_free_millis.min(offer.cpu_room_millis);
            profile.mem_free_bytes = profile.mem_free_bytes.min(offer.mem_room_bytes);
            let load = Demand { cpu_millis: offer.cpu_used_millis, mem_bytes: offer.mem_used_bytes };
            self.sched.record_active(workload(entity_id, peer.host_id, INTERACTIVE, load)?);
        }
        self.sched.upsert_host(profile);
        Ok(())
    }
}

/// The class of a microVM that somebody asked for.
const INTERACTIVE: SynchronicityClass = SynchronicityClass::RealTimeInteractive;

pub(crate) fn runtime(name: &str) -> FabricResult<RuntimeId> {
    RuntimeId::new(name).map_err(|error| FabricError::InvalidState(error.to_string()))
}

/// The limits on a host are the same for every runtime, so any one stands for that of the workload.
fn workload(
    entity_id: EntityId,
    host_id: HostId,
    class: SynchronicityClass,
    demand: Demand,
) -> FabricResult<ScheduledWorkload> {
    Ok(ScheduledWorkload {
        entity_id,
        tenant_id: TENANT.into(),
        host_id,
        runtime_id: runtime(RuntimeId::CORE_KVM)?,
        synchronicity: class,
        cpu_millis: demand.cpu_millis,
        mem_bytes: demand.mem_bytes,
    })
}

/// What the host with `meta` has, all of it free, because the scheduler counts what is recorded there. With `any_arch` its instruction set matches [`ANY_ARCH`].
fn profile(meta: &PeerMeta, any_arch: bool) -> HostCapacityProfile {
    let mut supported_runtimes = Vec::new();
    if let Some(rts) = &meta.runtimes {
        for r in rts {
            if let Ok(id) = RuntimeId::new(r) {
                supported_runtimes.push(id);
            }
        }
    }
    if supported_runtimes.is_empty() {
        let defaults: &[&str] = if meta.os == "macos" {
            if meta.arch == "aarch64" {
                &["core.vmm", "core.vz"]
            } else {
                &["core.vz"]
            }
        } else if meta.arch == "aarch64" {
            &["core.vmm", "core.kvm"]
        } else {
            &["core.kvm"]
        };
        for r in defaults {
            if let Ok(id) = RuntimeId::new(*r) {
                supported_runtimes.push(id);
            }
        }
    }
    let cpu_total_millis = u64::from(meta.cpu_cores.unwrap_or(2).max(1)) * 1_000;
    let mem = meta.mem_total_bytes.unwrap_or(8 << 30).max(512 << 20);
    let arch = if any_arch {
        ANY_ARCH.to_string()
    } else {
        meta.arch.clone()
    };
    HostCapacityProfile {
        host_id: meta.host_id,
        supported_runtimes,
        arch: arch.clone(),
        cpu_abi_profile: arch,
        silicon: meta.core_vmm.as_ref().and_then(|vmm| vmm.host_cpu.as_ref()).map(|cpu| cpu.silicon.clone()),
        region: "fleet".to_string(),
        fault_domain: FaultDomainTuple {
            site: SITE.to_string(),
            host: meta.node_name.clone(),
            rack_or_switch: None,
            shared_domain_id: None,
            asn: None,
        },
        cpu_total_millis,
        cpu_free_millis: cpu_total_millis,
        mem_total_bytes: mem,
        mem_free_bytes: mem,
        storage_pools: vec![StoragePoolHeadroom::standard(100 << 30)],
        // The microVMs of a host share its processors, so all of them together may have more than there are.
        tier_ceiling_pct: 0,
        net_credit_balance: 0,
        max_debit: 1_000,
        peer_link_tiers: BTreeMap::new(),
    }
}

/// Room on this host that a microVM holds until this value is dropped.
#[derive(Debug)]
pub(crate) struct GuestRoom {
    scheduler: HostScheduler,
    entity_id: EntityId,
}

impl GuestRoom {
    /// Hold as much as a microVM of the new size needs. Fails with `Denied`, and holds what it held, when that is more than there is.
    pub(crate) fn resize(&self, size: Demand) -> FabricResult<()> {
        self.scheduler.state().sched.resize(self.entity_id, size.cpu_millis, size.mem_bytes, BootTime::now())
    }

    pub(crate) const fn entity_id(&self) -> EntityId {
        self.entity_id
    }
}

impl Drop for GuestRoom {
    fn drop(&mut self) {
        self.scheduler.state().sched.finish(self.entity_id);
    }
}

impl HostScheduler {
    pub(crate) fn new(owners: &MachineOwnershipRegistry) -> Self {
        let scheduler = Self::default();
        scheduler.follow_owners(owners);
        scheduler
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn follow_owners(&self, owners: &MachineOwnershipRegistry) {
        self.state().sched.follow_owners(owners);
    }

    pub(crate) fn is_closed(&self, host_id: &HostId) -> bool {
        self.state().sched.is_closed(host_id)
    }

    /// What this host, which has what `here` says, tells its peers.
    pub(crate) fn offer(&self, here: &PeerMeta) -> GuestOffer {
        let host_id = here.host_id;
        let mut state = self.state();
        state.sched.upsert_host(profile(here, false));
        let (used, room) = (state.sched.load(&host_id), state.sched.room(&host_id));
        GuestOffer {
            closed: state.sched.is_closed(&host_id),
            cpu_used_millis: used.cpu_millis,
            mem_used_bytes: used.mem_bytes,
            cpu_room_millis: room.cpu_millis,
            mem_room_bytes: room.mem_bytes,
        }
    }

    /// Room on this host, which has `profile`, for a microVM of `size`. Fails with `Denied` when the limits of the owner do not leave that much.
    pub(crate) fn admit(
        &self,
        profile: HostCapacityProfile,
        class: SynchronicityClass,
        size: Demand,
        moving: Option<&MovingGuest>,
    ) -> FabricResult<GuestRoom> {
        let host_id = profile.host_id;
        let mut state = self.state();
        state.sched.upsert_host(profile);
        let entity_id = state.next_entity(host_id)?;
        state.sched.admit(workload(entity_id, host_id, class, size)?, &scope(moving), BootTime::now())?;
        state.given += 1;
        Ok(GuestRoom { scheduler: self.clone(), entity_id })
    }

    /// Choose hosts for a gang among this one and `candidates`, by what each last said of itself, and lock their room in this scheduler only. Each of them then decides again.
    pub(crate) fn reserve_gang(
        &self,
        here: &PeerMeta,
        candidates: &[PeerEntry],
        spec: &GangPlacementSpec,
        claim: &ArbiterClaim,
    ) -> FabricResult<GangReservation> {
        let mut state = self.state();
        let known: BTreeSet<HostId> = candidates.iter().map(|peer| peer.meta.host_id).chain([here.host_id]).collect();
        state.sched.retain_hosts(|host_id| known.contains(host_id));
        for peer in candidates {
            state.hear(&peer.meta, false)?;
        }
        state.sched.upsert_host(profile(here, false));
        state.sched.reserve_gang(spec, claim, &PlacementScope::default(), BootTime::now())
    }

    /// Give up the locks of `plan` in this scheduler.
    pub(crate) fn release_gang(&self, plan: &GangReservation) {
        // It fails only for an arbiter that a later one has replaced, which ended these locks.
        drop(self.state().sched.release_gang(plan));
    }

    /// Lock room for a member of a gang on this host, which has what `here` says.
    pub(crate) fn lock_gang_member(
        &self,
        here: &PeerMeta,
        spec: &GangPlacementSpec,
        claim: &ArbiterClaim,
    ) -> FabricResult<()> {
        let mut state = self.state();
        state.sched.upsert_host(profile(here, false));
        state.sched.lock_gang_member(here.host_id, spec, claim, &PlacementScope::default(), BootTime::now())
    }

    /// Turn the lock of `member`, whose only host is this one, into room.
    pub(crate) fn commit_gang_member(&self, here: HostId, member: &GangReservation) -> FabricResult<GuestRoom> {
        let mut state = self.state();
        let entity_id = state.next_entity(here)?;
        state.sched.commit_gang(member, TENANT, &[entity_id], BootTime::now())?;
        state.given += 1;
        Ok(GuestRoom { scheduler: self.clone(), entity_id })
    }

    /// The microVMs of this host that make way for one of `class` with `size`, or `None` when that would not be enough.
    ///
    /// No member of a gang makes way, because its gang cannot run without it and the others are on hosts that this one does not decide for.
    fn less_important(&self, host_id: HostId, class: SynchronicityClass, size: Demand) -> Option<BTreeSet<EntityId>> {
        let state = self.state();
        let plan = state.sched.plan_preemption(host_id, class, size.cpu_millis, size.mem_bytes).ok()?;
        let has_member = plan.iter().any(|entity_id| state.sched.is_gang_member(entity_id));
        (!has_member).then(|| plan.into_iter().collect())
    }

    fn displaced(&self) -> BTreeSet<EntityId> {
        self.state().sched.displaced().into_iter().collect()
    }

    /// What `peer` still takes, by its last word and by what its owner stated to this host.
    pub(crate) fn room_on(&self, peer: &PeerMeta) -> FabricResult<Demand> {
        let mut state = self.state();
        state.hear(peer, false)?;
        Ok(state.sched.room(&peer.host_id))
    }

    /// Whether `peer` takes a microVM of `size`, which goes on running there if it is `moving`. Fails with `Denied` if it does not.
    pub(crate) fn check(&self, peer: &PeerMeta, size: Demand, moving: Option<&MovingGuest>) -> FabricResult<()> {
        let mut state = self.state();
        state.hear(peer, false)?;
        let asked = workload(ASKED, peer.host_id, INTERACTIVE, size)?;
        state.sched.check(&asked, &scope(moving), BootTime::now())
    }

    /// The best of this host and its peers for a microVM. Fails with `Denied` when none takes it.
    pub(crate) fn choose(&self, here: &PeerMeta, peers: &[PeerEntry], wanted: Wanted<'_>) -> FabricResult<HostId> {
        const COMPUTE: [&str; 3] = [RuntimeId::CORE_VMM, RuntimeId::CORE_KVM, RuntimeId::CORE_VZ];
        const GPU: [&str; 2] = ["ext.nvidia/cuda-rpc", "ext.apple/metal-objc2"];

        let any_arch = wanted.arch.is_none();
        let arch = wanted.arch.unwrap_or(ANY_ARCH);
        let mut state = self.state();
        let known: BTreeSet<HostId> =
            peers.iter().map(|peer| peer.meta.host_id).chain([here.host_id]).collect();
        state.sched.retain_hosts(|host_id| known.contains(host_id));
        for peer in peers {
            state.hear(&peer.meta, any_arch)?;
        }
        state.sched.upsert_host(profile(here, any_arch));

        let runtimes: &[&str] = if wanted.gpu { &GPU } else { &COMPUTE };
        let now = BootTime::now();
        let mut refusal = FabricError::Denied("no host of the fabric has a runtime for it".into());
        for name in runtimes {
            let request = WorkloadPlacementRequest {
                entity_id: ASKED,
                tenant_id: TENANT.into(),
                runtime_id: runtime(name)?,
                synchronicity: INTERACTIVE,
                required_arch: arch.into(),
                required_abi: arch.into(),
                cpu_millis: wanted.demand.cpu_millis,
                mem_bytes: wanted.demand.mem_bytes,
                storage_bytes: 0,
                storage_use: StorageUse::HotStaging,
                residency_allow: Vec::new(),
                anti_affinity_sites: Vec::new(),
                preferred_peer: None,
                queued_since_boot: now,
            };
            match state.sched.choose_host(&request, &scope(wanted.moving), now) {
                Ok(decision) => return Ok(decision.host_id),
                Err(error) => refusal = error,
            }
        }
        Err(refusal)
    }
}

/// Whether `peer` said that it takes no guest.
fn says_closed(peer: &PeerMeta) -> bool {
    peer.guests.is_some_and(|offer| offer.closed)
}

impl FabricDaemon {
    /// Room on this host for a microVM, which it holds for as long as it is there. Every way onto this host takes it before anything else.
    ///
    /// A warm microVM waits for commands of peers, and makes way for any other one. A member of a gang gets the room that is held for it.
    ///
    /// # Errors
    ///
    /// `Denied` when the owner of this host does not leave that much.
    pub(crate) async fn admit_guest(
        &self,
        vm_name: Option<&str>,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<GuestRoom> {
        self.admit_running_guest(vm_name, vcpus, memory_bytes, None).await
    }

    /// [`Self::admit_guest`] for one that runs elsewhere, and goes on doing so here if it is `moving`.
    pub(crate) async fn admit_running_guest(
        &self,
        vm_name: Option<&str>,
        vcpus: u32,
        memory_bytes: u64,
        moving: Option<&MovingGuest>,
    ) -> FabricResult<GuestRoom> {
        let size = demand(vcpus, memory_bytes);
        let class = if vm_name.is_some_and(is_warm_vm) { SynchronicityClass::ElasticBatch } else { INTERACTIVE };
        let admit = || self.scheduler.admit(profile(&self.local_meta(), false), class, size, moving);
        if let (Some(name), None, false) = (vm_name, moving, self.takes_no_guests()) {
            if let Some(room) = self.gangs.claim(name, size)? {
                return Ok(room);
            }
        }
        let refusal = match admit() {
            Ok(room) => return Ok(room),
            Err(error) => error,
        };
        if self.takes_no_guests() {
            return Err(refusal);
        }
        let Some(leaving) = self.scheduler.less_important(self.identity.host_id, class, size) else {
            return Err(refusal);
        };
        for (vm_id_hex, _) in self.guests_in(&leaving).await {
            self.stop_leaving(&vm_id_hex).await?;
        }
        admit()
    }

    /// Stop a microVM of this host and keep what it stored. One that has gone already is no error.
    async fn stop_leaving(&self, vm_id_hex: &str) -> FabricResult<()> {
        match self.stop_local_vm_internal(vm_id_hex, false).await {
            Err(FabricError::NotFound(_)) => Ok(()),
            stopped => stopped,
        }
    }

    /// Whether the owner of this host has taken it back, or its key is revoked.
    pub(crate) fn takes_no_guests(&self) -> bool {
        self.scheduler.is_closed(&self.identity.host_id)
    }

    /// What the owner of this host still leaves for microVMs.
    pub(crate) fn local_room(&self) -> Demand {
        let offer = self.scheduler.offer(&self.local_meta());
        Demand { cpu_millis: offer.cpu_room_millis, mem_bytes: offer.mem_room_bytes }
    }

    /// Fails with `Unsupported`, so that the peer which asks looks for another host, while this one takes no guest.
    pub(crate) fn refuse_work_if_closed(&self) -> FabricResult<()> {
        if self.takes_no_guests() {
            let node = &self.identity.node_name;
            return Err(FabricError::Unsupported(format!("the owner of {node} has taken it back")));
        }
        Ok(())
    }

    /// Whether `peer` takes no guest, by its last word or by what its owner stated to this host.
    pub(crate) fn is_closed(&self, peer: &PeerMeta) -> bool {
        says_closed(peer) || self.scheduler.is_closed(&peer.host_id)
    }

    /// Whether `peer` takes a microVM of this size. Fails with `Denied` if it does not.
    pub(crate) fn check_target(&self, peer: &PeerMeta, vcpus: u32, memory_bytes: u64) -> FabricResult<()> {
        self.scheduler.check(peer, demand(vcpus, memory_bytes), None)
    }

    /// Whether `peer` takes a `core.vmm` guest of this size that runs here, and that goes on running there with the processors of `peer`.
    ///
    /// # Errors
    ///
    /// `Denied` if it does not, and for a guest without an `origin`.
    pub(crate) fn check_running_target(
        &self,
        peer: &PeerMeta,
        vcpus: u32,
        memory_bytes: u64,
        origin: Option<&GuestOrigin>,
    ) -> FabricResult<()> {
        let moving = self.moving_from(self.identity.host_id, origin)?;
        self.scheduler.check(peer, demand(vcpus, memory_bytes), Some(&moving))
    }

    /// A `core.vmm` guest of `origin` that runs on the host `from`. Fails with `Denied` without an origin, as an older daemon leaves it.
    pub(crate) fn moving_from(&self, from: HostId, origin: Option<&GuestOrigin>) -> FabricResult<MovingGuest> {
        let origin = origin.ok_or_else(|| FabricError::Denied("nothing says on which processors the guest booted".into()))?;
        Ok(MovingGuest { from, origin: origin.clone() })
    }

    /// Choose where a microVM runs: on `target_peer` if it is named, else on the best host. `None` is this host, which decides on it when it starts.
    ///
    /// # Errors
    ///
    /// `Denied` when the peer that is named does not take it, or no host does.
    pub async fn select_placement_peer(
        &self,
        target_peer: Option<&str>,
        required_arch: Option<&str>,
        required_gpu: bool,
        vcpus: u32,
        memory_bytes: u64,
    ) -> FabricResult<Option<PeerEntry>> {
        /// The least that a microVM of the fleet gets.
        const MIN_MEMORY: u64 = 128 << 20;

        let size = demand(vcpus.max(1), memory_bytes.max(MIN_MEMORY));
        if let Some(target) = target_peer {
            if self.is_this_node(target).await {
                return Ok(None);
            }
            let peer = self.resolve_target_peer(target).await?;
            self.check_peered(peer.meta.host_id)?;
            self.scheduler.check(&peer.meta, size, None)?;
            return Ok(Some(peer));
        }
        let mut peers = self.usable_entries().await;
        let wanted = Wanted { arch: required_arch, gpu: required_gpu, demand: size, moving: None };
        let chosen = self.scheduler.choose(&self.local_meta(), &peers, wanted)?;
        // This host is not among its peers.
        let index = peers.iter().position(|peer| peer.meta.host_id == chosen);
        Ok(index.map(|index| peers.swap_remove(index)))
    }

    /// The microVMs that hold a room of `rooms`, by id, with the memory of each, the smallest first.
    async fn guests_in(&self, rooms: &BTreeSet<EntityId>) -> Vec<(String, u64)> {
        let vms = self.vms.lock().await;
        let mut found: Vec<(String, u64)> = vms
            .iter()
            .filter(|(_, vm)| rooms.contains(&vm.room.entity_id))
            .map(|(id, vm)| (id.clone(), vm.info.memory_bytes))
            .collect();
        found.sort_by_key(|(_, memory_bytes)| *memory_bytes);
        found
    }

    /// Follow the leases and the owner of this host for as long as the daemon runs: move what runs here away while the owner has taken the host back, and start the persistent microVMs that stopped for that when it is open again.
    pub(crate) fn spawn_owner_watch(&self) {
        /// How long a persistent microVM waits before this host asks for its lease again.
        const LEASE_RETRY: Duration = Duration::from_secs(5);

        let daemon = self.clone();
        tokio::spawn(async move {
            daemon.settle_startup_leases().await;
            let mut started = false;
            loop {
                if daemon.takes_no_guests() {
                    daemon.make_way().await;
                    started = false;
                } else if daemon.vm_leases.has_waited() || !started {
                    daemon.start_persistent_vms().await;
                    started = true;
                }
                tokio::select! {
                    () = daemon.shutdown_notify.notified() => break,
                    () = daemon.owners_changed.notified() => {}
                    () = tokio::time::sleep(LEASE_RETRY), if daemon.vm_leases.waits() => {}
                }
            }
        });
    }

    /// Hear from the peers which of the persistent microVMs of this host run elsewhere by now.
    async fn settle_startup_leases(&self) {
        const ROUNDS: u32 = 3;
        const PAUSE: Duration = Duration::from_millis(800);

        if self.config.bootstrap_peers.is_empty() || self.load_persistent_vm_records().is_empty() {
            return;
        }
        for _ in 0..ROUNDS {
            self.gossip_and_check_failover_once().await;
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// Start every persistent microVM of this host that runs neither here nor elsewhere.
    pub(crate) async fn start_persistent_vms(&self) {
        for record in self.load_persistent_vm_records() {
            let name = record.vm_name.clone();
            if !self.is_free_to_start(&name).await {
                continue;
            }
            eprintln!("fabricd: start the persistent vm '{name}' (rootfs={:?})", record.rootfs_image);
            if let Err(error) = self.start_persistent_vm(record).await {
                eprintln!("fabricd: the persistent vm '{name}' did not start: {error}");
            }
        }
    }

    /// Whether the persistent microVM `name` is to run and runs neither here nor, as far as this host can tell, elsewhere. A dormant one waits for a connection.
    pub(crate) async fn is_free_to_start(&self, name: &str) -> bool {
        if self.vms.lock().await.values().any(|vm| vm.info.vm_name.as_deref() == Some(name)) {
            return false;
        }
        if self.sleep.may_run_elsewhere(name) {
            eprintln!("fabricd: persistent vm '{name}' does not start here, because a host that says nothing may have it");
            return false;
        }
        if self.dormant_lease(name).await.is_some() {
            return false;
        }
        if self.startup_remote_lease_blocks_boot(name).await {
            eprintln!("fabricd: persistent vm '{name}' does not start here, because another host has its lease");
            return false;
        }
        true
    }

    pub(crate) async fn start_persistent_vm(&self, record: PersistentVmRecord) -> FabricResult<DaemonVmInfo> {
        let artefact = BootArtefact {
            kernel: record.kernel_path.clone(),
            initrd: record.initrd_path.clone(),
            rootfs_image: record.rootfs_image.clone(),
            persistent: true,
        };
        let boot = self.vm_boot_interactive(
            record.kernel_path,
            record.initrd_path,
            record.cmdline,
            record.vcpus,
            record.memory_bytes,
            None,
            record.workspace_dir,
            record.workspace_id,
            record.enable_rosetta,
            Some(record.vm_name),
            record.rootfs_image,
            true,
            record.unmodified,
            record.enable_gpu,
            None,
        );
        match record.consumer {
            Some(consumer) => self.boot_metered(consumer, artefact, boot).await,
            None => self.boot_for(self.identity.host_id, boot).await,
        }
    }

    /// Take everything off this host that its owner no longer wants there. A microVM moves to the best peer that takes it. One that cannot move stops: what is on its disk and in its workspace stays, and what was only in its memory is lost.
    pub(crate) async fn make_way(&self) {
        let leaving = self.scheduler.displaced();
        self.gangs.drop_rooms(&leaving);
        self.drop_staged(&leaving).await;
        for (vm_id_hex, _) in self.guests_in(&leaving).await {
            if let Err(error) = self.move_away(&vm_id_hex).await {
                eprintln!("fabricd: vm {vm_id_hex} stops, because its host was taken back and it cannot move: {error}");
                // The move may have stopped it already.
                if let Err(error) = self.stop_leaving(&vm_id_hex).await {
                    eprintln!("fabricd: stop vm {vm_id_hex}: {error}");
                }
            }
        }
    }

    /// Move the microVM `vm_id_hex` of this host to the best peer that takes it.
    async fn move_away(&self, vm_id_hex: &str) -> FabricResult<()> {
        let found = self.vms.lock().await.get(vm_id_hex).map(|vm| (vm.info.clone(), vm.guest_origin.clone()));
        let (info, origin) = found.ok_or_else(|| FabricError::NotFound(format!("vm {vm_id_hex} not found")))?;
        if info.vm_name.as_deref().is_some_and(is_warm_vm) {
            return Err(FabricError::Unsupported("it only waits for commands".into()));
        }
        let arch = Some(std::env::consts::ARCH);
        let moving = origin.map(|origin| MovingGuest { from: self.identity.host_id, origin });
        let wanted = Wanted { arch, gpu: false, demand: demand(info.vcpus, info.memory_bytes), moving: moving.as_ref() };
        // A microVM does not leave its fabric.
        let peers = self.member_entries().await;
        let chosen = self.scheduler.choose(&self.local_meta(), &peers, wanted)?;
        let peer = peers.into_iter().find(|peer| peer.meta.host_id == chosen);
        let peer = peer.ok_or_else(|| FabricError::InvalidState("this host was opened again".into()))?;
        self.vm_migrate(vm_id_hex, &peer.meta.node_name).await.map(drop)
    }

    /// Drop the microVMs in `rooms` that have not started here: shadows of those on other hosts, and moves that have not ended.
    async fn drop_staged(&self, rooms: &BTreeSet<EntityId>) {
        let core_vmm: Vec<_> = {
            let mut staged = self.core_vmm_mig_staging.lock().await;
            staged.extract_if(.., |_, vm| rooms.contains(&vm.room.entity_id)).collect()
        };
        let kvm: Vec<_> = {
            let mut staged = self.live_mig_staging.lock().await;
            staged.extract_if(.., |_, vm| rooms.contains(&vm.room.entity_id)).collect()
        };
        let moves: BTreeSet<&String> = core_vmm.iter().map(|(id, _)| id).chain(kvm.iter().map(|(id, _)| id)).collect();
        self.shadow_sessions.lock().await.retain(|_, session| {
            let ends = moves.contains(&session.mig_id);
            if ends {
                session.end();
            }
            !ends
        });
        drop(moves);
        for (_, vm) in core_vmm {
            self.cleanup_core_vmm_staging_entry(vm).await;
        }
        for (_, vm) in kvm {
            self.cleanup_live_mig_staging_entry(vm).await;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::daemon::tests::{enrolled_pair_on, track_fake_vm};
    use crate::daemon::{PeerFrameOp, sign_peer_frame};
    use crate::daemon_m20::LiveMigBeginReq;
    use crate::daemon_m21::CoreVmmMigBeginReq;
    use crate::daemon_m21::tests::{SILICON, host_profile, origin_on, staged_vm};
    use crate::enrolment::tests::{enrol_for, set_budget};
    use crate::offload::warm_vm_name;
    use crate::workspace::LocalHostCapabilities;
    use fabric_schema::runtime::VcpuElasticityMode;

    const OWNER: &str = "alice";
    const MEMORY: u64 = 256 << 20;

    /// Two daemons that both have the owners of both hosts on record.
    async fn owned_pair(dir: &Path) -> [FabricDaemon; 2] {
        let host_caps = || LocalHostCapabilities {
            core_vmm_profile: Some(host_profile("linux", 4096, 25_000_000)),
            ..LocalHostCapabilities::probe()
        };
        let pair = enrolled_pair_on(dir, [host_caps(), host_caps()]).await;
        for at in &pair {
            for host in &pair {
                enrol_for(at, host, OWNER).await;
            }
        }
        pair
    }

    /// A microVM of `vcpus` in a slot of `daemon`, in which nothing runs.
    async fn boot(daemon: &FabricDaemon, vcpus: u32) -> FabricResult<String> {
        let kernel = "/no/such/kernel".to_string();
        let runtime = Some(RuntimeId::CORE_KVM.to_string());
        daemon.vm_boot(kernel, None, String::new(), vcpus, MEMORY, runtime).await.map(|info| info.vm_id_hex)
    }

    fn denied<T: std::fmt::Debug>(outcome: FabricResult<T>, what: &str) {
        assert!(matches!(outcome, Err(FabricError::Denied(_))), "{what}: {outcome:?}");
    }

    #[tokio::test]
    async fn a_budget_limits_all_microvms_of_the_host_together() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &owned_pair(tmp.path()).await;
        let everything = a.local_meta().guests.unwrap();
        assert_eq!((everything.closed, everything.cpu_used_millis), (false, 0));
        set_budget(a, a, OWNER, 1, Some(2_000), false).await;
        let first = boot(a, 1).await.unwrap();
        boot(a, 1).await.unwrap();
        denied(boot(a, 1).await, "the budget is used up");
        let offer = a.local_meta().guests.unwrap();
        assert_eq!((offer.cpu_used_millis, offer.cpu_room_millis), (2_000, 0));

        a.stop_local_vm_internal(&first, true).await.unwrap();
        assert_eq!(a.local_meta().guests.unwrap().cpu_room_millis, 1_000);
        boot(a, 1).await.unwrap();
    }

    #[tokio::test]
    async fn no_way_leads_onto_a_host_that_its_owner_has_taken_back() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &owned_pair(tmp.path()).await;
        set_budget(b, b, OWNER, 1, None, true).await;
        denied(boot(b, 1).await, "a microVM that its own operator starts");
        let kernel = tmp.path().join("kernel");
        std::fs::write(&kernel, b"kernel").unwrap();
        let interactive = b.vm_boot_interactive(
            kernel.display().to_string(),
            None,
            String::new(),
            1,
            MEMORY,
            Some(RuntimeId::CORE_KVM.into()),
            None,
            None,
            false,
            Some("app".into()),
            None,
            false,
            false,
            false,
            None,
        );
        denied(interactive.await, "one that a peer, a failover or the start of the daemon starts");

        let kvm = LiveMigBeginReq {
            mig_id: "kvm".into(),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: MEMORY,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            enable_gpu: false,
            for_shadow: false,
            shadow_peer_node: None,
        };
        let core_vmm = CoreVmmMigBeginReq {
            mig_id: "core-vmm".into(),
            vm_name: "app".into(),
            vcpus: 1,
            memory_bytes: MEMORY,
            disk_size: 0,
            workspace_id: None,
            persistent: false,
            unmodified: false,
            enable_gpu: false,
            cmdline: String::new(),
            for_shadow: true,
            shadow_peer_node: Some("a".into()),
            source_profile: host_profile("linux", 4096, 25_000_000),
            origin: Some(origin_on(SILICON, VcpuElasticityMode::Fixed)),
        };
        let moves = [
            (PeerFrameOp::LiveMigBegin, minicbor::to_vec(kvm).unwrap()),
            (PeerFrameOp::CoreVmmMigBegin, minicbor::to_vec(core_vmm).unwrap()),
        ];
        for (op, payload) in moves {
            let frame = sign_peer_frame(a.identity(), 1, op, payload);
            denied(b.handle_peer_envelope(frame).await.map(drop), &format!("{op:?}"));
        }
        assert!(b.shadow_sessions.lock().await.is_empty());
        assert!(matches!(b.refuse_work_if_closed(), Err(FabricError::Unsupported(_))));

        set_budget(b, b, OWNER, 2, None, false).await;
        boot(b, 1).await.unwrap();
        b.refuse_work_if_closed().unwrap();
    }

    #[tokio::test]
    async fn a_host_chooses_no_peer_that_takes_no_guest() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &owned_pair(tmp.path()).await;
        let arch = std::env::consts::ARCH;
        let named = || a.select_placement_peer(Some("b"), None, false, 1, MEMORY);
        assert_eq!(named().await.unwrap().unwrap().meta.node_name, "b");
        assert_eq!(a.peer_loads().await.len(), 1);

        // `b` says so itself, and the owner has stated nothing to `a`.
        set_budget(b, b, OWNER, 1, None, true).await;
        a.join_peer(&b.listen_addr().to_string()).await.unwrap();
        denied(named().await, "by the word of the peer");
        assert!(a.choose_best(arch).await.is_none());
        assert!(a.peer_loads().await.is_empty());
        assert_eq!(a.worker_pool().await.unwrap().select(&[]).unwrap().len(), 1);
        let peer = a.peer_entries().await.remove(0);
        assert!(matches!(a.choose(peer), Err(FabricError::Unsupported(_))));

        // `b` is open again and has not heard what its owner states to `a`.
        set_budget(b, b, OWNER, 2, None, false).await;
        a.join_peer(&b.listen_addr().to_string()).await.unwrap();
        named().await.unwrap();
        set_budget(a, b, OWNER, 1, None, true).await;
        denied(named().await, "by the statement of its owner");
        assert!(a.choose_best(arch).await.is_none());
    }

    #[tokio::test]
    async fn what_a_peer_runs_counts_against_the_budget_that_its_owner_stated_here() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &owned_pair(tmp.path()).await;
        set_budget(a, b, OWNER, 1, Some(2_000), false).await;
        boot(b, 1).await.unwrap();
        a.join_peer(&b.listen_addr().to_string()).await.unwrap();
        let named = |vcpus| a.select_placement_peer(Some("b"), None, false, vcpus, MEMORY);
        named(1).await.unwrap();
        // Asking again changes nothing.
        named(1).await.unwrap();
        denied(named(2).await, "with the one that runs it is over the budget");
    }

    #[tokio::test]
    async fn work_leaves_a_host_that_its_owner_takes_back() {
        const LIMIT: Duration = Duration::from_secs(60);
        const PAUSE: Duration = Duration::from_millis(20);

        let tmp = tempfile::tempdir().unwrap();
        let [_a, b] = &owned_pair(tmp.path()).await;
        boot(b, 1).await.unwrap();
        let room = b.admit_guest(None, 1, MEMORY).await.unwrap();
        // A move and no shadow, which the daemon would drop anyway because no session is there for it.
        let staged = staged_vm(&b.config.state_dir, "aaaa1111", false, BootTime::now().as_millis(), room);
        b.core_vmm_mig_staging.lock().await.insert("move".into(), staged);
        assert_eq!(b.local_meta().guests.unwrap().cpu_used_millis, 2_000);

        set_budget(b, b, OWNER, 1, None, true).await;
        let empty = async {
            while b.local_meta().guests.unwrap().cpu_used_millis > 0 {
                tokio::time::sleep(PAUSE).await;
            }
        };
        tokio::time::timeout(LIMIT, empty).await.expect("everything leaves");
        assert!(b.vms.lock().await.is_empty());
        assert!(b.core_vmm_mig_staging.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_closed_host_is_no_standby_of_a_persistent_vm() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, b] = &owned_pair(tmp.path()).await;
        let id = track_fake_vm(a, [7; 16], Some("app"), tmp.path().join("app.sock")).await;
        a.vms.lock().await.get_mut(&id).unwrap().info.persistent = Some(true);
        let standby = async || {
            a.refresh_local_persistent_leases().await;
            a.cluster_leases.lock().await["app"].0.standby_shadow_node.clone()
        };
        assert_eq!(standby().await.as_deref(), Some("b"));
        set_budget(a, b, OWNER, 1, None, true).await;
        assert_eq!(standby().await, None);
    }

    #[tokio::test]
    async fn a_warm_vm_makes_way_for_one_that_somebody_asked_for() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &owned_pair(tmp.path()).await;
        set_budget(a, a, OWNER, 1, Some(2_000), false).await;
        let _app = a.admit_guest(Some("app"), 1, MEMORY).await.unwrap();
        let warm = warm_vm_name("app");
        track_fake_vm(a, [8; 16], Some(&warm), tmp.path().join("warm.sock")).await;
        denied(a.admit_guest(Some(&warm), 1, MEMORY).await, "a warm one replaces nothing");
        assert_eq!(a.vms.lock().await.len(), 1);
        denied(a.admit_guest(None, 3, MEMORY).await, "it would not fit without the warm one either");
        assert_eq!(a.vms.lock().await.len(), 1);
        a.admit_guest(None, 1, MEMORY).await.unwrap();
        assert!(a.vms.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_microvm_grows_only_into_the_room_that_there_is() {
        let tmp = tempfile::tempdir().unwrap();
        let [a, _b] = &owned_pair(tmp.path()).await;
        set_budget(a, a, OWNER, 1, Some(2_000), false).await;
        let room = a.admit_guest(None, 1, MEMORY).await.unwrap();
        denied(room.resize(demand(3, MEMORY)), "over the budget");
        assert_eq!(whole_vcpus(a.local_room()), 1);
        room.resize(demand(2, MEMORY)).unwrap();
        assert_eq!(whole_vcpus(a.local_room()), 0);
        drop(room);
        assert_eq!(whole_vcpus(a.local_room()), 2);
    }
}
