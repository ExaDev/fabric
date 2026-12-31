//! Workload Groups: the microVMs that are replicas of one service, behind one name and one address (Architecture Layer 1, unified `wg_vip`).
//!
//! A [`WorkloadGroup`] says by name which microVMs are its members, and every host has all groups. What a member is doing is not part of it. Each host announces the endpoints of the microVMs that it has, in the frames that it signs, and nobody passes them on. An endpoint counts only while the host that announced it owns the address of the member, under the same epoch, so it ends with a move, a failover or a wake and follows the member to its next host.
//!
//! A name that no group has is the group of the one microVM that is called so.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fabric_schema::identity::{EndpointRecord, EndpointState, FabricId, FaultDomainTuple, HostId, MemberId};
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use overwire::derive_vm_vip;

use crate::daemon::{FabricDaemon, write_state_file};
use crate::daemon_m16::ClusterLeaseSyncPayload;

const GROUPS_FILE: &str = "workload-groups.cbor";

/// The members of a group, the same on every host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(map)]
pub(crate) struct WorkloadGroup {
    #[n(0)]
    name: String,
    /// Of two records of a group, the one with the later epoch counts, and of two with the same epoch the greater one, so that all hosts end up with the same.
    #[n(1)]
    epoch: u64,
    /// Names of microVMs, whether or not they run. None for a group that was removed.
    #[n(2)]
    members: BTreeSet<String>,
}

/// A group with the endpoints of its members, as one host knows them.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GroupStatus {
    #[n(0)]
    pub name: String,
    #[n(1)]
    pub wg_vip: String,
    #[n(2)]
    pub members: Vec<GroupMember>,
}

/// A member of a group and its endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct GroupMember {
    #[n(0)]
    pub vm: String,
    /// The host that runs the microVM or else owns its address. `None` if this host heard of no owner, and then the state is `Active`, which is what the owner would have to deny.
    #[n(1)]
    pub host: Option<HostId>,
    #[n(2)]
    pub state: EndpointState,
}

/// The groups that this host knows of, and what the other hosts announced of the members.
pub(crate) struct WorkloadGroups {
    state_dir: PathBuf,
    known: Mutex<BTreeMap<String, WorkloadGroup>>,
    /// The last announcement of each host.
    announced: Mutex<BTreeMap<HostId, Vec<EndpointRecord>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each change is one assignment or insertion, so a panic leaves none half done.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address of the group `name`. That of a microVM is the address of the group that has its name.
fn address_of(fabric_id: FabricId, name: &str) -> Ipv6Addr {
    derive_vm_vip(fabric_id, name).0
}

fn member_id(fabric_id: FabricId, vm: &str) -> MemberId {
    MemberId(*blake3::hash(&address_of(fabric_id, vm).octets()).as_bytes())
}

impl WorkloadGroups {
    pub(crate) fn open(state_dir: &Path) -> FabricResult<Self> {
        let known: Vec<WorkloadGroup> = match fs::read(state_dir.join(GROUPS_FILE)) {
            Ok(raw) => minicbor::decode(&raw)
                .map_err(|e| FabricError::InvalidState(format!("decode {GROUPS_FILE}: {e}")))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(FabricError::Transport(format!("read {GROUPS_FILE}: {e}"))),
        };
        Ok(Self {
            state_dir: state_dir.to_owned(),
            known: Mutex::new(known.into_iter().map(|group| (group.name.clone(), group)).collect()),
            announced: Mutex::default(),
        })
    }

    /// All records, those of removed groups included, for a peer.
    pub(crate) fn records(&self) -> Vec<WorkloadGroup> {
        lock(&self.known).values().cloned().collect()
    }

    /// Take the records of `news` that are later than those here.
    ///
    /// # Errors
    ///
    /// When they cannot be stored. This host then keeps the earlier ones, and learns the new ones from the next peer that has them.
    pub(crate) fn take(&self, news: Vec<WorkloadGroup>) -> FabricResult<()> {
        let mut known = lock(&self.known);
        let mut changed = known.clone();
        for group in news {
            if changed.get(&group.name).is_none_or(|held| group > *held) {
                changed.insert(group.name.clone(), group);
            }
        }
        self.store(&mut known, changed)
    }

    fn store(&self, known: &mut BTreeMap<String, WorkloadGroup>, changed: BTreeMap<String, WorkloadGroup>) -> FabricResult<()> {
        if changed == *known {
            return Ok(());
        }
        let raw = minicbor::to_vec(changed.values().collect::<Vec<_>>())
            .map_err(|e| FabricError::InvalidState(format!("encode {GROUPS_FILE}: {e}")))?;
        write_state_file(&self.state_dir, GROUPS_FILE, &raw)?;
        *known = changed;
        Ok(())
    }

    /// Give each of `groups` these members and no others, or change none if one of them would be a member of another.
    fn put(&self, groups: BTreeMap<String, BTreeSet<String>>) -> FabricResult<()> {
        let mut known = lock(&self.known);
        let mut changed = known.clone();
        for (name, members) in groups {
            let held = known.get(&name);
            if held.map_or(members.is_empty(), |held| held.members == members) {
                continue;
            }
            let epoch = held.map_or(0, |held| held.epoch).saturating_add(1);
            changed.insert(name.clone(), WorkloadGroup { name, epoch, members });
        }
        let is_group = |name: &&String| changed.get(*name).is_some_and(|group| !group.members.is_empty());
        if let Some(both) = changed.values().flat_map(|group| &group.members).find(is_group) {
            return Err(FabricError::InvalidState(format!(
                "'{both}' would be a workload group and a microVM in one, with one address"
            )));
        }
        self.store(&mut known, changed)
    }

    /// The names of the microVMs behind `name`.
    pub(crate) fn members(&self, name: &str) -> BTreeSet<String> {
        match lock(&self.known).get(name) {
            Some(group) if !group.members.is_empty() => group.members.clone(),
            _ => BTreeSet::from([name.to_owned()]),
        }
    }

    /// Refuse to start a microVM as `name` if a group is called so, since both would have one address.
    pub(crate) fn check_is_free(&self, name: &str) -> FabricResult<()> {
        if lock(&self.known).get(name).is_some_and(|group| !group.members.is_empty()) {
            return Err(FabricError::InvalidState(format!("a workload group is called '{name}'")));
        }
        Ok(())
    }

    /// The names of the groups that the microVM `vm` is in.
    fn groups_of(&self, vm: &str) -> Vec<String> {
        let known = lock(&self.known);
        let declared = known.values().filter(|group| group.members.contains(vm)).map(|group| group.name.clone());
        let is_own = known.get(vm).is_none_or(|group| group.members.is_empty());
        declared.chain(is_own.then(|| vm.to_owned())).collect()
    }

    /// Take what `sender` announced, which says nothing about the microVMs of others.
    pub(crate) fn hear(&self, sender: HostId, mut endpoints: Vec<EndpointRecord>) {
        endpoints.retain(|endpoint| endpoint.host_id == sender);
        lock(&self.announced).insert(sender, endpoints);
    }

    /// What `host` announced of a member that it has under `epoch`.
    fn state_at(&self, host: HostId, wg_vip: Ipv6Addr, member: MemberId, epoch: u64) -> Option<EndpointState> {
        let announced = lock(&self.announced);
        let mut endpoints = announced.get(&host)?.iter();
        endpoints
            .find(|endpoint| {
                endpoint.wg_vip == wg_vip.octets() && endpoint.member_id == member && endpoint.epoch == epoch
            })
            .map(|endpoint| endpoint.state)
    }
}

impl FabricDaemon {
    /// Give each of `groups` these microVMs as its members and no others, on all hosts. A group without members is removed. A peer that does not answer learns it by gossip.
    ///
    /// # Errors
    ///
    /// When a name is empty or that of a microVM or of a member of a group, which has the address already, and when this host cannot store the groups. None is changed then.
    pub(crate) async fn put_workload_groups(&self, groups: BTreeMap<String, BTreeSet<String>>) -> FabricResult<()> {
        for (name, members) in &groups {
            if name.is_empty() || members.contains("") {
                return Err(FabricError::InvalidState("a workload group and its members need names".into()));
            }
            if !members.is_empty() && self.is_a_microvm(name).await {
                return Err(FabricError::InvalidState(format!(
                    "a microVM is called '{name}', so a workload group of that name would have its address"
                )));
            }
        }
        self.groups.put(groups)?;
        self.announce(&ClusterLeaseSyncPayload {
            groups: self.groups.records(),
            endpoints: Some(self.own_endpoints().await),
            ..ClusterLeaseSyncPayload::default()
        })
        .await;
        Ok(())
    }

    /// Whether this host knows of a microVM called `name` that runs or sleeps.
    async fn is_a_microvm(&self, name: &str) -> bool {
        self.resolve_local_vm_id(name).await.is_some()
            || self.remote_vms.lock().await.values().any(|vm| vm.info.vm_name.as_deref() == Some(name))
            || self.cluster_leases.lock().await.get(name).is_some_and(|(lease, _)| !lease.is_revoked())
    }

    /// The groups of more than a name, and where their members are.
    pub(crate) async fn workload_groups(&self) -> Vec<GroupStatus> {
        let mut found = Vec::new();
        for WorkloadGroup { name, members, .. } in self.groups.records() {
            if !members.is_empty() {
                let wg_vip = address_of(self.identity.fabric_id, &name).to_string();
                let members = self.endpoints(&name).await;
                found.push(GroupStatus { name, wg_vip, members });
            }
        }
        found
    }

    /// The microVMs behind `group`, each with its endpoint.
    pub(crate) async fn endpoints(&self, group: &str) -> Vec<GroupMember> {
        let fabric_id = self.identity.fabric_id;
        let wg_vip = address_of(fabric_id, group);
        let mut endpoints = Vec::new();
        for vm in self.groups.members(group) {
            if let Some(id) = self.resolve_local_vm_id(&vm).await {
                let (host, state) = (Some(self.identity.host_id), self.state_of_running(&id));
                endpoints.push(GroupMember { vm, host, state });
                continue;
            }
            let owner = self.vips.owner(&vm).await;
            let host = owner.as_ref().map(|owner| owner.owner_host_id);
            let announced = owner.and_then(|owner| {
                self.groups.state_at(owner.owner_host_id, wg_vip, member_id(fabric_id, &vm), owner.epoch)
            });
            let state = match self.dormant_lease(&vm).await {
                Some(_) => EndpointState::Dormant,
                None => announced.unwrap_or(EndpointState::Active),
            };
            endpoints.push(GroupMember { vm, host, state });
        }
        endpoints
    }

    fn state_of_running(&self, vm_id_hex: &str) -> EndpointState {
        if self.ingress.is_drained(vm_id_hex) { EndpointState::Draining } else { EndpointState::Active }
    }

    /// An endpoint for each group of each microVM whose address this host owns.
    pub(crate) async fn own_endpoints(&self) -> Vec<EndpointRecord> {
        let running: Vec<(String, String)> = {
            let vms = self.vms.lock().await;
            vms.iter().filter_map(|(id, vm)| Some((vm.info.vm_name.clone()?, id.clone()))).collect()
        };
        let mut states: BTreeMap<String, EndpointState> =
            running.into_iter().map(|(vm, id)| (vm, self.state_of_running(&id))).collect();
        for (vm, (lease, _)) in &*self.cluster_leases.lock().await {
            if lease.phase.is_some() {
                states.entry(vm.clone()).or_insert(EndpointState::Dormant);
            }
        }
        let mut endpoints = Vec::new();
        for (vm, state) in states {
            let Some(owner) = self.vips.owner(&vm).await.filter(|owner| owner.owner_host_id == self.identity.host_id)
            else {
                continue;
            };
            for group in self.groups.groups_of(&vm) {
                endpoints.push(EndpointRecord {
                    wg_vip: address_of(self.identity.fabric_id, &group).octets(),
                    host_id: self.identity.host_id,
                    member_id: member_id(self.identity.fabric_id, &vm),
                    state,
                    epoch: owner.epoch,
                    weight: 1,
                    fault_domain: FaultDomainTuple {
                        site: String::new(),
                        host: self.identity.node_name.clone(),
                        rack_or_switch: None,
                        shared_domain_id: None,
                        asn: None,
                    },
                });
            }
        }
        endpoints
    }

    /// Tell the peers of the endpoints of this host now, rather than with the next gossip.
    pub(crate) async fn announce_endpoints(&self) {
        let endpoints = Some(self.own_endpoints().await);
        self.announce(&ClusterLeaseSyncPayload { endpoints, ..ClusterLeaseSyncPayload::default() }).await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::tests::{enrolled_pair, pair_of_two_fabrics, track_fake_vm};
    use crate::stack_members::StackMemberReq;
    use crate::vm_lease::tests::until;

    const FABRIC: FabricId = FabricId([0xfa, 0xb0, 1, 2, 3]);

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    fn group(name: &str, members: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
        BTreeMap::from([(name.to_owned(), names(members))])
    }

    async fn states(daemon: &FabricDaemon, group: &str) -> Vec<(String, Option<HostId>, EndpointState)> {
        daemon.endpoints(group).await.into_iter().map(|member| (member.vm, member.host, member.state)).collect()
    }

    /// Have `daemon` run a microVM called `name` with an address, but without a lease.
    async fn run(daemon: &FabricDaemon, dir: &Path, id: u8, name: &str) -> String {
        let id = track_fake_vm(daemon, [id; 16], Some(name), dir.join("no-guest.sock")).await;
        daemon.own_vip(name).await;
        id
    }

    #[test]
    fn hosts_agree_on_a_group_whatever_order_its_records_arrive_in() {
        let record = |epoch, members: &[&str]| WorkloadGroup { name: "web".into(), epoch, members: names(members) };
        let records = [record(1, &["a"]), record(2, &["a", "b"]), record(2, &["c"]), record(1, &["z"])];
        for start in 0..records.len() {
            let dir = tempfile::tempdir().unwrap();
            let groups = WorkloadGroups::open(dir.path()).unwrap();
            for record in records.iter().cycle().skip(start).take(records.len()) {
                groups.take(vec![record.clone()]).unwrap();
            }
            assert_eq!(groups.members("web"), names(&["c"]), "from {start}");
            // And after a restart.
            assert_eq!(WorkloadGroups::open(dir.path()).unwrap().members("web"), names(&["c"]));
        }
    }

    #[test]
    fn a_name_without_a_group_is_that_of_a_microvm() {
        let dir = tempfile::tempdir().unwrap();
        let groups = WorkloadGroups::open(dir.path()).unwrap();
        assert_eq!(groups.members("web"), names(&["web"]));
        assert_eq!(groups.groups_of("web-0"), ["web-0"]);
        groups.put(group("web", &["web-0"])).unwrap();
        assert_eq!(groups.members("web"), names(&["web-0"]));
        assert_eq!(groups.groups_of("web-0"), ["web", "web-0"]);
        assert!(groups.groups_of("web").is_empty(), "the name is that of a group");

        // An earlier record of the group does not bring it back.
        let earlier = groups.records();
        groups.put(group("web", &[])).unwrap();
        groups.take(earlier).unwrap();
        assert_eq!(groups.members("web"), names(&["web"]));
        assert_eq!(groups.groups_of("web-0"), ["web-0"]);
    }

    #[test]
    fn a_host_speaks_only_for_its_own_microvms_and_only_for_their_present_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let groups = WorkloadGroups::open(dir.path()).unwrap();
        let [a, b] = [HostId([0xa; 32]), HostId([0xb; 32])];
        let (wg_vip, member) = (address_of(FABRIC, "web"), member_id(FABRIC, "web-0"));
        let endpoint = |host_id| EndpointRecord {
            wg_vip: wg_vip.octets(),
            host_id,
            member_id: member,
            state: EndpointState::Draining,
            epoch: 7,
            weight: 1,
            fault_domain: FaultDomainTuple {
                site: String::new(),
                host: "example-host".into(),
                rack_or_switch: None,
                shared_domain_id: None,
                asn: None,
            },
        };
        groups.hear(b, vec![endpoint(a)]);
        assert_eq!(groups.state_at(a, wg_vip, member, 7), None);
        assert_eq!(groups.state_at(b, wg_vip, member, 7), None);
        groups.hear(a, vec![endpoint(a)]);
        assert_eq!(groups.state_at(a, wg_vip, member, 7), Some(EndpointState::Draining));
        assert_eq!(groups.state_at(a, wg_vip, member, 8), None, "the microVM went away and came back");
        groups.hear(a, Vec::new());
        assert_eq!(groups.state_at(a, wg_vip, member, 7), None, "an announcement has all endpoints of its host");
    }

    #[tokio::test]
    async fn every_host_knows_the_members_of_a_group_and_what_their_hosts_say_of_them() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let [on_a, on_b] = [a, b].map(|daemon| Some(daemon.identity().host_id));
        run(a, dir.path(), 1, "web-0").await;
        run(b, dir.path(), 2, "web-1").await;
        // Whatever is new arrives at once, and not only with the next round.
        let _no_gossip = (a.gossip.lock().await, b.gossip.lock().await);
        a.put_workload_groups(group("web", &["web-0", "web-1"])).await.unwrap();

        let is = async |state_of_0: EndpointState, state_of_1: EndpointState| {
            let expected = [("web-0".to_owned(), on_a, state_of_0), ("web-1".to_owned(), on_b, state_of_1)];
            until("both hosts have the same endpoints", async || {
                states(a, "web").await == expected && states(b, "web").await == expected
            })
            .await;
        };
        is(EndpointState::Active, EndpointState::Active).await;
        let listed = b.workload_groups().await;
        assert_eq!(listed.iter().map(|group| group.name.as_str()).collect::<Vec<_>>(), ["web"]);
        assert_eq!(listed[0].wg_vip, address_of(a.identity().fabric_id, "web").to_string());

        a.stack_member(&StackMemberReq::DrainIngress("web-1".into())).await.unwrap();
        is(EndpointState::Active, EndpointState::Draining).await;
        a.stack_member(&StackMemberReq::OpenIngress("web-1".into())).await.unwrap();
        is(EndpointState::Active, EndpointState::Active).await;

        b.put_workload_groups(group("web", &["web-1"])).await.unwrap();
        until("the member that left is gone", async || a.groups.members("web") == names(&["web-1"])).await;
        b.put_workload_groups(group("web", &[])).await.unwrap();
        until("the group is gone", async || a.workload_groups().await.is_empty()).await;
    }

    #[tokio::test]
    async fn a_member_is_at_the_host_that_took_its_address_over() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &enrolled_pair(dir.path()).await;
        let id = run(a, dir.path(), 1, "web-0").await;
        b.put_workload_groups(group("web", &["web-0"])).await.unwrap();
        a.stack_member(&StackMemberReq::DrainIngress("web-0".into())).await.unwrap();
        until("it is drained", async || states(b, "web").await[0].2 == EndpointState::Draining).await;

        a.vms.lock().await.remove(&id);
        b.own_vip("web-0").await;
        let expected = [("web-0".to_owned(), Some(b.identity().host_id), EndpointState::Active)];
        until("the drain ended with the move", async || {
            states(a, "web").await == expected && states(b, "web").await == expected
        })
        .await;
    }

    #[tokio::test]
    async fn a_group_and_a_microvm_never_have_one_address() {
        let dir = tempfile::tempdir().unwrap();
        let [a, _b] = &enrolled_pair(dir.path()).await;
        run(a, dir.path(), 1, "web").await;
        for refused in [group("web", &["web-0"]), group("api", &["api"]), group("", &["web"]), group("api", &[""])] {
            assert!(a.put_workload_groups(refused.clone()).await.is_err(), "{refused:?}");
        }
        assert!(a.workload_groups().await.is_empty());
        a.put_workload_groups(group("web", &[])).await.unwrap();

        a.put_workload_groups(group("api", &["web"])).await.unwrap();
        // Neither of these microVMs has started yet.
        a.put_workload_groups(group("db", &["db-0"])).await.unwrap();
        for refused in [group("db-0", &["other"]), group("other", &["db"])] {
            assert!(a.put_workload_groups(refused.clone()).await.is_err(), "{refused:?}");
        }
        assert_eq!(a.workload_groups().await.len(), 2);
        let boot = a.vm_boot_interactive(
            "no-kernel".into(), None, String::new(), 1, 1 << 27, None, None, None, false, Some("api".into()), None, false, false, false, None,
        );
        for refused in [boot.await, a.scale_from("no-template".into(), "api".into()).await] {
            let why = refused.unwrap_err().to_string();
            assert!(why.contains("a workload group is called 'api'"), "{why}");
        }
    }

    #[tokio::test]
    async fn a_host_of_another_fabric_neither_changes_a_group_nor_gets_one() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = &pair_of_two_fabrics(dir.path()).await;
        a.put_workload_groups(group("web", &["web-0"])).await.unwrap();
        let news = ClusterLeaseSyncPayload {
            groups: vec![WorkloadGroup { name: "web".into(), epoch: 9, members: names(&["theirs"]) }],
            ..ClusterLeaseSyncPayload::default()
        };
        let answer = a.merge_cluster_lease_sync(b.identity().host_id, news).await;
        assert!(answer.groups.is_empty());
        assert_eq!(a.groups.members("web"), names(&["web-0"]));
    }
}
