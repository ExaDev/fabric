//! The stacks of a control plane: their releases, the volume snapshots that were taken when a release was left, and the `RootRef` that pins both.
//!
//! [`StackCatalogue`] decides the order in which a rollout, a rollback and a delete touch the members of a stack. What a member is and how it is drained or snapshotted is behind [`StackMembers`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_schema::lease::{
    Digest32, RootRefRecord, StackNodeSpec, StackReleaseSpec, VolumeRollbackPolicy,
};
use fabric_traits::{FabricError, FabricResult, QuorumStore};
use serde::{Deserialize, Serialize};

use crate::ControlQuorum;
use crate::stack_release::StackRolloutRecord;

/// The `root_id` of the `RootRef` records that pin stack releases.
const STACK_ROOT_ID: [u8; 16] = *b"stack-releases/1";

/// The volumes of one member as they were at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSnapshot {
    pub member: String,
    /// The host that took the snapshot and has the volumes.
    pub host: HostId,
    pub root: Digest32,
}

/// What a control plane stores of one stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackRecord {
    pub stack_id: String,
    pub active_epoch: u64,
    pub releases: BTreeMap<u64, StackReleaseSpec>,
    /// By release epoch, the snapshots taken when that release was last left for another one. A record written before snapshots existed has none.
    #[serde(default)]
    pub snapshots: BTreeMap<u64, Vec<VolumeSnapshot>>,
}

impl StackRecord {
    /// The release with this epoch.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] if there is none.
    pub fn release(&self, epoch: u64) -> FabricResult<&StackReleaseSpec> {
        self.releases.get(&epoch).ok_or_else(|| {
            FabricError::NotFound(format!("release {epoch} of stack '{}'", self.stack_id))
        })
    }

    /// The active release.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] if the record names an active epoch that it does not hold.
    pub fn active(&self) -> FabricResult<&StackReleaseSpec> {
        self.release(self.active_epoch)
    }

    fn roots(&self) -> impl Iterator<Item = Digest32> + '_ {
        let artifacts = self
            .releases
            .values()
            .flat_map(|spec| &spec.nodes)
            .map(|node| Digest32(node.artifact_root.root_hash));
        artifacts.chain(self.snapshots.values().flatten().map(|snapshot| snapshot.root))
    }

    /// The names that members of any release have, without repetition.
    fn all_members(&self) -> BTreeSet<String> {
        self.releases.values().flat_map(release_members).collect()
    }
}

/// The names of the members that run `node` of a stack: one per replica.
pub fn member_names(stack_id: &str, node: &StackNodeSpec) -> Vec<String> {
    (0..node.replicas).map(|replica| format!("{stack_id}-{}-{replica}", node.node_id)).collect()
}

/// The name of the workload group of the members that run the node `node_id` of a stack.
pub fn group_name(stack_id: &str, node_id: &str) -> String {
    format!("{stack_id}-{node_id}")
}

/// A group for each node of `releases` of one stack, of which only the nodes of `active` have members.
fn groups_of<'a>(
    releases: impl IntoIterator<Item = &'a StackReleaseSpec>,
    active: Option<&StackReleaseSpec>,
) -> BTreeMap<String, BTreeSet<String>> {
    let nodes = releases.into_iter().flat_map(|spec| spec.nodes.iter().map(move |node| group_name(&spec.stack_id, &node.node_id)));
    let mut groups: BTreeMap<_, _> = nodes.map(|group| (group, BTreeSet::new())).collect();
    for (spec, node) in active.into_iter().flat_map(|spec| spec.nodes.iter().map(move |node| (spec, node))) {
        groups.insert(group_name(&spec.stack_id, &node.node_id), member_names(&spec.stack_id, node).into_iter().collect());
    }
    groups
}

fn release_members(spec: &StackReleaseSpec) -> Vec<String> {
    spec.nodes.iter().flat_map(|node| member_names(&spec.stack_id, node)).collect()
}

/// The members of a stack, by the names that [`member_names`] gives them.
#[async_trait]
pub trait StackMembers: Send + Sync {
    /// Whether the member runs.
    ///
    /// # Errors
    ///
    /// If that cannot be told, for example because the host that holds its lease does not answer.
    async fn is_running(&self, member: &str) -> FabricResult<bool>;

    /// Admit no new frontend connection to a running member, and wait for those that it has to end. Returns whether they all did in the time that the implementation allows. The member stays drained until [`Self::open_ingress`], or until the implementation gives the caller up.
    async fn drain_ingress(&self, member: &str) -> FabricResult<bool>;

    /// Admit frontend connections again.
    async fn open_ingress(&self, member: &str) -> FabricResult<()>;

    /// Have a running member write all it has in memory to its volumes, and take a snapshot of them.
    ///
    /// # Errors
    ///
    /// If the member cannot flush, still writes, or has a volume that a snapshot cannot hold.
    async fn snapshot_volumes(&self, member: &str) -> FabricResult<VolumeSnapshot>;

    /// Put the volumes of a member that does not run back to what the snapshot holds.
    async fn restore_volumes(&self, snapshot: &VolumeSnapshot) -> FabricResult<()>;

    /// Drop a snapshot. Succeeds if there is none.
    async fn forget_snapshot(&self, snapshot: &VolumeSnapshot) -> FabricResult<()>;

    /// Stop a running member and revoke its leases, so that no host starts it again.
    async fn stop(&self, member: &str) -> FabricResult<()>;

    /// Give each of `groups` these members and no others, whether or not they run, and remove those without members. Clients reach a node of the stack by its group.
    async fn put_groups(&self, groups: BTreeMap<String, BTreeSet<String>>) -> FabricResult<()>;
}

/// What [`StackCatalogue::rollback`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackRollback {
    pub to_epoch: u64,
    pub topo_order: Vec<String>,
    /// The members that were stopped. They have to be started again as the release rolled back to has them.
    pub stopped: Vec<String>,
    /// The members whose volumes were restored.
    pub restored: Vec<String>,
}

/// What [`StackCatalogue::delete`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackDeletion {
    pub stopped: Vec<String>,
    /// The roots that nothing pins any more.
    pub unpinned: Vec<Digest32>,
}

/// The stacks of a control plane. See the module documentation.
///
/// Each method changes the catalogue only once all it does to the members has succeeded, and can be called again if it failed or if the process ended in the middle.
#[derive(Debug)]
pub struct StackCatalogue {
    quorum: Arc<ControlQuorum>,
    stacks: BTreeMap<String, StackRecord>,
    root_ref: RootRefRecord,
}

impl StackCatalogue {
    /// Take over the records that a control plane stored. `root_ref` is the last one it stored, if any.
    pub async fn restore(
        quorum: Arc<ControlQuorum>,
        records: Vec<StackRecord>,
        root_ref: Option<RootRefRecord>,
    ) -> FabricResult<Self> {
        let mut stacks = BTreeMap::new();
        for record in records {
            quorum.restore_stack(&record)?;
            stacks.insert(record.stack_id.clone(), record);
        }
        let known = root_ref.is_some();
        let root_ref = root_ref.unwrap_or_else(|| RootRefRecord::new(STACK_ROOT_ID));
        if known {
            quorum.append_root_ref(root_ref.clone()).await?;
        }
        let mut catalogue = Self { quorum, stacks, root_ref };
        // The process that stored the records may have ended before it stored the RootRef that belongs to them.
        catalogue.fold_root_ref().await?;
        Ok(catalogue)
    }

    /// The record of a stack.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] if there is no such stack.
    pub fn stack(&self, stack_id: &str) -> FabricResult<&StackRecord> {
        self.stacks
            .get(stack_id)
            .ok_or_else(|| FabricError::NotFound(format!("stack '{stack_id}'")))
    }

    /// The `RootRef` record that pins every release and every snapshot of the catalogue.
    pub fn root_ref(&self) -> &RootRefRecord {
        &self.root_ref
    }

    /// Roll out a release, the first of a stack or one that follows its active release.
    ///
    /// If a node of both has [`VolumeRollbackPolicy::SnapshotBeforeCutover`] in the new release, frontend ingress of the whole stack is drained, then the volumes of the members of each such node are flushed and snapshotted, and only then does the new release become the active one, with a workload group for each of its nodes. Whatever fails on the way leaves the old release active. Ingress is open again when this returns.
    pub async fn upgrade(
        &mut self,
        members: &dyn StackMembers,
        spec: StackReleaseSpec,
        candidates: &[HostId],
        now_boot: BootTime,
        local_epoch_e_expiry_ms: u64,
    ) -> FabricResult<StackRolloutRecord> {
        self.quorum.begin_stack_upgrade(&spec, candidates, now_boot, local_epoch_e_expiry_ms)?;
        let record = self.stacks.get(&spec.stack_id);
        let prepared = async {
            let left = match record {
                None => None,
                Some(record) => {
                    let snapshots = snapshot_before_cutover(members, record.active()?, &spec).await?;
                    Some((record.active_epoch, snapshots))
                }
            };
            let earlier = record.into_iter().flat_map(|record| record.releases.values());
            members.put_groups(groups_of(earlier, Some(&spec))).await?;
            Ok::<_, FabricError>(left)
        };
        let left = match prepared.await {
            Ok(left) => left,
            Err(e) => {
                self.quorum.abort_stack_upgrade(&spec)?;
                return Err(e);
            }
        };

        let rollout = self.quorum.commit_stack_upgrade(&spec.stack_id, spec.release_epoch)?;
        self.quorum.pin_stack_release(&spec.stack_id, spec.release_epoch).await?;
        let record = self.stacks.entry(spec.stack_id.clone()).or_insert_with(|| StackRecord {
            stack_id: spec.stack_id.clone(),
            active_epoch: spec.release_epoch,
            releases: BTreeMap::new(),
            snapshots: BTreeMap::new(),
        });
        if let Some((epoch, snapshots)) = left {
            record.snapshots.insert(epoch, snapshots);
        }
        record.active_epoch = spec.release_epoch;
        record.releases.insert(spec.release_epoch, spec);
        self.fold_root_ref().await?;
        Ok(rollout)
    }

    /// Make an earlier release the active one again. `to_epoch` is the one before the active release if it is `None`.
    ///
    /// If a node has [`VolumeRollbackPolicy::SnapshotBeforeCutover`] in the active release, ingress is drained, the members of the stack are stopped and their leases revoked, and the volumes go back to what they were when the earlier release was left.
    ///
    /// # Errors
    ///
    /// [`FabricError::NotFound`] if there is no such release, or no snapshot of a member that needs one. Nothing is stopped then.
    pub async fn rollback(
        &mut self,
        members: &dyn StackMembers,
        stack_id: &str,
        to_epoch: Option<u64>,
    ) -> FabricResult<StackRollback> {
        let record = self.stack(stack_id)?;
        let active = record.active()?;
        let to_epoch = match to_epoch {
            Some(epoch) => epoch,
            None => *record.releases.range(..record.active_epoch).next_back().ok_or_else(|| {
                FabricError::NotFound(format!("no release before the active one of stack '{stack_id}'"))
            })?.0,
        };
        let target = record.release(to_epoch)?.clone();
        let topo_order = target.validate_acyclic()?;

        let mut snapshots = Vec::new();
        for name in snapshotted_nodes(&target, active).flat_map(|node| member_names(stack_id, node)) {
            let snapshot = record
                .snapshots
                .get(&to_epoch)
                .and_then(|all| all.iter().find(|snapshot| snapshot.member == name))
                .ok_or_else(|| {
                    FabricError::NotFound(format!(
                        "no volume snapshot of '{name}' from when release {to_epoch} was left"
                    ))
                })?;
            snapshots.push(snapshot.clone());
        }
        let stopped = if snapshots.is_empty() {
            Vec::new()
        } else {
            stop_all(members, &record.all_members()).await?
        };
        for snapshot in &snapshots {
            members.restore_volumes(snapshot).await?;
        }
        members.put_groups(groups_of(record.releases.values(), Some(&target))).await?;

        self.quorum.restore_stack(&StackRecord { active_epoch: to_epoch, ..record.clone() })?;
        let record = self
            .stacks
            .get_mut(stack_id)
            .ok_or_else(|| FabricError::NotFound(format!("stack '{stack_id}'")))?;
        record.active_epoch = to_epoch;
        self.fold_root_ref().await?;
        Ok(StackRollback {
            to_epoch,
            topo_order,
            stopped,
            restored: snapshots.into_iter().map(|snapshot| snapshot.member).collect(),
        })
    }

    /// Fork the active release of a stack into a new stack, without its secrets.
    ///
    /// # Errors
    ///
    /// [`FabricError::InvalidState`] if there is a stack with the new name.
    pub async fn fork(
        &mut self,
        members: &dyn StackMembers,
        stack_id: &str,
        new_stack_id: &str,
        candidates: &[HostId],
        now_boot: BootTime,
        local_epoch_e_expiry_ms: u64,
    ) -> FabricResult<StackRolloutRecord> {
        if self.stacks.contains_key(new_stack_id) {
            return Err(FabricError::InvalidState(format!("stack '{new_stack_id}' exists")));
        }
        let forked = ControlQuorum::fork_stack_release(self.stack(stack_id)?.active()?, new_stack_id);
        self.upgrade(members, forked, candidates, now_boot, local_epoch_e_expiry_ms).await
    }

    /// Delete a stack: drain and stop its members, revoke their leases, drop its snapshots, and unpin its releases from `RootRef`. A root that another stack has too stays pinned.
    pub async fn delete(
        &mut self,
        members: &dyn StackMembers,
        stack_id: &str,
    ) -> FabricResult<StackDeletion> {
        let record = self.stack(stack_id)?;
        let stopped = stop_all(members, &record.all_members()).await?;
        for snapshot in record.snapshots.values().flatten() {
            members.forget_snapshot(snapshot).await?;
        }
        members.put_groups(groups_of(record.releases.values(), None)).await?;
        self.quorum.forget_stack(stack_id)?;
        let roots: BTreeSet<Digest32> = record.roots().collect();
        self.stacks.remove(stack_id);
        self.fold_root_ref().await?;
        let pinned = &self.root_ref.folded_roots;
        let unpinned = roots.into_iter().filter(|root| !pinned.contains(root)).collect();
        Ok(StackDeletion { stopped, unpinned })
    }

    /// Append a `RootRef` record if the last one does not pin what the catalogue holds.
    async fn fold_root_ref(&mut self) -> FabricResult<()> {
        let roots: BTreeSet<Digest32> =
            self.stacks.values().flat_map(StackRecord::roots).collect();
        let Some(next) = self.root_ref.followed_by(roots) else { return Ok(()) };
        self.quorum.append_root_ref(next.clone()).await?;
        self.root_ref = next;
        Ok(())
    }
}

/// The nodes of the release `left` whose volumes `entered` wants snapshotted. A node that only `entered` has holds nothing yet.
fn snapshotted_nodes<'a>(
    left: &'a StackReleaseSpec,
    entered: &'a StackReleaseSpec,
) -> impl Iterator<Item = &'a StackNodeSpec> {
    left.nodes.iter().filter(|node| {
        entered.nodes.iter().any(|next| {
            next.node_id == node.node_id
                && next.volume_rollback == VolumeRollbackPolicy::SnapshotBeforeCutover
        })
    })
}

async fn running(
    members: &dyn StackMembers,
    names: impl IntoIterator<Item = String>,
) -> FabricResult<Vec<String>> {
    let mut running = Vec::new();
    for name in names {
        if members.is_running(&name).await? {
            running.push(name);
        }
    }
    Ok(running)
}

async fn snapshot_before_cutover(
    members: &dyn StackMembers,
    active: &StackReleaseSpec,
    next: &StackReleaseSpec,
) -> FabricResult<Vec<VolumeSnapshot>> {
    let wanted: Vec<String> = snapshotted_nodes(active, next)
        .flat_map(|node| member_names(&active.stack_id, node))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let running = running(members, release_members(active)).await?;
    if let Some(missing) = wanted.iter().find(|name| !running.contains(name)) {
        return Err(FabricError::NotFound(format!(
            "'{missing}' does not run, so its volumes cannot be snapshotted before cutover"
        )));
    }

    let taken = async {
        for name in &running {
            if !members.drain_ingress(name).await? {
                return Err(FabricError::InvalidState(format!(
                    "'{name}' still has frontend connections"
                )));
            }
        }
        let mut snapshots = Vec::new();
        for name in &wanted {
            snapshots.push(members.snapshot_volumes(name).await?);
        }
        Ok(snapshots)
    }
    .await;
    let mut opened = Ok(());
    for name in &running {
        opened = opened.and(members.open_ingress(name).await);
    }
    let snapshots = taken?;
    opened.map(|()| snapshots)
}

/// Drain and then stop those of `names` that run. A connection that outlasts the drain ends with its member.
async fn stop_all(
    members: &dyn StackMembers,
    names: &BTreeSet<String>,
) -> FabricResult<Vec<String>> {
    let running = running(members, names.iter().cloned()).await?;
    for name in &running {
        members.drain_ingress(name).await?;
    }
    for name in &running {
        members.stop(name).await?;
    }
    Ok(running)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use fabric_schema::lease::SecretHandlingPolicy;
    use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};

    use super::*;

    const HOST: HostId = HostId([1; 32]);

    /// Members that note what is done to them, in order.
    #[derive(Default)]
    struct Recorded {
        calls: Mutex<Vec<String>>,
        stopped: Mutex<BTreeSet<String>>,
        groups: Mutex<BTreeMap<String, BTreeSet<String>>>,
        /// The call that fails.
        broken: Option<&'static str>,
        /// The member whose connections do not end.
        busy: Option<&'static str>,
    }

    impl Recorded {
        fn note(&self, what: &str, member: &str) -> FabricResult<()> {
            let call = format!("{what} {member}");
            let broken = self.broken == Some(call.as_str());
            self.calls.lock().unwrap().push(call);
            if broken { Err(FabricError::Transport("broken".into())) } else { Ok(()) }
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.calls.lock().unwrap())
        }

        /// The members of each group, in one line.
        fn groups(&self) -> Vec<String> {
            let groups = self.groups.lock().unwrap();
            groups.iter().map(|(name, members)| format!("{name}: {}", Vec::from_iter(members.clone()).join(" "))).collect()
        }
    }

    #[async_trait]
    impl StackMembers for Recorded {
        async fn is_running(&self, member: &str) -> FabricResult<bool> {
            Ok(!self.stopped.lock().unwrap().contains(member))
        }
        async fn drain_ingress(&self, member: &str) -> FabricResult<bool> {
            self.note("drain", member)?;
            Ok(self.busy != Some(member))
        }
        async fn open_ingress(&self, member: &str) -> FabricResult<()> {
            self.note("open", member)
        }
        async fn snapshot_volumes(&self, member: &str) -> FabricResult<VolumeSnapshot> {
            self.note("snapshot", member)?;
            let root = Digest32(*blake3::hash(member.as_bytes()).as_bytes());
            Ok(VolumeSnapshot { member: member.into(), host: HOST, root })
        }
        async fn restore_volumes(&self, snapshot: &VolumeSnapshot) -> FabricResult<()> {
            self.note("restore", &snapshot.member)
        }
        async fn forget_snapshot(&self, snapshot: &VolumeSnapshot) -> FabricResult<()> {
            self.note("forget", &snapshot.member)
        }
        async fn stop(&self, member: &str) -> FabricResult<()> {
            self.note("stop", member)?;
            self.stopped.lock().unwrap().insert(member.into());
            Ok(())
        }
        async fn put_groups(&self, groups: BTreeMap<String, BTreeSet<String>>) -> FabricResult<()> {
            if self.broken == Some("groups") {
                return Err(FabricError::Transport("broken".into()));
            }
            let mut held = self.groups.lock().unwrap();
            held.extend(groups);
            held.retain(|_, members| !members.is_empty());
            Ok(())
        }
    }

    fn node(id: &str, artifact: u8, replicas: u32, volume_rollback: VolumeRollbackPolicy) -> StackNodeSpec {
        StackNodeSpec {
            node_id: id.into(),
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
            artifact_root: ArtifactRoot {
                root_hash: [artifact; 32],
                media_type: MediaType(MediaType::RAW_CAS_DIR.into()),
                size_bytes: 1,
                manifest_cbor: vec![0xA0],
                boot_payload: None,
                extra: BTreeMap::new(),
            },
            replicas,
            volume_rollback,
            secret_policy: SecretHandlingPolicy::ForkStrip,
            extra: BTreeMap::new(),
        }
    }

    /// `db` with snapshots and two replicas, and `web` without.
    fn release(stack_id: &str, epoch: u64, db: u8, web: u8) -> StackReleaseSpec {
        StackReleaseSpec {
            stack_id: stack_id.into(),
            release_epoch: epoch,
            membership_epoch: 1,
            nodes: vec![
                node("db", db, 2, VolumeRollbackPolicy::SnapshotBeforeCutover),
                node("web", web, 1, VolumeRollbackPolicy::RetainAcrossRollout),
            ],
            edges: Vec::new(),
        }
    }

    async fn catalogue(records: Vec<StackRecord>, root_ref: Option<RootRefRecord>) -> StackCatalogue {
        let quorum = Arc::new(ControlQuorum::new(HOST, vec![HOST], BTreeMap::new()));
        StackCatalogue::restore(quorum, records, root_ref).await.unwrap()
    }

    async fn up(
        catalogue: &mut StackCatalogue,
        members: &Recorded,
        spec: StackReleaseSpec,
    ) -> FabricResult<StackRolloutRecord> {
        catalogue.upgrade(members, spec, &[HOST], BootTime::from_millis(1), 1_000).await
    }

    fn pinned(catalogue: &StackCatalogue, artifact: u8) -> bool {
        catalogue.root_ref().folded_roots.contains(&Digest32([artifact; 32]))
    }

    #[tokio::test]
    async fn an_upgrade_drains_everything_before_it_takes_the_first_snapshot() {
        let mut stacks = catalogue(Vec::new(), None).await;
        let members = Recorded::default();
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        // The first release has no volumes to keep.
        assert!(members.take().is_empty());

        up(&mut stacks, &members, release("shop", 2, 0xd2, 0xe2)).await.unwrap();
        let expected = [
            "drain shop-db-0",
            "drain shop-db-1",
            "drain shop-web-0",
            "snapshot shop-db-0",
            "snapshot shop-db-1",
            "open shop-db-0",
            "open shop-db-1",
            "open shop-web-0",
        ];
        assert_eq!(members.take(), expected);
        let record = stacks.stack("shop").unwrap();
        assert_eq!(record.active_epoch, 2);
        assert_eq!(record.snapshots[&1].len(), 2);
        for snapshot in &record.snapshots[&1] {
            assert!(stacks.root_ref().folded_roots.contains(&snapshot.root));
        }
        assert!(stacks.quorum.is_stack_release_pinned("shop", 2).unwrap());
    }

    #[tokio::test]
    async fn each_node_of_the_active_release_is_a_workload_group() {
        let mut stacks = catalogue(Vec::new(), None).await;
        let members = Recorded::default();
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        up(&mut stacks, &members, release("blog", 1, 0xb1, 0xe1)).await.unwrap();
        let blog = ["blog-db: blog-db-0 blog-db-1", "blog-web: blog-web-0"];
        let first = ["shop-db: shop-db-0 shop-db-1", "shop-web: shop-web-0"];
        assert_eq!(members.groups(), [blog, first].concat());

        // The next release has one replica more of a node, and another node in place of the other one.
        let mut next = release("shop", 2, 0xd1, 0xe1);
        next.nodes[0].replicas = 3;
        next.nodes[1].node_id = "api".into();
        let refused = Recorded { broken: Some("groups"), ..Recorded::default() };
        up(&mut stacks, &refused, next.clone()).await.unwrap_err();
        assert_eq!(stacks.stack("shop").unwrap().active_epoch, 1);
        // A release that was given up has used its number.
        next.release_epoch = 3;
        up(&mut stacks, &members, next).await.unwrap();
        let second = ["shop-api: shop-api-0", "shop-db: shop-db-0 shop-db-1 shop-db-2"];
        assert_eq!(members.groups(), [blog, second].concat());

        stacks.rollback(&members, "shop", None).await.unwrap();
        assert_eq!(members.groups(), [blog, first].concat());
        stacks.delete(&members, "shop").await.unwrap();
        assert_eq!(members.groups(), blog);
        stacks.fork(&members, "blog", "shop", &[HOST], BootTime::from_millis(1), 1_000).await.unwrap();
        assert_eq!(members.groups(), [blog, first].concat());
    }

    #[tokio::test]
    async fn a_node_that_asks_for_no_snapshot_is_left_alone() {
        let mut stacks = catalogue(Vec::new(), None).await;
        let members = Recorded::default();
        let policies = [VolumeRollbackPolicy::RetainAcrossRollout, VolumeRollbackPolicy::RollbackWithStack];
        for (epoch, policy) in (1..).zip(policies) {
            let mut spec = release("shop", epoch, 0xd1, 0xe1);
            spec.nodes[0].volume_rollback = policy;
            up(&mut stacks, &members, spec).await.unwrap();
        }
        stacks.rollback(&members, "shop", None).await.unwrap();
        assert!(members.take().is_empty());
        assert_eq!(stacks.stack("shop").unwrap().active_epoch, 1);
    }

    #[tokio::test]
    async fn an_upgrade_that_cannot_take_its_snapshots_leaves_the_old_release_active() {
        let member = "shop-db-1";
        let failures = [
            Recorded { broken: Some("drain shop-web-0"), ..Recorded::default() },
            Recorded { broken: Some("snapshot shop-db-1"), ..Recorded::default() },
            Recorded { busy: Some("shop-web-0"), ..Recorded::default() },
            Recorded { stopped: Mutex::new([member.to_string()].into()), ..Recorded::default() },
        ];
        for members in failures {
            let mut stacks = catalogue(Vec::new(), None).await;
            up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
            up(&mut stacks, &members, release("shop", 2, 0xd2, 0xe2)).await.unwrap_err();
            let record = stacks.stack("shop").unwrap();
            assert_eq!(record.active_epoch, 1);
            assert!(record.snapshots.is_empty());
            assert!(!pinned(&stacks, 0xd2));
            let calls = members.take();
            // Every member that was drained takes connections again.
            for call in calls.iter().filter_map(|call| call.strip_prefix("drain ")) {
                assert!(calls.contains(&format!("open {call}")), "{call} in {calls:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_rollback_stops_the_members_before_it_restores_their_volumes() {
        let mut stacks = catalogue(Vec::new(), None).await;
        let members = Recorded { busy: Some("shop-web-0"), ..Recorded::default() };
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        up(&mut stacks, &Recorded::default(), release("shop", 2, 0xd2, 0xe2)).await.unwrap();

        let done = stacks.rollback(&members, "shop", None).await.unwrap();
        assert_eq!(done.to_epoch, 1);
        let expected = [
            "drain shop-db-0",
            "drain shop-db-1",
            "drain shop-web-0",
            "stop shop-db-0",
            "stop shop-db-1",
            "stop shop-web-0",
            "restore shop-db-0",
            "restore shop-db-1",
        ];
        assert_eq!(members.take(), expected);
        assert_eq!(stacks.stack("shop").unwrap().active_epoch, 1);
        // The release that was left can be rolled out again.
        members.stopped.lock().unwrap().clear();
        up(&mut stacks, &Recorded::default(), release("shop", 2, 0xd3, 0xe2)).await.unwrap();
    }

    #[tokio::test]
    async fn a_rollback_without_the_snapshot_it_needs_stops_nothing() {
        let mut stacks = catalogue(Vec::new(), None).await;
        let members = Recorded::default();
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        up(&mut stacks, &members, release("shop", 2, 0xd2, 0xe2)).await.unwrap();
        members.take();
        let mut record = stacks.stack("shop").unwrap().clone();
        record.snapshots.clear();
        let mut stacks = catalogue(vec![record], None).await;
        let refused = stacks.rollback(&members, "shop", None).await;
        assert!(matches!(refused, Err(FabricError::NotFound(_))));
        assert!(members.take().is_empty());
        assert_eq!(stacks.stack("shop").unwrap().active_epoch, 2);
    }

    #[tokio::test]
    async fn a_delete_unpins_what_no_other_stack_has() {
        let members = Recorded::default();
        let mut stacks = catalogue(Vec::new(), None).await;
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        up(&mut stacks, &members, release("shop", 2, 0xd2, 0xe1)).await.unwrap();
        up(&mut stacks, &members, release("blog", 1, 0xb1, 0xe1)).await.unwrap();
        members.take();
        // As after a restart of the control plane.
        let records = ["shop", "blog"].map(|id| stacks.stack(id).unwrap().clone());
        let snapshots = records[0].snapshots[&1].clone();
        let before = stacks.root_ref().clone();
        let mut stacks = catalogue(records.to_vec(), Some(before.clone())).await;
        assert_eq!(stacks.root_ref(), &before);

        let deleted = stacks.delete(&members, "shop").await.unwrap();
        assert_eq!(deleted.stopped, ["shop-db-0", "shop-db-1", "shop-web-0"]);
        let mut unpinned = vec![Digest32([0xd1; 32]), Digest32([0xd2; 32])];
        unpinned.extend(snapshots.iter().map(|snapshot| snapshot.root));
        unpinned.sort();
        assert_eq!(deleted.unpinned, unpinned);
        assert!(pinned(&stacks, 0xe1) && pinned(&stacks, 0xb1));
        assert_eq!(stacks.root_ref().gc_epoch, before.gc_epoch + 1);
        assert_eq!(stacks.quorum.latest_root_ref().as_ref(), Some(stacks.root_ref()));
        assert!(stacks.stack("shop").is_err());
        assert!(!stacks.quorum.is_stack_release_pinned("shop", 2).unwrap());
        assert!(stacks.quorum.is_stack_release_pinned("blog", 1).unwrap());
        let calls = members.take();
        assert_eq!(calls[6..], ["forget shop-db-0", "forget shop-db-1"]);
    }

    #[tokio::test]
    async fn a_fork_pins_its_own_release_and_takes_no_name_that_is_in_use() {
        let members = Recorded::default();
        let mut stacks = catalogue(Vec::new(), None).await;
        up(&mut stacks, &members, release("shop", 1, 0xd1, 0xe1)).await.unwrap();
        let now = BootTime::from_millis(1);
        stacks.fork(&members, "shop", "preview", &[HOST], now, 1_000).await.unwrap();
        assert!(stacks.fork(&members, "shop", "preview", &[HOST], now, 1_000).await.is_err());
        stacks.delete(&members, "shop").await.unwrap();
        assert!(pinned(&stacks, 0xd1));
    }
}
