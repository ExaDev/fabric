//! Owners of the addresses of virtual machines, and which peers may therefore send from an address through a tunnel.

use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", test))]
use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use ed25519_dalek::VerifyingKey;
use fabric_schema::cose::CoseSignEnvelope;
use fabric_schema::identity::{
    EndpointRecord, EndpointState, EntityId, FabricId, FaultDomainTuple, HostId, MemberId,
};
use fabric_traits::{FabricResult, WgVipController};
use overwire::{OverwireController, VipMovedRecord, VipOwners, derive_vm_vip};
use tokio::sync::{Mutex, watch};

/// The one place where the owner of an address changes.
///
/// Two answers are kept apart. Where to send a request for a virtual machine is a hint: any peer may give it, and a wrong one costs a failed attempt. Whose packets may carry the address is a permission, which [`OverwireController`] holds and the filter of the tunnel enforces: only the owner itself gives it, or this host for an address that was its own.
pub(crate) struct VipDirectory {
    fabric_id: FabricId,
    local: HostId,
    controller: OverwireController,
    state: Mutex<State>,
    /// Told of every change of what the controller admits.
    changed: watch::Sender<()>,
}

#[derive(Default)]
struct State {
    owners: VipOwners,
    /// Owner whose packets the controller admits for each virtual machine, and the epoch of that.
    admitted: BTreeMap<String, (HostId, u64)>,
    /// The latest epoch under which a peer said that this host owns a virtual machine that it did not claim.
    offered: BTreeMap<String, u64>,
    /// The underlays that the controller knows of each host.
    #[cfg(any(target_os = "linux", test))]
    underlays: BTreeSet<(HostId, FabricId, String)>,
}

/// A WireGuard interface, on which each host has one address.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct Underlay<'a> {
    pub(crate) id: &'a str,
    /// The fabric of the host, from whose id its address on the interface is derived.
    pub(crate) fabric: FabricId,
    pub(crate) iface: &'a str,
    pub(crate) wg_mtu: u16,
    /// MTU of the tunnel above it.
    pub(crate) inner_mtu: u16,
}

impl VipDirectory {
    pub(crate) fn new(fabric_id: FabricId, local: HostId, controller: OverwireController) -> Self {
        Self {
            fabric_id,
            local,
            controller,
            state: Mutex::default(),
            changed: watch::Sender::default(),
        }
    }

    /// The host to ask for `vm_name`, as far as this host knows.
    pub(crate) async fn owner(&self, vm_name: &str) -> Option<VipMovedRecord> {
        self.state.lock().await.owners.get(vm_name).cloned()
    }

    pub(crate) async fn records(&self) -> Vec<VipMovedRecord> {
        self.state.lock().await.owners.iter().cloned().collect()
    }

    /// Makes this host, called `node`, the owner of `vm_name` from now on. The epoch of the returned record is above `lease_epoch` and above that of the owner before, so it is also the epoch for the new lease.
    pub(crate) async fn take_over(
        &self,
        vm_name: &str,
        node: &str,
        lease_epoch: u64,
    ) -> VipMovedRecord {
        let mut state = self.state.lock().await;
        let known = state.epoch(vm_name).max(lease_epoch);
        let record = self.record(vm_name, self.local, node, known.saturating_add(1));
        self.set(&mut state, record.clone(), true).await;
        record
    }

    /// Says again that this host owns `vm_name`, under the epoch of the lease that it holds.
    pub(crate) async fn keep(&self, vm_name: &str, node: &str, lease_epoch: u64) {
        let record = self.record(vm_name, self.local, node, lease_epoch);
        self.set(&mut *self.state.lock().await, record, true).await;
    }

    /// Takes note that `vm_name` went to `to`, called `node`, unless this host knows that already. A host that owned the address admits the new owner at once, any other waits until the new owner speaks for itself.
    pub(crate) async fn moved(&self, vm_name: &str, to: HostId, node: &str) {
        let mut state = self.state.lock().await;
        let held = state.owners.get(vm_name).map(|held| held.owner_host_id);
        if held == Some(to) {
            return;
        }
        let epoch = state.epoch(vm_name).saturating_add(1);
        let record = self.record(vm_name, to, node, epoch);
        self.set(&mut state, record, held == Some(self.local)).await;
    }

    /// Whether [`Self::merge`] would let `sender` send from the address in `record`, which it could not do before.
    pub(crate) async fn would_admit(&self, sender: HostId, record: &VipMovedRecord) -> bool {
        let state = self.state.lock().await;
        let admitted = state.admitted.get(&record.vm_name);
        record.owner_host_id == sender
            && sender != self.local
            && admitted.is_none_or(|(owner, epoch)| *owner != sender && record.epoch > *epoch)
    }

    /// Takes `record` for where to send a request only.
    pub(crate) async fn hear(&self, record: VipMovedRecord) {
        self.set(&mut *self.state.lock().await, record, false).await;
    }

    /// The host that may send from the address of `vm_name`.
    #[cfg(test)]
    pub(crate) async fn admitted(&self, vm_name: &str) -> Option<HostId> {
        self.state.lock().await.admitted.get(vm_name).map(|(owner, _)| *owner)
    }

    /// Takes the records that `sender` signed for, its own and those it only passes on.
    pub(crate) async fn merge(&self, sender: HostId, records: Vec<VipMovedRecord>) {
        let mut state = self.state.lock().await;
        for record in records {
            let owner = record.owner_host_id;
            // This host passes on under its own signature whatever is here, so a peer must not be able to make it claim an address. It only learns the epoch, which the host that gives the address away chose, and claims it under a later one.
            let owned = state
                .owners
                .get(&record.vm_name)
                .map(|held| held.owner_host_id);
            if owner == self.local && owned != Some(self.local) {
                let heard = state.offered.entry(record.vm_name).or_default();
                *heard = record.epoch.max(*heard);
                continue;
            }
            self.set(&mut state, record, owner == sender).await;
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn controller(&self) -> &OverwireController {
        &self.controller
    }

    /// Changes whenever the controller admits other packets than before, except when a time limit ends.
    #[cfg(target_os = "linux")]
    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// The address of `host`, which is of the fabric `fabric`, on an underlay. WireGuard authenticates the host by it.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn underlay_ula(&self, (host, fabric): (HostId, FabricId), underlay_id: &str) -> Ipv6Addr {
        self.controller.derive_ula_ip(fabric, host, underlay_id)
    }

    /// Lets the packets of `host` come through `underlay` too, from the addresses that it owns now and later. A host of another fabric owns none here, and sends only from those of a `PeeringGrant`.
    ///
    /// # Errors
    ///
    /// When the interface is not named as a WireGuard interface is, or an MTU is too small for the tunnel.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn bind_underlay(
        &self,
        host: HostId,
        underlay: Underlay<'_>,
    ) -> FabricResult<()> {
        let mut state = self.state.lock().await;
        let key = (host, underlay.fabric, underlay.id.to_owned());
        if state.underlays.contains(&key) {
            return Ok(());
        }
        let Underlay {
            id,
            fabric,
            iface,
            wg_mtu,
            inner_mtu,
        } = underlay;
        let bound = self
            .controller
            .bind_foreign_underlay_peer(fabric, host, id, iface, wg_mtu, inner_mtu)?;
        // The controller gives an address only the underlays that the owner has at that time.
        for (vm_name, (owner, _)) in &state.admitted {
            if *owner == host && fabric == self.fabric_id {
                let (wg_vip, _) = derive_vm_vip(self.fabric_id, vm_name);
                self.controller
                    .associate_vip(bound.peer_underlay_ula, wg_vip)?;
            }
        }
        state.underlays.insert(key);
        self.changed.send_replace(());
        Ok(())
    }

    /// Lets the one of `signers` whose fabric owns the address of the `PeeringGrant` in `envelope` send from it until the grant expires.
    ///
    /// # Errors
    ///
    /// When a signature is missing, the grant expired at `now_ms`, or it does not name the fabric of this host.
    pub(crate) fn install_peering_grant(
        &self,
        envelope: &CoseSignEnvelope,
        signers: [(HostId, VerifyingKey); 2],
        now_ms: u64,
    ) -> FabricResult<()> {
        let hosts = signers.map(|(host, _)| host);
        self.controller
            .install_peering_grant(envelope, &signers.into(), &hosts, now_ms)?;
        self.changed.send_replace(());
        Ok(())
    }

    /// Withdraws a grant that [`Self::install_peering_grant`] installed. One that is not installed is no error.
    pub(crate) fn remove_peering_grant(&self, grant_id: [u8; 16]) -> FabricResult<()> {
        self.controller.remove_peering_grant(grant_id)?;
        self.changed.send_replace(());
        Ok(())
    }

    fn record(&self, vm_name: &str, owner: HostId, node: &str, epoch: u64) -> VipMovedRecord {
        let (wg_vip, nat46_v4) = derive_vm_vip(self.fabric_id, vm_name);
        VipMovedRecord {
            vm_name: vm_name.to_owned(),
            wg_vip: wg_vip.to_string(),
            nat46_v4: nat46_v4.to_string(),
            owner_host_id: owner,
            owner_node: node.to_owned(),
            epoch,
        }
    }

    /// `vouched` says that the owner itself, or the owner before it, is the source of `record`.
    async fn set(&self, state: &mut State, record: VipMovedRecord, vouched: bool) {
        if vouched {
            if let Err(error) = self.admit(state, &record).await {
                eprintln!(
                    "fabricd: cannot admit the packets of '{}': {error}",
                    record.vm_name
                );
            }
        }
        state.owners.apply_vip_moved(record);
    }

    /// Lets only the owner in `record` send from the address, unless an owner of the same or a later epoch is admitted. A host of another fabric cannot become the owner. An address of another fabric is not admitted, because this one has another for the same name. When two hosts claim an address under one epoch, the first stays admitted until one of them claims it again.
    async fn admit(&self, state: &mut State, record: &VipMovedRecord) -> FabricResult<()> {
        let (owner, epoch) = (record.owner_host_id, record.epoch);
        #[cfg(any(target_os = "linux", test))]
        if state.underlays.iter().any(|(host, fabric, _)| *host == owner && *fabric != self.fabric_id) {
            return Ok(());
        }
        let before = state.admitted.get(&record.vm_name).copied();
        if before.is_some_and(|(_, admitted)| epoch <= admitted) {
            return Ok(());
        }
        let (wg_vip, _) = derive_vm_vip(self.fabric_id, &record.vm_name);
        if record.wg_vip != wg_vip.to_string() {
            return Ok(());
        }
        let entity = entity_of(wg_vip);
        if before.is_none_or(|(admitted, _)| admitted != owner) {
            let endpoint = EndpointRecord {
                wg_vip: wg_vip.octets(),
                host_id: owner,
                // The virtual machine is the only one behind its address.
                member_id: MemberId(entity.0),
                // The handoff below makes it active.
                state: EndpointState::Dormant,
                epoch: 0,
                weight: 1,
                fault_domain: FaultDomainTuple {
                    site: String::new(),
                    host: record.owner_node.clone(),
                    rack_or_switch: None,
                    shared_domain_id: None,
                    asn: None,
                },
            };
            self.controller
                .bind_named_endpoint(None, endpoint, entity)?;
        }
        self.controller.handoff_vip(entity, owner, epoch).await?;
        if owner == self.local {
            // Peers that have not heard of the move still send to the host before, which forwards their packets here.
            self.controller.notify_vip_moved(entity, wg_vip).await?;
        }
        state
            .admitted
            .insert(record.vm_name.clone(), (owner, epoch));
        self.changed.send_replace(());
        Ok(())
    }
}

impl State {
    /// The latest epoch of any owner that this host heard of, or 0, which is below that of every owner.
    fn epoch(&self, vm_name: &str) -> u64 {
        let held = self.owners.get(vm_name).map_or(0, |held| held.epoch);
        let offered = self.offered.get(vm_name).copied().unwrap_or(0);
        held.max(offered)
    }
}

/// Name under which the controller knows the virtual machine that has `wg_vip`.
fn entity_of(wg_vip: Ipv6Addr) -> EntityId {
    EntityId(*blake3::hash(&wg_vip.octets()).as_bytes())
}

#[cfg(test)]
mod tests {
    use fabric_schema::identity::derive_underlay_ula;
    use overwire::{IngressPacket, TunnelAdmitVerdict};

    use super::*;

    const FABRIC: FabricId = FabricId([0xfa, 0xb0, 1, 2, 3]);
    const A: HostId = HostId([0xa; 32]);
    const B: HostId = HostId([0xb; 32]);
    const C: HostId = HostId([0xc; 32]);
    const VM: &str = "web";

    /// What `local` knows, with a tunnel to every host.
    fn directory(local: HostId) -> VipDirectory {
        let controller = OverwireController::new(FABRIC, local, "test");
        for host in [A, B, C] {
            bind(&controller, host);
        }
        VipDirectory::new(FABRIC, local, controller)
    }

    fn bind(controller: &OverwireController, host: HostId) {
        controller
            .bind_underlay_peer(host, "wired", "wg-wired", 1420, 1380)
            .unwrap();
    }

    fn vip(vm_name: &str) -> Ipv6Addr {
        derive_vm_vip(FABRIC, vm_name).0
    }

    /// Decision about a packet from the tunnel to `sender`, from the address of `from` to that of `to`.
    fn verdict(
        vips: &VipDirectory,
        sender: HostId,
        from: &str,
        to: &str,
    ) -> Option<TunnelAdmitVerdict> {
        let packet = IngressPacket {
            ingress_iface: "wg-wired",
            ip_proto: overwire::IPPROTO_IPV6_ENCAP,
            outer_src_ula: derive_underlay_ula(vips.fabric_id, &sender, "wired"),
            inner_src_wg_vip: derive_vm_vip(vips.fabric_id, from).0,
            inner_dst_wg_vip: derive_vm_vip(vips.fabric_id, to).0,
        };
        vips.controller.evaluate_ingress(&packet, 0).ok()
    }

    /// The hosts whose packets may carry the address of [`VM`], by the decision and by the rules of the filter, which have to agree.
    fn senders(vips: &VipDirectory) -> Vec<HostId> {
        let rules = vips.controller.admission_rules(0).unwrap();
        let by_rule = |host: &HostId| {
            let outer = derive_underlay_ula(FABRIC, host, "wired").octets();
            rules
                .keys()
                .any(|rule| rule.outer == outer && rule.inner == vip(VM).octets())
        };
        let by_verdict = |host: &HostId| {
            verdict(vips, *host, VM, "other") == Some(TunnelAdmitVerdict::DirectSrcMatch)
        };
        let hosts = [A, B, C];
        let admitted: Vec<_> = hosts.into_iter().filter(by_verdict).collect();
        assert!(admitted.iter().all(by_rule), "{rules:?}");
        admitted
    }

    async fn owner(vips: &VipDirectory) -> Option<(HostId, u64)> {
        vips.owner(VM)
            .await
            .map(|held| (held.owner_host_id, held.epoch))
    }

    /// `from` sends all that it knows to `to`.
    async fn gossip(from: &VipDirectory, to: &VipDirectory) {
        to.merge(from.local, from.records().await).await;
    }

    #[tokio::test]
    async fn only_the_owner_itself_gets_its_packets_admitted() {
        let here = directory(A);
        let record = here.record(VM, B, "b", 1);

        here.merge(C, vec![record.clone()]).await;
        assert_eq!(owner(&here).await, Some((B, 1)), "where to ask is known");
        assert_eq!(senders(&here), []);

        here.merge(B, vec![record]).await;
        assert_eq!(senders(&here), [B]);
    }

    #[tokio::test]
    async fn a_host_of_another_fabric_owns_no_address_of_this_one() {
        let other = FabricId([7; 5]);
        let underlay = || Underlay {
            id: "lan",
            fabric: other,
            iface: "wg-lan",
            wg_mtu: 1420,
            inner_mtu: 1380,
        };
        let admits = |vips: &VipDirectory| {
            let outer = derive_underlay_ula(other, &B, "lan").octets();
            vips.controller.admission_rules(0).unwrap().keys().any(|rule| rule.outer == outer)
        };
        // Whether it claims the address before or after the tunnel is there.
        let here = directory(A);
        here.merge(B, vec![here.record(VM, B, "b", 1)]).await;
        here.bind_underlay(B, underlay()).await.unwrap();
        assert!(!admits(&here));
        here.merge(B, vec![here.record(VM, B, "b", 2), here.record("other", B, "b", 1)]).await;
        assert!(!admits(&here));
    }

    #[tokio::test]
    async fn an_address_that_the_name_does_not_give_is_not_admitted() {
        let here = directory(A);
        let record = VipMovedRecord {
            wg_vip: vip("other").to_string(),
            ..here.record(VM, B, "b", 1)
        };
        here.merge(B, vec![record]).await;
        assert_eq!(owner(&here).await, Some((B, 1)));
        assert_eq!(senders(&here), []);
        assert_eq!(verdict(&here, B, "other", VM), None);
    }

    #[tokio::test]
    async fn no_peer_makes_a_host_claim_an_address() {
        let here = directory(A);
        here.merge(C, vec![here.record(VM, A, "a", 9)]).await;
        assert_eq!(owner(&here).await, None);

        // The host that gave the address away chose the epoch, so the claim is above it.
        here.take_over(VM, "a", 0).await;
        assert_eq!(owner(&here).await, Some((A, 10)));
        here.merge(C, vec![here.record(VM, A, "a", 12)]).await;
        assert_eq!(owner(&here).await, Some((A, 12)));
    }

    #[tokio::test]
    async fn a_new_owner_ends_the_permission_of_the_one_before() {
        let here = directory(A);
        here.merge(B, vec![here.record(VM, B, "b", 7)]).await;
        assert_eq!(verdict(&here, B, "other", VM), None);

        let record = here.take_over(VM, "a", 1).await;
        assert_eq!(record.epoch, 8, "above the epoch of the owner before");
        assert_eq!(owner(&here).await, Some((A, 8)));
        assert_eq!(senders(&here), [A]);
        // Packets that peers still send to the host before reach this one for a while.
        assert_eq!(
            verdict(&here, B, "other", VM),
            Some(TunnelAdmitVerdict::HairpinVipMoved(A))
        );
        assert_eq!(verdict(&here, C, "other", VM), None);

        let changes = here.changed.subscribe();
        here.merge(B, vec![here.record(VM, B, "b", 7)]).await;
        here.keep(VM, "a", 8).await;
        assert_eq!(senders(&here), [A]);
        let changed = changes.has_changed().unwrap();
        assert!(!changed, "a late or repeated message changes nothing");
    }

    #[tokio::test]
    async fn the_epoch_of_a_claim_is_above_that_of_the_lease() {
        let here = directory(A);
        assert_eq!(here.take_over(VM, "a", 4).await.epoch, 5);
        here.keep(VM, "a", 5).await;
        assert_eq!(owner(&here).await, Some((A, 5)));
        here.keep(VM, "a", 6).await;
        assert_eq!(owner(&here).await, Some((A, 6)));
    }

    #[tokio::test]
    async fn the_owner_before_admits_the_new_one_at_once_and_a_bystander_does_not() {
        let (before, bystander) = (directory(A), directory(C));
        before.take_over(VM, "a", 0).await;
        gossip(&before, &bystander).await;

        for vips in [&before, &bystander] {
            vips.moved(VM, B, "b").await;
            assert_eq!(owner(vips).await, Some((B, 2)));
            vips.moved(VM, B, "b").await;
            assert_eq!(owner(vips).await, Some((B, 2)), "known already");
        }
        assert_eq!(senders(&before), [B]);
        assert_eq!(senders(&bystander), [A]);

        let new = directory(B);
        gossip(&before, &new).await;
        new.take_over(VM, "b", 0).await;
        gossip(&new, &bystander).await;
        assert_eq!(senders(&bystander), [B]);
    }

    #[tokio::test]
    async fn every_host_follows_an_address_through_several_moves() {
        let hosts = [directory(A), directory(B), directory(C)];
        let [a, b, c] = &hosts;
        a.take_over(VM, "a", 0).await;
        for (from, to, name) in [(a, b, "b"), (b, c, "c"), (c, b, "b"), (b, a, "a")] {
            // The new owner claims the address before the host that gives it away knows that the move is done.
            to.take_over(VM, name, 0).await;
            from.moved(VM, to.local, name).await;
            for sender in [to, from] {
                for receiver in &hosts {
                    if receiver.local != sender.local {
                        gossip(sender, receiver).await;
                    }
                }
            }
            for host in &hosts {
                assert_eq!(owner(host).await.map(|(owner, _)| owner), Some(to.local));
                assert_eq!(senders(host), [to.local]);
            }
        }
    }

    /// What `daemon` hears of the owner of `vm_name`, once a peer announces one.
    #[cfg(unix)]
    async fn heard_of(daemon: &crate::daemon::FabricDaemon, vm_name: &str) -> VipMovedRecord {
        for _ in 0..1_000 {
            if let Some(heard) = daemon.vips.owner(vm_name).await {
                return heard;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("no peer announces '{vm_name}'");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_address_of_a_microvm_without_a_lease_belongs_to_the_host_that_started_it_last() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::daemon::tests::enrolled_pair(dir.path()).await;
        let (a_id, b_id) = (a.identity().host_id, b.identity().host_id);
        a.own_vip(VM).await;
        let heard = heard_of(&b, VM).await;
        assert_eq!((heard.owner_host_id, heard.epoch), (a_id, 1));
        assert!(b.cluster_leases.lock().await.is_empty(), "nobody takes the microVM over when its host fails");
        b.own_vip(VM).await;
        assert_eq!(owner(&b.vips).await, Some((b_id, 2)));

        // The address of a microVM with a lease is not taken from its host.
        const LEASED: &str = "leased";
        a.publish_vip_and_lease(LEASED, "00", 1, 1 << 30, None, true, false, None).await;
        heard_of(&b, LEASED).await;
        for _ in 0..1_000 {
            if b.cluster_leases.lock().await.contains_key(LEASED) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        b.own_vip(LEASED).await;
        assert_eq!(b.vips.owner(LEASED).await.unwrap().owner_host_id, a_id);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_takes_an_address_over_above_the_epoch_that_its_peer_announced() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = crate::daemon::tests::enrolled_pair(dir.path()).await;
        let (a_id, b_id) = (a.identity().host_id, b.identity().host_id);
        bind(&b.vips.controller, a_id);
        let publish = |daemon: crate::daemon::FabricDaemon| async move {
            daemon
                .publish_vip_and_lease(VM, "00", 1, 1 << 30, None, false, false, None)
                .await;
        };
        publish(a).await;
        let heard = heard_of(&b, VM).await;
        assert_eq!((heard.owner_host_id, heard.epoch), (a_id, 1));
        assert_eq!(verdict(&b.vips, a_id, VM, "other"), Some(TunnelAdmitVerdict::DirectSrcMatch));

        publish(b.clone()).await;
        assert_eq!(verdict(&b.vips, a_id, VM, "other"), None);
        let claimed = b.vips.owner(VM).await.unwrap();
        assert_eq!((claimed.owner_host_id, claimed.epoch), (b_id, 2));
        assert_eq!(b.cluster_leases.lock().await[VM].0.epoch, claimed.epoch);
    }
}
