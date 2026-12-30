//! The kernel of a Linux host.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv6Addr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, SystemTime};

use fabric_linux_ffi::network_namespace::{NetworkNamespace, enter_new_network_namespace};
use fabric_linux_ffi::readiness::when_readable;
use fabric_schema::clock::BootTime;
use fabric_schema::guest_rpc::{FABRIC_GATEWAY, GuestAgentReq, GuestAgentResp};
use fabric_schema::identity::HostId;
use fabric_vmm::cloud_hypervisor::fabric_nic;
use fabric_traits::{FabricError, FabricResult};
use overwire::linux_netlink::{
    WgDeviceGenlConfig, WgPeerGenlConfig, apply_wg_device_genetlink, list_kernel_links,
    query_wg_device_genetlink, run_net_cmd,
};
use overwire::{
    OverwireController, PSK_RETRY_INTERVAL_MS, TunnelFilter, TunnelFilterError, UnderlayTier,
    WG_INTERFACE_PREFIX, derive_vm_vip,
};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, bind, recv, socket_with};
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use zeroize::Zeroizing;

use super::supervisor::{Supervisor, TunnelKernel, WireGuardLink};
use super::wanted::{
    TunnelPeer, UNDERLAYS, WireGuardPeers, change, port, sharing_a_key, wireguard_peers,
};
use super::{Tunnel, TunnelConfig};
use crate::daemon::FabricDaemon;

/// `RTMGRP_LINK`: every interface that is added, removed or changed.
const LINK_GROUP: u32 = 1;
/// The `ip6tnl external` device.
const TUNNEL_DEVICE: &str = "fabric0";
/// What fits into an Ethernet frame after the headers of WireGuard over IPv6, which is also its default.
const WIREGUARD_MTU: u16 = 1420;
/// What is left of [`WIREGUARD_MTU`] after the outer IPv6 header.
const TUNNEL_MTU: u16 = WIREGUARD_MTU - 40;
/// Switches the forwarding of IPv6 on in the namespace of whoever writes to it.
const FORWARDING: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
/// How often to look for guests that are not connected yet.
const ADOPTION_INTERVAL: Duration = Duration::from_secs(2);
/// Hardware address of the host on the link to each guest. It is the same everywhere, so a guest that moved to another host has it already.
const GATEWAY_MAC: &str = "02:fa:b2:00:00:01";
/// Priorities of the rules for the packets of a guest. The first lets those from its own address pass, and the second no others.
const OWN_ADDRESS_RULE: u32 = 100;
const OTHER_ADDRESS_RULE: u32 = 101;
/// Metric of the route to a guest of this host, which comes before that to a peer while a microVM moves.
const GUEST_METRIC: u32 = 512;
const PEER_METRIC: u32 = 1024;

fn wireguard_name(underlay_id: &str) -> String {
    format!("{WG_INTERFACE_PREFIX}{underlay_id}")
}

/// Creates the tunnel on a thread with a network namespace of its own, and returns when it is up.
pub(super) async fn start(config: TunnelConfig, daemon: FabricDaemon) -> FabricResult<Tunnel> {
    let ended = |_| FabricError::Transport("the thread of the tunnel ended".into());
    let object = tokio::fs::read(&config.filter).await.map_err(|error| {
        FabricError::NotFound(format!("tunnel filter {}: {error}", config.filter.display()))
    })?;
    let adopting = daemon.clone();
    let (stop, stopped) = oneshot::channel();
    let (tell_entered, entered) = oneshot::channel();
    let (plug, plugged) = oneshot::channel();
    let (tell_opened, opened) = oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("tunnel".into())
        .spawn(move || {
            // Every thread and process that the runtime starts begins in the namespace of this one.
            let runtime = enter_new_network_namespace().and_then(|thread_id| {
                let mut runtime = tokio::runtime::Builder::new_current_thread();
                Ok((thread_id, runtime.enable_all().build()?))
            });
            let runtime = match runtime {
                Ok((thread_id, runtime)) => {
                    // Whoever waits for the answers below has given up when they are not taken.
                    let _ = tell_entered.send(Ok(thread_id));
                    runtime
                }
                Err(error) => {
                    let _ = tell_entered.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async {
                if plugged.await.is_err() {
                    return;
                }
                match OpenTunnel::open(config, object, daemon).await {
                    Ok(tunnel) => {
                        let _ = tell_opened.send(Ok(()));
                        tunnel.run(stopped).await;
                    }
                    Err(error) => {
                        let _ = tell_opened.send(Err(error));
                    }
                }
            });
        })
        .map_err(|error| FabricError::Transport(format!("thread of the tunnel: {error}")))?;
    let thread_id = entered
        .await
        .map_err(ended)?
        .map_err(|error| FabricError::Transport(format!("network namespace of the tunnel: {error}")))?;
    // A WireGuard interface keeps its UDP socket in the namespace that it was created from, which is that of the host.
    for (_, id) in UNDERLAYS {
        let name = wireguard_name(id);
        ip(&format!(
            "link add name {name} mtu {WIREGUARD_MTU} netns {thread_id} type wireguard"
        ))
        .await?;
    }
    // Without the thread, the answer below fails.
    let _ = plug.send(());
    opened.await.map_err(ended)??;
    let mut helpers = JoinSet::new();
    helpers.spawn(adopt_guests(adopting, thread_id));
    Ok(Tunnel { stop, thread, helpers, thread_id })
}

/// A microVM of this host that takes part in the fabric.
struct Guest {
    vm_id_hex: String,
    tap: String,
    vip: Ipv6Addr,
}

async fn guests(daemon: &FabricDaemon) -> Vec<Guest> {
    let vms = daemon.vms.lock().await;
    vms.iter()
        // An unmodified guest has no agent that would give the interface its address.
        .filter(|(_, vm)| vm.live_ch && vm.interactive)
        .filter_map(|(vm_id_hex, vm)| {
            let vip = derive_vm_vip(daemon.identity().fabric_id, vm.info.vm_name.as_deref()?).0;
            Some(Guest { vm_id_hex: vm_id_hex.clone(), tap: fabric_nic(vm.vm_id).0, vip })
        })
        .collect()
}

/// Moves the tap of each microVM into the namespace of the tunnel once the VMM has opened it, and gives the guest its address and the granted ones of other fabrics. The VMM keeps the tap open meanwhile. It has to run in the namespace of the host.
async fn adopt_guests(daemon: FabricDaemon, thread_id: i32) {
    let mut period = tokio::time::interval(ADOPTION_INTERVAL);
    period.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut owners = daemon.vips.changes();
    // The last request that each guest answered, of those whose tap was moved.
    let mut adopted = BTreeMap::<String, Option<GuestAgentReq>>::new();
    loop {
        tokio::select! {
            _ = period.tick() => {}
            // `daemon` keeps the other end.
            _ = owners.changed() => {}
        }
        let granted: Vec<_> = match unix_ms() {
            Ok(now) => daemon.peering_grants.routes(now).into_keys().collect(),
            Err(error) => {
                eprintln!("fabricd: cannot tell which peering grants have expired: {error}");
                continue;
            }
        };
        let guests = guests(&daemon).await;
        adopted.retain(|vm, _| guests.iter().any(|guest| guest.vm_id_hex == *vm));
        for Guest { vm_id_hex, tap, vip } in guests {
            // A VMM that starts its guest again makes a new tap.
            if Path::new("/sys/class/net").join(&tap).exists() {
                if let Err(error) = ip(&format!("link set dev {tap} netns {thread_id}")).await {
                    eprintln!("fabricd: cannot connect {vm_id_hex} to the fabric: {error}");
                    continue;
                }
                adopted.insert(vm_id_hex.clone(), None);
            }
            let request = GuestAgentReq::JoinFabric { address: vip.octets(), mtu: TUNNEL_MTU, granted: granted.clone() };
            let Some(given) = adopted.get_mut(&vm_id_hex).filter(|given| given.as_ref() != Some(&request)) else {
                continue;
            };
            let answer = daemon.send_guest_agent_rpc(&vm_id_hex, &request);
            match tokio::time::timeout(ADOPTION_INTERVAL, answer).await {
                Ok(Ok(GuestAgentResp::Ack)) => *given = Some(request),
                Ok(Ok(refusal)) => {
                    eprintln!("fabricd: {vm_id_hex} does not take its address: {refusal:?}");
                    *given = Some(request);
                }
                // The agent does not listen until the guest has booted.
                Ok(Err(_)) | Err(_) => {}
            }
        }
    }
}

/// The tunnel, which is up from [`Self::open`] until [`Self::run`] ends.
struct OpenTunnel {
    daemon: FabricDaemon,
    key: Zeroizing<[u8; 32]>,
    port: u16,
    links: LinkEvents,
    filter: TunnelFilter,
    supervisor: Supervisor,
    /// What the interfaces of the underlays were given.
    wireguard: BTreeMap<UnderlayTier, WireGuardPeers>,
    /// The routes to the addresses of the peers on the underlays, by the interface.
    peer_routes: BTreeMap<Ipv6Addr, String>,
    /// The routes to virtual machines of peers, with the addresses of the outer header.
    vip_routes: BTreeMap<Ipv6Addr, OuterHeader>,
    /// The taps of the guests of this host that are connected, with the index and the address of each.
    guests: BTreeMap<String, (u32, Ipv6Addr)>,
    /// Hosts of which it was said that they share a key.
    sharing: BTreeSet<HostId>,
    /// Whether the device was brought up. The kernel removes the routes of a device that goes down.
    up: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OuterHeader {
    source: Ipv6Addr,
    destination: Ipv6Addr,
}

impl OpenTunnel {
    async fn open(config: TunnelConfig, object: Vec<u8>, daemon: FabricDaemon) -> FabricResult<Self> {
        let TunnelConfig { filter: _, key, port: first_port } = config;
        // Subscribed before the interfaces are read, so none appears between the two unseen.
        let links = LinkEvents::subscribe()
            .map_err(|error| FabricError::Transport(format!("interface events: {error}")))?;
        ip("link set dev lo up").await?;
        tokio::fs::write(FORWARDING, "1")
            .await
            .map_err(|error| FabricError::Transport(format!("{FORWARDING}: {error}")))?;
        let local = daemon.identity();
        let local = (local.host_id, local.fabric_id);
        for (tier, id) in UNDERLAYS {
            let name = wireguard_name(id);
            set_wireguard(tier, id, &key, first_port, true, Vec::new())?;
            ip(&format!("link set dev {name} up")).await?;
            let address = daemon.vips.underlay_ula(local, id);
            ip(&format!("address add {address}/128 dev {name} nodad")).await?;
        }
        ip(&format!(
            "link add name {TUNNEL_DEVICE} mtu {TUNNEL_MTU} type ip6tnl external encaplimit none"
        ))
        .await?;
        let rules = daemon.vips.controller().admission_rules(unix_ms()?)?;
        let filter = TunnelFilter::attach(&object, TUNNEL_DEVICE, rules).map_err(refused)?;
        let mut tunnel = Self {
            daemon,
            key,
            port: first_port,
            links,
            filter,
            supervisor: Supervisor::default(),
            wireguard: UNDERLAYS.map(|(tier, _)| (tier, WireGuardPeers::new())).into(),
            peer_routes: BTreeMap::new(),
            vip_routes: BTreeMap::new(),
            guests: BTreeMap::new(),
            sharing: BTreeSet::new(),
            up: false,
        };
        tunnel.update().await?;
        Ok(tunnel)
    }

    /// Keeps the tunnel up to date until `stopped`, and then takes it down.
    async fn run(mut self, mut stopped: oneshot::Receiver<()>) {
        // Traffic to a peer has to be seen more often than the watchdog forgets it.
        let mut period = tokio::time::interval(Duration::from_millis(PSK_RETRY_INTERVAL_MS));
        period.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut owners = self.daemon.vips.changes();
        let mut keys = self.daemon.tunnel_keys.changes();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = period.tick() => {}
                // The daemon in `self` keeps the other ends.
                _ = owners.changed() => {}
                _ = keys.changed() => {}
                event = self.links.changed() => if let Err(error) = event {
                    eprintln!("fabricd: closing the tunnel, since new interfaces go unseen: {error}");
                    break;
                },
            }
            if let Err(error) = self.update().await {
                eprintln!("fabricd: the tunnel is down until it is up to date: {error}");
                if self.up {
                    self.take_down().await;
                }
            }
        }
        self.take_down().await;
    }

    /// Brings the peers, the filter and the routes up to date, and the device up if it is not.
    async fn update(&mut self) -> FabricResult<()> {
        let peers = self.peers().await;
        self.connect(&peers).await?;
        let hosts: Vec<_> = peers.iter().map(TunnelPeer::identity).collect();
        let silent = self
            .supervisor
            .update(
                &mut Kernel(&mut self.filter),
                &self.daemon.vips,
                &hosts,
                TUNNEL_MTU,
                BootTime::now(),
            )
            .await?;
        for peer in peers.iter().filter(|peer| silent.contains(&peer.host)) {
            // WireGuard may have learnt an address at which the peer is no longer, so it is told the known one again.
            for applied in self.wireguard.values_mut() {
                applied.remove(&peer.offer.public_key);
            }
            self.daemon.tunnel_keys.want(peer.host);
            let known = self.daemon.peers.lock().await;
            let name = known.get(&peer.host).map(|known| known.meta.node_name.as_str());
            eprintln!(
                "fabricd: the tunnel to {} answers nothing and needs a new key",
                name.unwrap_or("a peer that left")
            );
        }
        if !self.up {
            ip(&format!("link set dev {TUNNEL_DEVICE} up")).await?;
            self.up = true;
        }
        self.route_to_vms(&peers).await?;
        // The filter guards a new interface by now, and it is still down.
        self.connect_guests().await
    }

    /// Connects the guests whose tap came into this namespace, and forgets those whose tap is gone.
    async fn connect_guests(&mut self) -> FabricResult<()> {
        let links: BTreeMap<_, _> =
            list_kernel_links()?.into_iter().map(|(index, name)| (name, index)).collect();
        let guests = guests(&self.daemon).await;
        let vm_ids: BTreeMap<_, _> = guests.iter().map(|guest| (guest.tap.clone(), guest.vm_id_hex.clone())).collect();
        let wanted: BTreeMap<_, _> = guests
            .into_iter()
            .filter_map(|guest| Some((guest.tap.clone(), (*links.get(&guest.tap)?, guest.vip))))
            .collect();
        let gone: Vec<_> = self
            .guests
            .iter()
            .filter(|(tap, guest)| wanted.get(*tap) != Some(*guest))
            .map(|(tap, guest)| (tap.clone(), *guest))
            .collect();
        for (tap, (index, vip)) in gone {
            self.guests.remove(&tap);
            // The route goes with the device, and the rules do not.
            if links.get(&tap) == Some(&index) {
                ip(&format!("-6 route delete {vip}/128 dev {tap} metric {GUEST_METRIC}")).await?;
            }
            delete_guest_rules(&tap).await?;
        }
        for (tap, (index, vip)) in wanted {
            if self.guests.contains_key(&tap) {
                continue;
            }
            // One guest that cannot be connected does not hold up the others.
            let connected = match self.hold_packets(vm_ids.get(&tap), &tap).await {
                Ok(()) => connect_guest(&tap, vip).await,
                Err(error) => Err(error),
            };
            match connected {
                Ok(()) => {
                    self.guests.insert(tap, (index, vip));
                }
                Err(error) => eprintln!("fabricd: cannot connect the guest at {tap}: {error}"),
            }
        }
        Ok(())
    }

    /// If the VM `vm_id_hex` has a shadow, hold what comes from its device `tap`, which passes nothing before it is connected.
    async fn hold_packets(&self, vm_id_hex: Option<&String>, tap: &str) -> FabricResult<()> {
        let Some(hold) = vm_id_hex.and_then(|vm| self.daemon.packet_holds.get(vm)) else {
            return Ok(());
        };
        let own = NetworkNamespace::open(Path::new("/proc/thread-self/ns/net"))
            .map_err(|error| FabricError::Transport(format!("open the network namespace of the tunnel: {error}")))?;
        hold.take(Some(own), tap).await
    }

    /// The peers that have a tunnel to this host. One without a key is left out, so nothing is sent to it that a quantum computer could read later.
    async fn peers(&mut self) -> Vec<TunnelPeer> {
        let mut peers = Vec::new();
        for entry in self.daemon.tunnel_peers().await {
            let host = entry.meta.host_id;
            let key = self.daemon.tunnel_keys.get(host);
            let (Some(fabric), Some(offer), Some(key)) = (entry.meta.fabric_id, entry.meta.tunnel, key) else {
                continue;
            };
            let mut addresses = BTreeMap::new();
            for underlay in self.daemon.paths.measurable(&entry) {
                if addresses.contains_key(&underlay.tier) {
                    continue;
                }
                // An operator may give the name of a host, which does not always resolve.
                if let Ok(mut found) = tokio::net::lookup_host(&underlay.addr).await {
                    addresses.extend(found.next().map(|addr| (underlay.tier, addr)));
                }
            }
            peers.push(TunnelPeer { host, fabric, offer, key, addresses });
        }
        let sharing = sharing_a_key(&peers);
        peers.retain(|peer| !sharing.contains(&peer.host));
        if sharing != self.sharing && !sharing.is_empty() {
            let hosts: Vec<_> = sharing.iter().map(|host| crate::daemon::hex_encode(&host.0)).collect();
            eprintln!("fabricd: no tunnel to {}, which state one WireGuard key", hosts.join(" and "));
        }
        self.sharing = sharing;
        peers
    }

    /// Gives WireGuard the peers, and routes their addresses to it.
    async fn connect(&mut self, peers: &[TunnelPeer]) -> FabricResult<()> {
        let mut routes = BTreeMap::new();
        for (tier, id) in UNDERLAYS {
            let address = |peer| self.daemon.vips.underlay_ula(peer, id);
            let wanted = wireguard_peers((tier, id), peers, address);
            let applied = self.wireguard.entry(tier).or_default();
            if let Some(change) = change(applied, &wanted) {
                set_wireguard(tier, id, &self.key, self.port, change.replace, change.peers)?;
                *applied = wanted;
            }
            routes.extend(peers.iter().map(|peer| (address(peer.identity()), wireguard_name(id))));
        }
        set_routes(&mut self.peer_routes, routes, |name| format!("dev {name}")).await
    }

    /// Routes the addresses of the virtual machines that the peers own through the tunnel, and those that a peer of another fabric granted.
    async fn route_to_vms(&mut self, peers: &[TunnelPeer]) -> FabricResult<()> {
        let identity = self.daemon.identity();
        let vips = &self.daemon.vips;
        let own = |host| peers.iter().any(|peer| peer.host == host && peer.fabric == identity.fabric_id);
        let outer: BTreeMap<_, _> = peers
            .iter()
            .map(|peer| {
                let id = peer.underlay(|id| self.supervisor.has_session(peer.host, id));
                let [source, destination] =
                    [(identity.host_id, identity.fabric_id), peer.identity()]
                        .map(|host| vips.underlay_ula(host, id));
                (peer.host, OuterHeader { source, destination })
            })
            .collect();
        // A host of another fabric has other addresses for the names that it tells of.
        let owned = vips
            .records()
            .await
            .into_iter()
            .filter(|record| own(record.owner_host_id))
            .map(|record| (derive_vm_vip(identity.fabric_id, &record.vm_name).0, record.owner_host_id));
        let routes = owned
            .chain(self.daemon.peering_grants.routes(unix_ms()?))
            .filter_map(|(vip, host)| Some((vip, outer.get(&host)?.clone())))
            .collect();
        set_routes(&mut self.vip_routes, routes, |OuterHeader { source, destination }| {
            format!("encap ip6 dst {destination} src {source} hoplimit 64 dev {TUNNEL_DEVICE}")
        })
        .await
    }

    async fn take_down(&mut self) {
        match ip(&format!("link set dev {TUNNEL_DEVICE} down")).await {
            Ok(()) => {
                self.up = false;
                self.vip_routes.clear();
            }
            Err(error) => eprintln!("fabricd: cannot take {TUNNEL_DEVICE} down: {error}"),
        }
    }
}

fn set_wireguard(
    tier: UnderlayTier,
    underlay_id: &str,
    key: &Zeroizing<[u8; 32]>,
    first_port: u16,
    replace_peers: bool,
    peers: Vec<WgPeerGenlConfig>,
) -> FabricResult<()> {
    let listen_port = port(first_port, tier).ok_or_else(|| {
        FabricError::InvalidState(format!("no UDP port for {underlay_id} after {first_port}"))
    })?;
    apply_wg_device_genetlink(&WgDeviceGenlConfig {
        ifname: wireguard_name(underlay_id),
        private_key: **key,
        listen_port,
        replace_peers,
        peers,
    })
}

/// Routes `vip` to the guest at `tap`, and lets it send from no other address.
async fn connect_guest(tap: &str, vip: Ipv6Addr) -> FabricResult<()> {
    let connected = async {
        for command in [
            format!("-6 rule add priority {OWN_ADDRESS_RULE} iif {tap} from {vip}/128 lookup main"),
            format!("-6 rule add priority {OTHER_ADDRESS_RULE} iif {tap} prohibit"),
            format!("address replace {FABRIC_GATEWAY}/64 dev {tap} nodad"),
            format!("link set dev {tap} mtu {TUNNEL_MTU} address {GATEWAY_MAC} up"),
            format!("-6 route replace {vip}/128 dev {tap} metric {GUEST_METRIC}"),
        ] {
            ip(&command).await?;
        }
        Ok(())
    }
    .await;
    if connected.is_err() {
        // It is tried again from the start. A rule that was not added cannot be deleted.
        let _ = delete_guest_rules(tap).await;
    }
    connected
}

/// Deletes both rules of `connect_guest`, the second also when the first is missing.
async fn delete_guest_rules(tap: &str) -> FabricResult<()> {
    let delete = async |priority| ip(&format!("-6 rule delete priority {priority} iif {tap}")).await;
    let other = delete(OTHER_ADDRESS_RULE).await;
    let own = delete(OWN_ADDRESS_RULE).await;
    other.and(own)
}

/// Makes `applied`, the routes that the kernel has, into `wanted`. `way` gives the part of a route after its destination.
async fn set_routes<Way: PartialEq>(
    applied: &mut BTreeMap<Ipv6Addr, Way>,
    wanted: BTreeMap<Ipv6Addr, Way>,
    way: impl Fn(&Way) -> String,
) -> FabricResult<()> {
    let gone: Vec<_> = applied.keys().filter(|to| !wanted.contains_key(*to)).copied().collect();
    for to in gone {
        applied.remove(&to);
        ip(&format!("-6 route delete {to}/128 metric {PEER_METRIC}")).await?;
    }
    for (to, wanted) in wanted {
        if applied.get(&to) != Some(&wanted) {
            ip(&format!("-6 route replace {to}/128 {} metric {PEER_METRIC}", way(&wanted))).await?;
            applied.insert(to, wanted);
        }
    }
    Ok(())
}

struct Kernel<'a>(&'a mut TunnelFilter);

impl TunnelKernel for Kernel<'_> {
    fn wireguard_links(&mut self) -> FabricResult<Vec<String>> {
        let names = list_kernel_links()?.into_iter().map(|(_, name)| name);
        Ok(names
            .filter(|name| name.starts_with(WG_INTERFACE_PREFIX))
            .collect())
    }

    fn wireguard_link(&mut self, name: &str) -> FabricResult<WireGuardLink> {
        Ok(WireGuardLink {
            name: name.to_owned(),
            mtu: WIREGUARD_MTU,
            peers: query_wg_device_genetlink(name)?.peers,
        })
    }

    fn filter(&mut self, controller: &OverwireController) -> FabricResult<()> {
        self.0.guard_new_interfaces().map_err(refused)?;
        let rules = controller.admission_rules(unix_ms()?)?;
        self.0.set_rules(rules).map_err(refused)
    }
}

/// Tells when an interface was added, removed or changed.
struct LinkEvents(AsyncFd<OwnedFd>);

impl LinkEvents {
    fn subscribe() -> io::Result<Self> {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        // Without a protocol, it is `NETLINK_ROUTE`.
        let socket = socket_with(AddressFamily::NETLINK, SocketType::RAW, flags, None)?;
        bind(&socket, &SocketAddrNetlink::new(0, LINK_GROUP))?;
        when_readable(socket).map(Self)
    }

    /// Returns when something changed since the last call, however often.
    async fn changed(&self) -> io::Result<()> {
        // What an event says does not matter, because the interfaces are read again after it.
        let mut event = [0_u8; 1];
        let mut any = false;
        loop {
            let mut ready = self.0.readable().await?;
            loop {
                match recv(self.0.get_ref(), &mut event[..], RecvFlags::empty()) {
                    // Without a buffer, the kernel dropped events that did not fit into the queue.
                    Ok(_) | Err(Errno::NOBUFS) => any = true,
                    Err(Errno::AGAIN) => break,
                    Err(error) => return Err(error.into()),
                }
            }
            ready.clear_ready();
            if any {
                return Ok(());
            }
        }
    }
}

/// Runs `ip` with the words of `command`, in the network namespace of the calling thread.
async fn ip(command: &str) -> FabricResult<()> {
    let words: Vec<_> = command.split_whitespace().collect();
    run_net_cmd(None, "ip", &words).await?;
    Ok(())
}

/// The wall clock, by which a `PeeringGrant` expires.
fn unix_ms() -> FabricResult<u64> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .ok_or_else(|| FabricError::InvalidState("the wall clock has no usable time".into()))
}

fn refused(error: TunnelFilterError) -> FabricError {
    FabricError::InvalidState(format!("tunnel filter: {error}"))
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::process::{Command, Output};

    use super::*;
    use crate::daemon::tests::pair_of_two_fabrics;
    use crate::membership::tests::pair_of_one_fabric;

    /// Virtual machine of this host, one of the peer, and one that nobody owns at first.
    const HERE: &str = "here";
    const THERE: &str = "there";
    const STRANGER: &str = "stranger";

    /// Runs `command` in the network namespace of the thread `thread_id`.
    fn run_in(thread_id: i32, command: &str) -> Output {
        Command::new("nsenter")
            .arg(format!("--net=/proc/{thread_id}/ns/net"))
            .args(command.split_whitespace())
            .output()
            .unwrap()
    }

    fn ip_in(thread_id: i32, command: &str) -> String {
        let output = run_in(thread_id, &format!("ip {command}"));
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ip {command}: {errors}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Whether the tunnel of the thread `from` gets an answer when it sends from `source` to `destination`.
    fn answers(from: i32, source: Ipv6Addr, destination: Ipv6Addr) -> bool {
        let output = run_in(from, &format!("ping -6 -n -c 2 -i 0.2 -W 1 -I {source} {destination}"));
        match output.status.code() {
            Some(0) => true,
            // 1 is no answer, and 2 no route to send on.
            Some(1 | 2) => false,
            _ => panic!("ping: {}", String::from_utf8_lossy(&output.stderr)),
        }
    }

    /// Whether the peers on `wg-lan` of the thread `thread_id` all have a handshake after `since`.
    fn all_shook_hands(thread_id: i32, since: SystemTime) -> bool {
        let peers = std::thread::spawn(move || {
            let namespace = std::fs::File::open(format!("/proc/{thread_id}/ns/net")).unwrap();
            let kind = rustix::thread::LinkNameSpaceType::Network;
            rustix::thread::move_into_link_name_space(namespace.as_fd(), Some(kind)).unwrap();
            query_wg_device_genetlink(&wireguard_name("lan")).unwrap().peers
        });
        let peers = peers.join().unwrap();
        !peers.is_empty() && peers.iter().all(|peer| peer.last_handshake.is_some_and(|last| last > since))
    }

    /// Waits until `holds`, which may take a few rounds of the gossip and of the tunnel.
    async fn eventually(what: &str, holds: impl Fn() -> bool) {
        for _ in 0..60 {
            if holds() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("{what}");
    }

    async fn thread_id(daemon: &FabricDaemon) -> i32 {
        daemon.tunnel.lock().await.as_ref().unwrap().thread_id
    }

    // The commands of the test block their thread, and the daemons go on meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires root and FABRIC_TUNNEL_FILTER"]
    async fn the_virtual_machines_of_enrolled_hosts_reach_each_other() {
        let state = tempfile::tempdir().unwrap();
        let [here, there] = pair_of_one_fabric(state.path()).await;
        let [here_ns, there_ns] = [thread_id(&here).await, thread_id(&there).await];
        let [here_id, there_id] = [&here, &there].map(|daemon| daemon.identity().host_id);
        let fabric = here.identity().fabric_id;
        let [vm, owned, stranger] = [HERE, THERE, STRANGER].map(|name| derive_vm_vip(fabric, name).0);
        for (namespace, addresses) in [(here_ns, vec![vm]), (there_ns, vec![owned, stranger])] {
            ip_in(namespace, "link add vms type dummy");
            ip_in(namespace, "link set vms up");
            for address in addresses {
                ip_in(namespace, &format!("address add {address}/128 dev vms nodad"));
            }
        }
        let publish = |daemon: &FabricDaemon, name: &'static str| {
            let daemon = daemon.clone();
            async move {
                daemon.publish_vip_and_lease(name, "00", 1, 1 << 30, None, false, false, None).await;
            }
        };

        assert!(!answers(there_ns, owned, vm), "nobody owns an address yet");
        publish(&here, HERE).await;
        publish(&there, THERE).await;
        eventually("the peer reaches the virtual machine of this host", || answers(there_ns, owned, vm)).await;
        assert!(answers(here_ns, vm, owned), "and the other way");

        // The answer has a way back, so only the filter is between the two.
        let [here_ula, there_ula] = [here_id, there_id].map(|host| here.vips.underlay_ula((host, fabric), "lan"));
        ip_in(
            here_ns,
            &format!("route add {stranger}/128 encap ip6 dst {there_ula} src {here_ula} hoplimit 64 dev {TUNNEL_DEVICE}"),
        );
        assert!(!answers(there_ns, stranger, vm), "nobody owns the address");

        // The same packets over an interface that WireGuard does not guard, which came after the tunnel.
        ip_in(
            here_ns,
            &format!("link add late0 address 02:00:00:00:00:01 type veth peer name late0 netns {there_ns}"),
        );
        ip_in(here_ns, "link set late0 up");
        ip_in(there_ns, "link set late0 up");
        ip_in(there_ns, &format!("route replace {here_ula}/128 dev late0"));
        ip_in(
            there_ns,
            &format!("neigh replace {here_ula} lladdr 02:00:00:00:00:01 dev late0 nud permanent"),
        );
        eventually("the peer reaches this host over the new interface", || {
            answers(there_ns, there_ula, here_ula)
        })
        .await;
        eventually("a packet that WireGuard did not carry is dropped", || !answers(there_ns, owned, vm)).await;
        ip_in(there_ns, &format!("route replace {here_ula}/128 dev wg-lan"));
        eventually("the tunnel works again", || answers(there_ns, owned, vm)).await;

        // A host that lost its key gets one from the other, whichever of them proposes.
        for (forgetful, namespace, other) in [(&here, here_ns, there_id), (&there, there_ns, here_id)] {
            let before = forgetful.tunnel_keys.get(other).unwrap();
            forgetful.tunnel_keys.retain(&BTreeSet::new());
            let since = SystemTime::now();
            eventually("the hosts have a session with the new key", || {
                answers(there_ns, owned, vm) && all_shook_hands(namespace, since)
            })
            .await;
            assert_ne!(forgetful.tunnel_keys.get(other).unwrap(), before);
            assert_eq!(here.tunnel_keys.get(there_id), there.tunnel_keys.get(here_id));
        }
        // A new key does not disturb the session that there is.
        let before = here.tunnel_keys.get(there_id).unwrap();
        here.tunnel_keys.want(there_id);
        there.tunnel_keys.want(here_id);
        eventually("the hosts agree another key", || {
            here.tunnel_keys.get(there_id).is_some_and(|key| key != before)
                && here.tunnel_keys.get(there_id) == there.tunnel_keys.get(here_id)
        })
        .await;
        assert!(answers(there_ns, owned, vm));

        publish(&there, STRANGER).await;
        eventually("the peer owns the address now", || answers(there_ns, stranger, vm)).await;
        publish(&here, STRANGER).await;
        eventually("the address is of this host now", || !answers(there_ns, stranger, vm)).await;
        assert!(answers(there_ns, owned, vm), "the other address is still of the peer");

        here.revoke_peer(there_id).await.unwrap();
        eventually("a host that is no peer any more is not answered", || !answers(there_ns, owned, vm)).await;
        assert!(!ip_in(here_ns, "-6 route show").contains(&owned.to_string()));

        for daemon in [&here, &there] {
            daemon.shutdown();
            daemon.close_tunnel().await;
        }
        assert!(!Path::new(&format!("/proc/{here_ns}")).exists());
    }

    // The same reason as above.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires root and FABRIC_TUNNEL_FILTER"]
    async fn virtual_machines_of_two_fabrics_reach_each_other_under_grants() {
        let state = tempfile::tempdir().unwrap();
        let [here, there] = pair_of_two_fabrics(state.path()).await;
        assert_ne!(here.identity().fabric_id, there.identity().fabric_id);
        let [here_ns, there_ns] = [thread_id(&here).await, thread_id(&there).await];
        let vm = derive_vm_vip(here.identity().fabric_id, HERE).0;
        let [granted, stranger] =
            [THERE, STRANGER].map(|name| derive_vm_vip(there.identity().fabric_id, name).0);
        for (namespace, addresses) in [(here_ns, vec![vm]), (there_ns, vec![granted, stranger])] {
            ip_in(namespace, "link add vms type dummy");
            ip_in(namespace, "link set vms up");
            for address in addresses {
                ip_in(namespace, &format!("address add {address}/128 dev vms nodad"));
            }
        }
        let grant = async |from: &FabricDaemon, to: &FabricDaemon, name: &str| {
            let peer = crate::daemon::hex_encode(&to.identity().host_id.0);
            let offered = from.offer_peering(&peer, name.into(), 3_600_000).await.unwrap();
            to.accept_peering(&offered.grant_id_hex).await.unwrap();
        };

        grant(&here, &there, HERE).await;
        assert!(!answers(there_ns, granted, vm), "the grant is for the other address");
        grant(&there, &here, THERE).await;
        eventually("the other fabric reaches the virtual machine", || answers(there_ns, granted, vm)).await;
        assert!(answers(here_ns, vm, granted), "and the other way");

        let local = here.identity();
        let here_ula = here.vips.underlay_ula((local.host_id, local.fabric_id), "lan");
        let peer = there.identity();
        let there_ula = here.vips.underlay_ula((peer.host_id, peer.fabric_id), "lan");
        // The answer has a way back, so only the filter is between the two.
        ip_in(
            here_ns,
            &format!("route add {stranger}/128 encap ip6 dst {there_ula} src {here_ula} hoplimit 64 dev {TUNNEL_DEVICE}"),
        );
        assert!(!answers(there_ns, stranger, vm), "no grant names the address");

        here.revoke_peer(peer.host_id).await.unwrap();
        eventually("a host without a grant is not answered", || !answers(there_ns, granted, vm)).await;
        for daemon in [&here, &there] {
            daemon.shutdown();
            daemon.close_tunnel().await;
        }
    }
}
