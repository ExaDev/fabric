//! The kernel of a Linux host.

use std::io;
use std::os::fd::OwnedFd;
use std::time::{Duration, SystemTime};

use fabric_linux_ffi::readiness::when_readable;
use fabric_schema::clock::BootTime;
use fabric_traits::{FabricError, FabricResult};
use overwire::linux_netlink::{list_kernel_links, query_wg_device_genetlink, run_net_cmd};
use overwire::{
    OverwireController, PSK_RETRY_INTERVAL_MS, TunnelFilter, TunnelFilterError, WG_INTERFACE_PREFIX,
};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType, bind, recv, socket_with};
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tokio::time::MissedTickBehavior;

use super::TunnelConfig;
use super::supervisor::{Supervisor, TunnelKernel, WireGuardLink};
use crate::daemon::FabricDaemon;

/// `RTMGRP_LINK`: every interface that is added, removed or changed.
const LINK_GROUP: u32 = 1;

/// The tunnel, which is up from [`Self::open`] until [`Self::run`] ends.
pub(super) struct OpenTunnel {
    daemon: FabricDaemon,
    device: String,
    /// The compiled `overwire-ebpf`.
    object: Vec<u8>,
    links: LinkEvents,
    /// The filter and the index of the device that it is attached to. A device that is created again has another index.
    filter: Option<(u32, TunnelFilter)>,
    supervisor: Supervisor,
    /// Whether the device was brought up since the filter was attached to it.
    up: bool,
}

impl OpenTunnel {
    pub(super) async fn open(config: TunnelConfig, daemon: FabricDaemon) -> FabricResult<Self> {
        let TunnelConfig { device, filter } = config;
        // It may be up since a daemon that was killed, and nothing filters it now.
        set_link(&device, "down").await?;
        let object = tokio::fs::read(&filter).await.map_err(|error| {
            FabricError::NotFound(format!("tunnel filter {}: {error}", filter.display()))
        })?;
        // Subscribed before the interfaces are read, so none appears between the two unseen.
        let links = LinkEvents::subscribe()
            .map_err(|error| FabricError::Transport(format!("interface events: {error}")))?;
        let mut tunnel = Self {
            daemon,
            device,
            object,
            links,
            filter: None,
            supervisor: Supervisor::default(),
            up: false,
        };
        tunnel.update().await?;
        Ok(tunnel)
    }

    /// Keeps the filter up to date until `stopped`, and then takes the tunnel down.
    pub(super) async fn run(mut self, mut stopped: oneshot::Receiver<()>) {
        // Traffic to a peer has to be seen more often than the watchdog forgets it.
        let mut period = tokio::time::interval(Duration::from_millis(PSK_RETRY_INTERVAL_MS));
        period.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut owners = self.daemon.vips.changes();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = period.tick() => {}
                // The daemon in `self` keeps the other end.
                _ = owners.changed() => {}
                event = self.links.changed() => if let Err(error) = event {
                    eprintln!("fabricd: closing the tunnel, since new interfaces go unseen: {error}");
                    break;
                },
            }
            if let Err(error) = self.update().await {
                eprintln!("fabricd: the tunnel is down until its filter is up to date: {error}");
                if self.up {
                    self.take_down().await;
                }
            }
        }
        self.take_down().await;
    }

    /// Brings the filter up to date, and the device up if it is not.
    async fn update(&mut self) -> FabricResult<()> {
        let index = list_kernel_links()?
            .into_iter()
            .find(|(_, name)| *name == self.device)
            .map(|(index, _)| index)
            .ok_or_else(|| FabricError::NotFound(format!("no interface {}", self.device)))?;
        let (attached, filter) = match self.filter.take() {
            Some(filter) if filter.0 == index => self.filter.insert(filter),
            _ => {
                // A device that was created again may be up already.
                self.up = false;
                set_link(&self.device, "down").await?;
                let rules = self.daemon.vips.controller().admission_rules(unix_ms()?)?;
                let filter =
                    TunnelFilter::attach(&self.object, &self.device, rules).map_err(refused)?;
                self.filter.insert((index, filter))
            }
        };
        debug_assert_eq!(*attached, index);
        let hosts: Vec<_> = self.daemon.peers.lock().await.keys().copied().collect();
        let silent = self
            .supervisor
            .update(
                &mut Kernel(filter),
                &self.daemon.vips,
                &hosts,
                mtu(&self.device)?,
                BootTime::now(),
            )
            .await?;
        for host in silent {
            let peers = self.daemon.peers.lock().await;
            let name = peers.get(&host).map(|peer| peer.meta.node_name.as_str());
            eprintln!(
                "fabricd: the tunnel to {} answers nothing and needs a new key",
                name.unwrap_or("a peer that left")
            );
        }
        if !self.up {
            set_link(&self.device, "up").await?;
            self.up = true;
        }
        Ok(())
    }

    async fn take_down(&mut self) {
        match set_link(&self.device, "down").await {
            Ok(()) => self.up = false,
            Err(error) => eprintln!("fabricd: cannot take {} down: {error}", self.device),
        }
    }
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
            mtu: mtu(name)?,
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

async fn set_link(device: &str, state: &str) -> FabricResult<()> {
    run_net_cmd(None, "ip", &["link", "set", "dev", device, state]).await?;
    Ok(())
}

fn mtu(device: &str) -> FabricResult<u16> {
    let path = format!("/sys/class/net/{device}/mtu");
    let text = std::fs::read_to_string(&path)
        .map_err(|error| FabricError::NotFound(format!("{path}: {error}")))?;
    text.trim()
        .parse()
        .map_err(|error| FabricError::InvalidState(format!("{path}: {error}")))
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
    use std::net::{Ipv6Addr, SocketAddr};
    use std::path::Path;
    use std::process::Command;

    use overwire::derive_vm_vip;
    use overwire::linux_netlink::{
        WgAllowedIp, WgDeviceGenlConfig, WgPeerGenlConfig, apply_wg_device_genetlink,
        wireguard_public_key,
    };

    use super::super::Tunnel;
    use super::*;

    /// Namespace of the host at the other end. The test itself runs in one, as `FABRIC_LIVE_NETNS` says.
    const PEER_NS: &str = "fabric-peer";
    const UNDERLAY: &str = "lan";
    /// Virtual machine of this host, one of the peer, and one that the peer does not own.
    const HERE: &str = "here";
    const THERE: &str = "there";
    const STRANGER: &str = "stranger";
    /// Private keys of the two ends.
    const KEYS: [[u8; 32]; 2] = [[1; 32], [2; 32]];

    /// Runs `ip` with the words of `command`.
    fn ip(command: &str) {
        let output = Command::new("ip")
            .args(command.split_whitespace())
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ip {command}: {errors}");
    }

    fn in_peer(command: &str) {
        ip(&format!("-n {PEER_NS} {command}"));
    }

    /// Whether this host answers when the peer sends from `source` to `destination`.
    fn answers(source: Ipv6Addr, destination: Ipv6Addr) -> bool {
        let output = Command::new("ip")
            .args(["netns", "exec", PEER_NS])
            .args(["ping", "-6", "-n", "-c", "2", "-i", "0.2", "-W", "1", "-I"])
            .args([source.to_string(), destination.to_string()])
            .output()
            .unwrap();
        match output.status.code() {
            Some(0) => true,
            Some(1) => false,
            _ => panic!("ping: {}", String::from_utf8_lossy(&output.stderr)),
        }
    }

    fn is_up(device: &str) -> bool {
        let output = Command::new("ip")
            .args(["-o", "link", "show", "dev", device, "up"])
            .output()
            .unwrap();
        assert!(output.status.success());
        !output.stdout.is_empty()
    }

    /// Creates the WireGuard interface `name`, which listens on the loopback device of this namespace wherever the interface goes later.
    fn create_wireguard(name: &str, own: usize, other_ula: Ipv6Addr) {
        let port = |end: usize| 51_820 + u16::try_from(end).unwrap();
        let other = 1 - own;
        ip(&format!("link add {name} mtu 1420 type wireguard"));
        apply_wg_device_genetlink(&WgDeviceGenlConfig {
            ifname: name.into(),
            private_key: KEYS[own],
            listen_port: port(own),
            replace_peers: true,
            peers: vec![WgPeerGenlConfig {
                public_key: wireguard_public_key(&KEYS[other]),
                preshared_key: None,
                endpoint: Some(SocketAddr::from(([127, 0, 0, 1], port(other)))),
                persistent_keepalive_secs: 0,
                allowed_ips: vec![WgAllowedIp::host_ula_128(other_ula)],
            }],
        })
        .unwrap();
    }

    /// Waits until `holds`, which takes no longer than an update of the tunnel.
    async fn eventually(what: &str, holds: impl Fn() -> bool) {
        for _ in 0..20 {
            if holds() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what}");
    }

    // The commands of the test block their thread, and the tunnel is kept up to date meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires root, a network namespace of its own, FABRIC_LIVE_NETNS=1, FABRIC_ID and FABRIC_LIVE_TUNNEL_FILTER"]
    async fn a_peer_reaches_this_host_only_from_the_addresses_that_it_owns() {
        assert_eq!(
            std::env::var("FABRIC_LIVE_NETNS").as_deref(),
            Ok("1"),
            "set FABRIC_LIVE_NETNS=1 in a namespace whose network the test may change"
        );
        let filter = std::env::var_os("FABRIC_LIVE_TUNNEL_FILTER").expect("the path of the filter");
        ip("link set lo up");
        let state = tempfile::tempdir().unwrap();
        let [here, there] = crate::daemon::tests::enrolled_pair(state.path()).await;
        let fabric = here.identity().fabric_id;
        assert_eq!(fabric, there.identity().fabric_id, "set FABRIC_ID");
        let there_id = there.identity().host_id;
        let here_ula = here.vips.underlay_ula(here.identity().host_id, UNDERLAY);
        let there_ula = here.vips.underlay_ula(there_id, UNDERLAY);
        let [vm, owned, stranger] =
            [HERE, THERE, STRANGER].map(|name| derive_vm_vip(fabric, name).0);

        ip(&format!("netns add {PEER_NS}"));
        create_wireguard("wg-lan", 0, there_ula);
        create_wireguard("wg-peer", 1, here_ula);
        ip(&format!("link set wg-peer netns {PEER_NS}"));
        ip(&format!("addr add {here_ula}/128 dev wg-lan"));
        ip("link set wg-lan up");
        ip(&format!("route add {there_ula}/128 dev wg-lan"));
        // It is up without a filter, as after a daemon that was killed.
        ip("link add tnl0 mtu 1280 type ip6tnl external encaplimit none");
        ip("link set tnl0 up");
        for command in [
            "link set lo up".to_owned(),
            format!("addr add {there_ula}/128 dev wg-peer"),
            "link set wg-peer up".to_owned(),
            format!("route add {here_ula}/128 dev wg-peer"),
            "link add tnl0 mtu 1280 type ip6tnl external encaplimit none".to_owned(),
            "link set tnl0 up".to_owned(),
            format!("addr add {owned}/128 dev tnl0 nodad"),
            format!("addr add {stranger}/128 dev tnl0 nodad"),
            format!(
                "route add {vm}/128 encap ip6 dst {here_ula} src {there_ula} hoplimit 64 dev tnl0"
            ),
        ] {
            in_peer(&command);
        }

        let config = |filter: &Path| TunnelConfig {
            device: "tnl0".into(),
            filter: filter.into(),
        };
        let missing = config(&state.path().join("absent"));
        assert!(Tunnel::open(missing, here.clone()).await.is_err());
        assert!(!is_up("tnl0"), "nothing filters the tunnel");
        let tunnel = Tunnel::open(config(Path::new(&filter)), here.clone())
            .await
            .unwrap();
        ip(&format!("addr add {vm}/128 dev tnl0 nodad"));
        for address in [owned, stranger] {
            ip(&format!(
                "route add {address}/128 encap ip6 dst {there_ula} src {here_ula} hoplimit 64 dev tnl0"
            ));
        }

        assert!(!answers(owned, vm), "nobody owns the address yet");
        let publish = |daemon: FabricDaemon| async move {
            daemon
                .publish_vip_and_lease(THERE, "00", 1, 1 << 30, None, false, false, None)
                .await;
        };
        publish(there).await;
        eventually("the owner is let in", || answers(owned, vm)).await;
        assert!(!answers(stranger, vm), "the peer does not own the address");

        // The same packets over an interface that WireGuard does not guard, which came after the tunnel.
        ip(&format!(
            "link add late0 address 02:00:00:00:00:01 type veth peer name late0 netns {PEER_NS}"
        ));
        ip("link set late0 up");
        in_peer("link set late0 up");
        in_peer(&format!("route replace {here_ula}/128 dev late0"));
        in_peer(&format!(
            "neigh replace {here_ula} lladdr 02:00:00:00:00:01 dev late0 nud permanent"
        ));
        eventually("the peer reaches this host over the new interface", || {
            answers(there_ula, here_ula)
        })
        .await;
        eventually("a packet that WireGuard did not carry is dropped", || {
            !answers(owned, vm)
        })
        .await;
        in_peer(&format!("route replace {here_ula}/128 dev wg-peer"));
        eventually("the tunnel works again", || answers(owned, vm)).await;

        // A device that is created again has no filter until the daemon attaches one, and is down until then.
        ip("link del tnl0");
        ip("link add tnl0 mtu 1280 type ip6tnl external encaplimit none");
        eventually("the new device comes up", || is_up("tnl0")).await;
        ip(&format!("addr add {vm}/128 dev tnl0 nodad"));
        for address in [owned, stranger] {
            ip(&format!(
                "route add {address}/128 encap ip6 dst {there_ula} src {here_ula} hoplimit 64 dev tnl0"
            ));
        }
        eventually("the owner is let in again", || answers(owned, vm)).await;
        assert!(!answers(stranger, vm));

        publish(here.clone()).await;
        eventually("the address is of this host now", || !answers(owned, vm)).await;

        tunnel.close().await;
        assert!(!is_up("tnl0"), "nothing filters the tunnel any more");
        ip(&format!("netns delete {PEER_NS}"));
    }
}
