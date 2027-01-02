//! What the state of the WireGuard interfaces means for the filter and for the keys of the peers.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{FabricId, HostId};
use fabric_traits::FabricResult;
use overwire::linux_netlink::{WgAllowedIp, WgPeerSnapshot};
use overwire::{OverwireController, PskWatchdogAction, WG_INTERFACE_PREFIX};

use crate::vips::{Underlay, VipDirectory};

/// `REJECT_AFTER_TIME` of WireGuard, after which a session carries nothing.
const SESSION_LIFE: Duration = Duration::from_secs(180);

/// A WireGuard interface as the kernel reports it.
#[derive(Debug, Clone)]
pub(super) struct WireGuardLink {
    /// `wg-` and the id of the underlay.
    pub(super) name: String,
    pub(super) mtu: u16,
    pub(super) peers: Vec<WgPeerSnapshot>,
}

/// The part of the kernel that the supervisor reads and writes.
pub(super) trait TunnelKernel {
    /// Names of the interfaces that start with [`WG_INTERFACE_PREFIX`].
    fn wireguard_links(&mut self) -> FabricResult<Vec<String>>;
    fn wireguard_link(&mut self, name: &str) -> FabricResult<WireGuardLink>;
    /// Makes the filter admit what `controller` does, and guard every interface there is.
    fn filter(&mut self, controller: &OverwireController) -> FabricResult<()>;
}

/// What a peer did on all of its underlays since the last look.
#[derive(Default)]
struct Activity {
    /// The newest handshake. A key is agreed with the peer and not with one of its underlays, so one that works is enough.
    handshake: Option<SystemTime>,
    sent: bool,
}

#[derive(Default)]
pub(super) struct Supervisor {
    /// Bytes sent to each peer of each interface when it was last looked at.
    sent: BTreeMap<(String, [u8; 32]), u64>,
    /// The last handshake with each host on each underlay.
    handshakes: BTreeMap<(HostId, String), SystemTime>,
}

impl Supervisor {
    /// Brings the filter and the watchdog of the keys up to date. `hosts` are the peers of this host with the fabric of each, and `inner_mtu` is that of the tunnel.
    ///
    /// Returns the hosts that traffic goes to and no handshake answers, which need a new key. An interface that cannot be read holds up nothing else.
    ///
    /// # Errors
    ///
    /// When the interfaces cannot be listed or the filter does not take the rules.
    pub(super) async fn update(
        &mut self,
        kernel: &mut impl TunnelKernel,
        vips: &VipDirectory,
        hosts: &[(HostId, FabricId)],
        inner_mtu: u16,
        now: BootTime,
    ) -> FabricResult<Vec<HostId>> {
        let mut activity = BTreeMap::<HostId, Activity>::new();
        let mut sent = BTreeMap::new();
        self.handshakes.clear();
        for name in kernel.wireguard_links()? {
            let link = match kernel.wireguard_link(&name) {
                Ok(link) => link,
                Err(error) => {
                    eprintln!("fabricd: cannot read the WireGuard interface {name}: {error}");
                    continue;
                }
            };
            for peer in &link.peers {
                let Some(((host, fabric), underlay_id)) = host_of(vips, &link, peer, hosts) else {
                    continue;
                };
                let underlay = Underlay {
                    id: underlay_id,
                    fabric,
                    iface: &link.name,
                    wg_mtu: link.mtu,
                    inner_mtu,
                };
                if let Err(error) = vips.bind_underlay(host, underlay).await {
                    eprintln!("fabricd: cannot use {name} for the tunnel: {error}");
                    continue;
                }
                if let Some(last) = peer.last_handshake {
                    self.handshakes
                        .insert((host, underlay_id.to_owned()), last);
                }
                let known = activity.entry(host).or_default();
                known.handshake = known.handshake.max(peer.last_handshake);
                let key = (link.name.clone(), peer.public_key);
                // The count starts over when the interface is created again.
                known.sent |= self
                    .sent
                    .get(&key)
                    .is_some_and(|last| peer.tx_bytes > *last);
                sent.insert(key, peer.tx_bytes);
            }
        }
        self.sent = sent;

        let controller = vips.controller();
        for (host, Activity { handshake, sent }) in activity {
            controller.observe_last_handshake(host, handshake)?;
            if sent {
                controller.record_tunnel_demand(host)?;
            }
        }
        kernel.filter(controller)?;
        let due = controller.poll_psk_watchdog(now)?;
        Ok(due
            .into_iter()
            .filter_map(|action| match action {
                PskWatchdogAction::EmitPskResyncReq { peer_id, .. } => Some(peer_id),
                PskWatchdogAction::RetryProposal { .. } => None,
            })
            .collect())
    }

    /// Whether WireGuard had a session with `host` on an underlay when the interfaces were last looked at.
    pub(super) fn has_session(&self, host: HostId, underlay_id: &str) -> bool {
        self.handshakes
            .get(&(host, underlay_id.to_owned()))
            // A handshake that the clock puts in the future was completed just now.
            .is_some_and(|last| last.elapsed().unwrap_or_default() < SESSION_LIFE)
    }
}

/// The host in `hosts` that WireGuard authenticates as `peer`, and the underlay between them. It is the one whose address on that underlay is the only one the peer may send from.
fn host_of<'a>(
    vips: &VipDirectory,
    link: &'a WireGuardLink,
    peer: &WgPeerSnapshot,
    hosts: &[(HostId, FabricId)],
) -> Option<((HostId, FabricId), &'a str)> {
    let underlay_id = link.name.strip_prefix(WG_INTERFACE_PREFIX)?;
    let host = hosts.iter().find(|host| {
        let ula = vips.underlay_ula(**host, underlay_id);
        peer.allowed_ips == [WgAllowedIp::host_ula_128(ula)]
    })?;
    Some((*host, underlay_id))
}

#[cfg(test)]
mod tests {
    use fabric_schema::identity::derive_underlay_ula;
    use fabric_traits::FabricError;
    use overwire::{IPPROTO_IPV6_ENCAP, IngressPacket, derive_vm_vip};

    use super::*;

    const FABRIC: FabricId = FabricId([9; 5]);
    const LOCAL: HostId = HostId([1; 32]);
    const PEER: HostId = HostId([2; 32]);
    const PEERS: [(HostId, FabricId); 1] = [(PEER, FABRIC)];
    const STRANGER: HostId = HostId([3; 32]);
    const VM: &str = "web";
    const INNER_MTU: u16 = 1280;

    /// A kernel with these interfaces, in which `None` cannot be read.
    #[derive(Default)]
    struct Fake {
        links: BTreeMap<String, Option<WireGuardLink>>,
        filtered: usize,
    }

    impl TunnelKernel for Fake {
        fn wireguard_links(&mut self) -> FabricResult<Vec<String>> {
            Ok(self.links.keys().cloned().collect())
        }

        fn wireguard_link(&mut self, name: &str) -> FabricResult<WireGuardLink> {
            self.links[name]
                .clone()
                .ok_or_else(|| FabricError::NotFound(name.into()))
        }

        fn filter(&mut self, _: &OverwireController) -> FabricResult<()> {
            self.filtered += 1;
            Ok(())
        }
    }

    impl Fake {
        /// Puts `peer` alone on the underlay `id`.
        fn plug(&mut self, id: &str, peer: WgPeerSnapshot) {
            let link = WireGuardLink {
                name: format!("wg-{id}"),
                mtu: 1420,
                peers: vec![peer],
            };
            self.links.insert(link.name.clone(), Some(link));
        }
    }

    fn peer(host: HostId, underlay_id: &str) -> WgPeerSnapshot {
        let ula = derive_underlay_ula(FABRIC, &host, underlay_id);
        WgPeerSnapshot {
            public_key: host.0,
            allowed_ips: vec![WgAllowedIp::host_ula_128(ula)],
            ..WgPeerSnapshot::default()
        }
    }

    async fn directory() -> VipDirectory {
        let vips = VipDirectory::new(
            FABRIC,
            LOCAL,
            OverwireController::new(FABRIC, LOCAL, "test"),
        );
        let owner = VipDirectory::new(FABRIC, PEER, OverwireController::new(FABRIC, PEER, "test"));
        let record = owner.take_over(VM, "peer", 0).await;
        vips.merge(PEER, vec![record]).await;
        vips
    }

    fn admits(vips: &VipDirectory, host: HostId, underlay_id: &str) -> bool {
        let packet = IngressPacket {
            ingress_iface: "wg-any",
            ip_proto: IPPROTO_IPV6_ENCAP,
            outer_src_ula: derive_underlay_ula(FABRIC, &host, underlay_id),
            inner_src_wg_vip: derive_vm_vip(FABRIC, VM).0,
            inner_dst_wg_vip: derive_vm_vip(FABRIC, "other").0,
        };
        vips.controller().evaluate_ingress(&packet, 0).is_ok()
    }

    #[tokio::test]
    async fn an_owner_is_admitted_on_every_underlay_that_wireguard_has_for_it() {
        let vips = directory().await;
        let mut kernel = Fake::default();
        kernel.plug("lan", peer(PEER, "lan"));
        kernel.links.insert("wg-broken".into(), None);
        // Another host may send from this one, so its address proves nothing.
        let mut wide = peer(PEER, "usb");
        wide.allowed_ips
            .push(WgAllowedIp::host_ula_128(derive_underlay_ula(
                FABRIC, &STRANGER, "usb",
            )));
        kernel.plug("usb", wide);
        // The key of this peer belongs to the address of another underlay.
        kernel.plug("wan", peer(PEER, "lan"));

        let mut supervisor = Supervisor::default();
        assert!(!admits(&vips, PEER, "lan"));
        for (hosts, admitted) in [(vec![STRANGER], false), (vec![PEER, STRANGER], true)]
            .map(|(hosts, admitted)| (hosts.into_iter().map(|host| (host, FABRIC)).collect::<Vec<_>>(), admitted)) {
            supervisor
                .update(&mut kernel, &vips, &hosts, INNER_MTU, BootTime::now())
                .await
                .unwrap();
            assert_eq!(admits(&vips, PEER, "lan"), admitted);
        }
        assert!(!admits(&vips, PEER, "usb"));
        assert!(!admits(&vips, PEER, "wan"));

        // An underlay that comes later carries the address too.
        kernel.plug("usb", peer(PEER, "usb"));
        supervisor
            .update(&mut kernel, &vips, &PEERS, INNER_MTU, BootTime::now())
            .await
            .unwrap();
        assert!(admits(&vips, PEER, "usb"));
        assert_eq!(kernel.filtered, 3);
    }

    /// Looks at the peer every five seconds for `seconds`, in which `sends` bytes are sent to it on each underlay, and returns when it was said to need a new key.
    async fn silent_at(sends: u64, seconds: u64, handshakes: [Option<SystemTime>; 2]) -> Vec<u64> {
        let vips = directory().await;
        let mut kernel = Fake::default();
        let mut supervisor = Supervisor::default();
        let mut silent = Vec::new();
        for second in (0..=seconds).step_by(5) {
            let now = BootTime::from_millis(1_000_000 + 1_000 * second);
            vips.controller().set_boot_time_for_test(Some(now));
            for (id, last_handshake) in ["lan", "wan"].into_iter().zip(handshakes) {
                let state = WgPeerSnapshot {
                    tx_bytes: 1_000 + sends * second,
                    last_handshake,
                    ..peer(PEER, id)
                };
                kernel.plug(id, state);
            }
            let due = supervisor
                .update(&mut kernel, &vips, &PEERS, INNER_MTU, now)
                .await
                .unwrap();
            if !due.is_empty() {
                assert_eq!(due, [PEER]);
                silent.push(second);
            }
        }
        silent
    }

    #[tokio::test]
    async fn a_peer_that_answers_no_traffic_needs_a_new_key() {
        // The first look only counts what was sent before it, so the demand starts at the second one.
        assert_eq!(silent_at(100, 30, [None; 2]).await, [20]);
        assert_eq!(silent_at(0, 30, [None; 2]).await, Vec::<u64>::new());
    }

    #[tokio::test]
    async fn a_session_is_of_one_underlay_and_ends_with_its_life() {
        let now = SystemTime::now();
        let underlays = [
            ("lan", Some(now), true),
            ("usb", Some(now - SESSION_LIFE), false),
            ("wan", None, false),
            // The clock went back after this handshake.
            ("ts", Some(now + SESSION_LIFE), true),
        ];
        let mut kernel = Fake::default();
        for (id, last_handshake, _) in underlays {
            let state = WgPeerSnapshot {
                last_handshake,
                ..peer(PEER, id)
            };
            kernel.plug(id, state);
        }
        let mut supervisor = Supervisor::default();
        supervisor
            .update(
                &mut kernel,
                &directory().await,
                &PEERS,
                INNER_MTU,
                BootTime::now(),
            )
            .await
            .unwrap();
        for (id, _, session) in underlays {
            assert_eq!(supervisor.has_session(PEER, id), session, "{id}");
        }
        assert!(!supervisor.has_session(STRANGER, "lan"));
    }

    #[tokio::test]
    async fn a_handshake_on_one_underlay_is_enough() {
        let (old, new) = (
            SystemTime::now() - Duration::from_secs(1_000),
            SystemTime::now(),
        );
        assert_eq!(silent_at(100, 30, [Some(old); 2]).await, [20]);
        for handshakes in [[Some(old), Some(new)], [Some(new), None]] {
            assert_eq!(silent_at(100, 30, handshakes).await, Vec::<u64>::new());
        }
    }
}
