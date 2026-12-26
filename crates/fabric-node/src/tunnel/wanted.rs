//! What the kernel should have for the peers of this host.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv6Addr, SocketAddr};

use fabric_schema::identity::HostId;
use overwire::UnderlayTier;
use overwire::linux_netlink::{WgAllowedIp, WgPeerGenlConfig};

use super::TunnelOffer;

/// The underlays, best first, each with the id that its interface and its addresses are named by.
pub(super) const UNDERLAYS: [(UnderlayTier, &str); 3] = [
    (UnderlayTier::DirectThunderbolt, "tb"),
    (UnderlayTier::DirectLan, "lan"),
    (UnderlayTier::Wan, "wan"),
];
/// Seconds between the packets that keep a way through a NAT open, as WireGuard recommends. They also show which underlays work.
const KEEPALIVE_SECS: u16 = 25;

/// Peers of a WireGuard interface, by public key.
pub(super) type WireGuardPeers = BTreeMap<[u8; 32], WgPeerGenlConfig>;

/// A peer of the same fabric that has a tunnel.
#[derive(Debug, Clone)]
pub(super) struct TunnelPeer {
    pub(super) host: HostId,
    pub(super) offer: TunnelOffer,
    /// Where the peer is on the underlays on which this host may reach it.
    pub(super) addresses: BTreeMap<UnderlayTier, SocketAddr>,
}

impl TunnelPeer {
    /// Where the interface of the peer for `tier` listens.
    fn endpoint(&self, tier: UnderlayTier) -> Option<SocketAddr> {
        let mut endpoint = *self.addresses.get(&tier)?;
        endpoint.set_port(port(self.offer.port, tier)?);
        Some(endpoint)
    }

    /// The underlay to send on: the best that has a session, else the best on which this host may reach the peer, else the one by which any host may be reached.
    pub(super) fn underlay(&self, has_session: impl Fn(&str) -> bool) -> &'static str {
        let with_session = UNDERLAYS.iter().find(|(_, id)| has_session(id));
        let reachable = || UNDERLAYS.iter().find(|(tier, _)| self.addresses.contains_key(tier));
        with_session.or_else(reachable).unwrap_or(&UNDERLAYS[UNDERLAYS.len() - 1]).1
    }
}

/// UDP port of the interface for `tier`, where `first` is that of the first one. `None` above the last port.
pub(super) fn port(first: u16, tier: UnderlayTier) -> Option<u16> {
    let before = UNDERLAYS.iter().take_while(|(other, _)| *other != tier).count();
    first.checked_add(u16::try_from(before).ok()?)
}

/// Hosts that state the same public key as another one. One of them has not got the private key, and WireGuard would take the packets of the other for its own.
pub(super) fn sharing_a_key(peers: &[TunnelPeer]) -> BTreeSet<HostId> {
    let mut by_key = BTreeMap::<[u8; 32], BTreeSet<HostId>>::new();
    for peer in peers {
        by_key.entry(peer.offer.public_key).or_default().insert(peer.host);
    }
    by_key.into_values().filter(|hosts| hosts.len() > 1).flatten().collect()
}

/// The peers of the interface for `tier`. Each may only send from its one address there, which `address` gives.
pub(super) fn wireguard_peers(
    tier: UnderlayTier,
    peers: &[TunnelPeer],
    address: impl Fn(HostId) -> Ipv6Addr,
) -> WireGuardPeers {
    let config = |peer: &TunnelPeer| {
        let endpoint = peer.endpoint(tier);
        WgPeerGenlConfig {
            public_key: peer.offer.public_key,
            preshared_key: None,
            endpoint,
            persistent_keepalive_secs: if endpoint.is_some() { KEEPALIVE_SECS } else { 0 },
            allowed_ips: vec![WgAllowedIp::host_ula_128(address(peer.host))],
        }
    };
    peers.iter().map(|peer| (peer.offer.public_key, config(peer))).collect()
}

/// A change of the peers of an interface.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PeerChange {
    /// Whether `peers` are to be all that the interface has, which ends the sessions with them. It is the only way to remove one.
    pub(super) replace: bool,
    pub(super) peers: Vec<WgPeerGenlConfig>,
}

/// What makes `applied` into `wanted`, and `None` when nothing has to. A peer that stays as it is is left out, because WireGuard may have learnt a newer address of it than this host knows.
pub(super) fn change(applied: &WireGuardPeers, wanted: &WireGuardPeers) -> Option<PeerChange> {
    let replace = applied.keys().any(|key| !wanted.contains_key(key));
    let peers: Vec<_> = wanted
        .iter()
        .filter(|(key, peer)| replace || applied.get(*key) != Some(peer))
        .map(|(_, peer)| peer.clone())
        .collect();
    (replace || !peers.is_empty()).then_some(PeerChange { replace, peers })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u8, addresses: &[(UnderlayTier, &str)]) -> TunnelPeer {
        TunnelPeer {
            host: HostId([id; 32]),
            offer: TunnelOffer { public_key: [id; 32], port: 9471 },
            addresses: addresses.iter().map(|(tier, addr)| (*tier, addr.parse().unwrap())).collect(),
        }
    }

    fn address(host: HostId) -> Ipv6Addr {
        Ipv6Addr::from([host.0[0]; 16])
    }

    #[test]
    fn the_underlays_are_in_the_order_of_their_tiers() {
        assert!(UNDERLAYS.is_sorted_by_key(|(tier, _)| *tier));
        assert_eq!(port(9471, UnderlayTier::DirectThunderbolt), Some(9471));
        assert_eq!(port(9471, UnderlayTier::Wan), Some(9473));
        assert_eq!(port(u16::MAX, UnderlayTier::Wan), None);
    }

    #[test]
    fn a_peer_is_on_every_interface_with_the_address_it_has_there() {
        let peers = [peer(1, &[(UnderlayTier::DirectLan, "192.0.2.1:9471")])];
        let endpoint = |tier| {
            let peers = wireguard_peers(tier, &peers, address);
            let peer = &peers[&[1; 32]];
            assert_eq!(peer.allowed_ips, [WgAllowedIp::host_ula_128(address(HostId([1; 32])))]);
            assert_eq!(peer.persistent_keepalive_secs > 0, peer.endpoint.is_some());
            peer.endpoint
        };
        assert_eq!(endpoint(UnderlayTier::DirectLan), Some("192.0.2.1:9472".parse().unwrap()));
        assert_eq!(endpoint(UnderlayTier::Wan), None);
    }

    #[test]
    fn only_what_differs_is_changed() {
        let of = |peers: &[TunnelPeer]| wireguard_peers(UnderlayTier::DirectLan, peers, address);
        let at = |id, addr| peer(id, &[(UnderlayTier::DirectLan, addr)]);
        let [one, two] = [at(1, "192.0.2.1:1"), at(2, "192.0.2.2:1")];
        let both = of(&[one.clone(), two.clone()]);
        assert_eq!(change(&both, &both), None);

        let moved = of(&[one.clone(), at(2, "192.0.2.3:1")]);
        let peers = vec![moved[&[2; 32]].clone()];
        assert_eq!(change(&both, &moved), Some(PeerChange { replace: false, peers }));

        // The other peer has to be named again, or it would go too.
        let peers = vec![both[&[1; 32]].clone()];
        assert_eq!(change(&both, &of(&[one])), Some(PeerChange { replace: true, peers }));
        assert_eq!(change(&both, &of(&[])), Some(PeerChange { replace: true, peers: Vec::new() }));
    }

    #[test]
    fn a_session_counts_more_than_an_address() {
        let peer = peer(1, &[(UnderlayTier::DirectLan, "192.0.2.1:1")]);
        assert_eq!(peer.underlay(|_| false), "lan");
        assert_eq!(peer.underlay(|id| id == "wan"), "wan");
        assert_eq!(peer.underlay(|_| true), "tb");
        let unknown = TunnelPeer { addresses: BTreeMap::new(), ..peer };
        assert_eq!(unknown.underlay(|_| false), "wan");
    }

    #[test]
    fn hosts_that_state_one_key_are_found() {
        let [one, two] = [peer(1, &[]), peer(2, &[])];
        assert_eq!(sharing_a_key(&[one.clone(), two.clone()]), BTreeSet::new());
        let thief = TunnelPeer { offer: one.offer, ..peer(3, &[]) };
        assert_eq!(sharing_a_key(&[one.clone(), two, thief.clone()]), BTreeSet::from([one.host, thief.host]));
    }
}
