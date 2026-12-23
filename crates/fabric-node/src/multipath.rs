//! Multi-path underlay discovery, RTT ranking, instant path failover (`direct-thunderbolt` ->
//! `direct-lan` -> `wan`), and deterministic `wg_vip` / `VIP-Moved` owner tracking.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;

use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, FabricId, HostId, derive_nat64_cgnat_v4, derive_underlay_ula, derive_wg_vip};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};

/// Ordered network path preference tiers matching `linkd` / `overwire` specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum UnderlayTier {
    #[n(0)]
    DirectThunderbolt = 0,
    #[n(1)]
    DirectLan = 1,
    #[n(2)]
    Wan = 2,
}

impl UnderlayTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectThunderbolt => "direct-thunderbolt",
            Self::DirectLan => "direct-lan",
            Self::Wan => "wan",
        }
    }
}

/// Reachable peer RPC endpoint classified by physical underlay tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct UnderlayAddr {
    #[n(0)]
    pub tier: UnderlayTier,
    #[n(1)]
    pub addr: String,
    #[n(2)]
    pub iface: String,
    #[n(3)]
    pub ula_v6: String,
}

/// Monotonic `VIP-Moved` owner redirect binding a logical VM `wg_vip` to its current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct VipMovedRecord {
    #[n(0)]
    pub vm_name: String,
    #[n(1)]
    pub wg_vip: String,
    #[n(2)]
    pub nat46_v4: String,
    #[n(3)]
    pub owner_host_id: HostId,
    #[n(4)]
    pub owner_node: String,
    #[n(5)]
    pub epoch: u64,
}

/// Derive deterministic `wg_vip` (IPv6 ULA) and NAT46 IPv4 address for a named VM.
pub fn derive_vm_vip(fabric_id: FabricId, vm_name: &str) -> (Ipv6Addr, Ipv4Addr) {
    let entity = EntityId(*blake3::hash(format!("fabric/vm-vip/v1/{vm_name}").as_bytes()).as_bytes());
    let vip = derive_wg_vip(fabric_id, &entity);
    let v4 = derive_nat64_cgnat_v4(vip);
    (vip, v4)
}

/// Classify an IPv4 address into `DirectThunderbolt`, `DirectLan`, or `Wan`.
pub fn classify_ipv4_tier(ip: Ipv4Addr, iface: &str) -> UnderlayTier {
    classify_underlay_path(ip, iface, false)
}

/// Classify an IPv4 address into `DirectThunderbolt`, `DirectLan`, or `Wan`, accepting
/// `linkd`-managed `169.254.0.0/16` link-local direct cables and `/32` transit routes when
/// `is_linkd_direct` is true.
pub fn classify_underlay_path(ip: Ipv4Addr, iface: &str, is_linkd_direct: bool) -> UnderlayTier {
    let o = ip.octets();
    let if_low = iface.to_ascii_lowercase();
    if o[0] == 10 && o[1] == 77 {
        return UnderlayTier::DirectThunderbolt;
    }
    if o[0] == 10 && o[1] == 42 && o[2] == 0 && (if_low.starts_with("bridge") || if_low.starts_with("en")) {
        return UnderlayTier::DirectThunderbolt;
    }
    if is_linkd_direct && ip.is_link_local() {
        return if if_low.starts_with("bridge") || if_low.starts_with("tb") || if_low.starts_with("usb") {
            UnderlayTier::DirectThunderbolt
        } else {
            UnderlayTier::DirectLan
        };
    }
    // Tailscale CGNAT space (100.64.0.0/10) is treated as overlay WAN.
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return UnderlayTier::Wan;
    }
    if o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16..=31).contains(&o[1])) {
        return UnderlayTier::DirectLan;
    }
    UnderlayTier::Wan
}

/// Discover local non-loopback, non-container IPv4 underlays bound to `listen_port`.
pub fn discover_local_underlays(
    fabric_id: FabricId,
    host_id: &HostId,
    listen_port: u16,
    advertise_addr: &str,
) -> Vec<UnderlayAddr> {
    let mut found = Vec::new();
    let mut seen_addrs = std::collections::BTreeSet::new();

    for (iface, ip) in scan_local_ipv4_ifaces() {
        let if_low = iface.to_ascii_lowercase();
        if ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || if_low.starts_with("docker")
            || if_low.starts_with("cni")
            || if_low.starts_with("fabricbr")
            || if_low.starts_with("tailnetd")
            || if_low == "bridge100"
            || if_low == "bridge101"
            || (ip.octets()[0] == 198 && (18..=19).contains(&ip.octets()[1]))
            || (ip.octets()[0] == 10 && ip.octets()[1] == 200)
        {
            continue;
        }
        let tier = classify_ipv4_tier(ip, &iface);
        let addr = SocketAddr::new(IpAddr::V4(ip), listen_port).to_string();
        if seen_addrs.insert(addr.clone()) {
            let ula = derive_underlay_ula(fabric_id, host_id, &iface).to_string();
            found.push(UnderlayAddr {
                tier,
                addr,
                iface,
                ula_v6: ula,
            });
        }
    }

    if !advertise_addr.is_empty() && seen_addrs.insert(advertise_addr.to_string()) {
        let ula = derive_underlay_ula(fabric_id, host_id, "wan").to_string();
        found.push(UnderlayAddr {
            tier: UnderlayTier::Wan,
            addr: advertise_addr.to_string(),
            iface: "wan".to_string(),
            ula_v6: ula,
        });
    }

    found.sort_by(|a, b| (a.tier, &a.addr).cmp(&(b.tier, &b.addr)));
    found
}

#[cfg(target_os = "linux")]
fn scan_local_ipv4_ifaces() -> Vec<(String, Ipv4Addr)> {
    let Ok(out) = Command::new("ip").args(["-4", "-o", "addr", "show"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut res = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[2] == "inet" {
            let iface = parts[1].to_string();
            if let Some(ip_str) = parts[3].split('/').next() {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    res.push((iface, ip));
                }
            }
        }
    }
    res
}

#[cfg(target_os = "macos")]
fn scan_local_ipv4_ifaces() -> Vec<(String, Ipv4Addr)> {
    let Ok(out) = Command::new("ifconfig").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut res = Vec::new();
    let mut current_iface = String::new();
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            if let Some((name, _)) = line.split_once(':') {
                current_iface = name.trim().to_string();
            }
        } else if let Some(rest) = line.trim().strip_prefix("inet ") {
            if let Some(ip_str) = rest.split_whitespace().next() {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    res.push((current_iface.clone(), ip));
                }
            }
        }
    }
    res
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scan_local_ipv4_ifaces() -> Vec<(String, Ipv4Addr)> {
    Vec::new()
}

#[derive(Debug, Clone)]
struct PathHealth {
    rtt_us: Option<u64>,
    cooldown_until_ms: u64,
    fail_count: u32,
}

/// Multi-path peer selector ranking `direct-thunderbolt` -> `direct-lan` -> `wan` with
/// automatic failure cooldown and monotonic `VIP-Moved` owner table.
#[derive(Debug, Default)]
pub struct MultipathRouter {
    health: BTreeMap<String, PathHealth>,
    vips: BTreeMap<String, VipMovedRecord>,
}

impl MultipathRouter {
    /// Record a successful RPC round-trip latency against `addr`.
    pub fn record_success(&mut self, addr: &str, rtt_us: u64) {
        self.health.insert(
            addr.to_string(),
            PathHealth {
                rtt_us: Some(rtt_us),
                cooldown_until_ms: 0,
                fail_count: 0,
            },
        );
    }

    /// Put a failing underlay address into exponential cooldown (`60s` -> `120s` -> `240s`).
    pub fn record_failure(&mut self, addr: &str) {
        let now_ms = BootTime::now().as_millis();
        let entry = self.health.entry(addr.to_string()).or_insert(PathHealth {
            rtt_us: None,
            cooldown_until_ms: 0,
            fail_count: 0,
        });
        entry.fail_count = entry.fail_count.saturating_add(1);
        let cooldown_ms = (60_000u64 << entry.fail_count.saturating_sub(1).min(2)).min(300_000);
        entry.cooldown_until_ms = now_ms.saturating_add(cooldown_ms);
    }

    /// Rank candidate underlay endpoints for one peer (healthy proven preferred, then tier, then RTT).
    pub fn rank_candidates(&self, underlays: &[UnderlayAddr], fallback: &str) -> Vec<(UnderlayTier, String)> {
        let now_ms = BootTime::now().as_millis();
        let mut cands: Vec<(bool, bool, UnderlayTier, u64, String)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();

        for u in underlays {
            if !u.addr.is_empty() && seen.insert(u.addr.clone()) {
                let h = self.health.get(&u.addr);
                let cooled = h.is_some_and(|st| st.cooldown_until_ms > now_ms);
                // Only demote an unproven failed path while its cooldown is active so direct
                // links recover automatically ahead of WAN once the peer comes back online.
                let failed_unproven =
                    cooled && h.is_some_and(|st| st.fail_count > 0 && st.rtt_us.is_none());
                let rtt = h.and_then(|st| st.rtt_us).unwrap_or(u64::MAX / 2);
                cands.push((cooled, failed_unproven, u.tier, rtt, u.addr.clone()));
            }
        }
        if !fallback.is_empty() && seen.insert(fallback.to_string()) {
            let h = self.health.get(fallback);
            let cooled = h.is_some_and(|st| st.cooldown_until_ms > now_ms);
            let failed_unproven =
                cooled && h.is_some_and(|st| st.fail_count > 0 && st.rtt_us.is_none());
            let rtt = h.and_then(|st| st.rtt_us).unwrap_or(u64::MAX / 2);
            cands.push((
                cooled,
                failed_unproven,
                UnderlayTier::Wan,
                rtt,
                fallback.to_string(),
            ));
        }
        cands.sort_by(|a, b| (a.0, a.1, a.2, a.3, &a.4).cmp(&(b.0, b.1, b.2, b.3, &b.4)));
        cands.into_iter().map(|(_, _, t, _, a)| (t, a)).collect()
    }

    /// Return higher-tier direct underlay addresses that are either unprobed or past cooldown
    /// so the background prober can promote them back ahead of WAN automatically.
    pub fn stale_higher_tier_candidates(
        &self,
        underlays: &[UnderlayAddr],
        fallback: &str,
    ) -> Vec<String> {
        let now_ms = BootTime::now().as_millis();
        let active = self.active_summary(underlays, fallback);
        let active_addr = active.as_ref().map(|(_, _, a)| a.as_str());
        let active_tier = active.as_ref().map(|(t, _, _)| *t).unwrap_or(UnderlayTier::Wan);
        let mut out = Vec::new();
        for u in underlays {
            if !matches!(u.tier, UnderlayTier::DirectThunderbolt | UnderlayTier::DirectLan) {
                continue;
            }
            let cooled = self
                .health
                .get(&u.addr)
                .is_some_and(|st| st.cooldown_until_ms > now_ms);
            let unproven = self
                .health
                .get(&u.addr)
                .is_none_or(|st| st.rtt_us.is_none());
            if active_addr == Some(u.addr.as_str()) && !unproven {
                continue;
            }
            if !cooled && (u.tier < active_tier || unproven) {
                out.push(u.addr.clone());
            }
        }
        out
    }

    /// Return best observed `(tier, rtt_us, addr)` for diagnostics.
    pub fn active_summary(&self, underlays: &[UnderlayAddr], fallback: &str) -> Option<(UnderlayTier, Option<u64>, String)> {
        let ranked = self.rank_candidates(underlays, fallback);
        let (tier, addr) = ranked.into_iter().next()?;
        let rtt = self.health.get(&addr).and_then(|h| h.rtt_us);
        Some((tier, rtt, addr))
    }

    /// Apply a monotonic `VIP-Moved` update (returns `true` if newer or newly learned).
    pub fn apply_vip_moved(&mut self, rec: VipMovedRecord) -> bool {
        if let Some(existing) = self.vips.get(&rec.vm_name) {
            if rec.epoch < existing.epoch {
                return false;
            }
            if rec == *existing {
                return false;
            }
        }
        self.vips.insert(rec.vm_name.clone(), rec);
        true
    }

    pub fn get_vip(&self, vm_name: &str) -> Option<&VipMovedRecord> {
        self.vips.get(vm_name)
    }

    pub fn all_vips(&self) -> Vec<VipMovedRecord> {
        self.vips.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipath_prefers_thunderbolt_then_lan_then_wan_and_fails_over() {
        let mut router = MultipathRouter::default();
        let underlays = vec![
            UnderlayAddr {
                tier: UnderlayTier::Wan,
                addr: "100.70.0.1:19471".into(),
                iface: "ts0".into(),
                ula_v6: "fd00::3".into(),
            },
            UnderlayAddr {
                tier: UnderlayTier::DirectLan,
                addr: "10.0.128.1:19471".into(),
                iface: "eth0".into(),
                ula_v6: "fd00::2".into(),
            },
            UnderlayAddr {
                tier: UnderlayTier::DirectThunderbolt,
                addr: "10.77.1.1:19471".into(),
                iface: "tb0".into(),
                ula_v6: "fd00::1".into(),
            },
        ];
        let ranked = router.rank_candidates(&underlays, "100.70.0.1:19471");
        assert_eq!(ranked[0].0, UnderlayTier::DirectThunderbolt);
        assert_eq!(ranked[1].0, UnderlayTier::DirectLan);
        assert_eq!(ranked[2].0, UnderlayTier::Wan);

        router.record_failure("10.77.1.1:19471");
        let after = router.rank_candidates(&underlays, "100.70.0.1:19471");
        assert_eq!(after[0].0, UnderlayTier::DirectLan);
    }

    #[test]
    fn classify_tiers_correctly() {
        assert_eq!(
            classify_ipv4_tier(Ipv4Addr::new(10, 77, 1, 2), "en4"),
            UnderlayTier::DirectThunderbolt
        );
        assert_eq!(
            classify_ipv4_tier(Ipv4Addr::new(10, 42, 0, 4), "bridge0"),
            UnderlayTier::DirectThunderbolt
        );
        assert_eq!(
            classify_ipv4_tier(Ipv4Addr::new(10, 0, 68, 247), "en8"),
            UnderlayTier::DirectLan
        );
        assert_eq!(
            classify_ipv4_tier(Ipv4Addr::new(100, 114, 248, 85), "utun1"),
            UnderlayTier::Wan
        );
        assert_eq!(
            classify_underlay_path(Ipv4Addr::new(169, 254, 12, 1), "bridge0", true),
            UnderlayTier::DirectThunderbolt
        );
        assert_eq!(
            classify_underlay_path(Ipv4Addr::new(169, 254, 12, 1), "en5", true),
            UnderlayTier::DirectLan
        );
    }

    #[test]
    fn failed_unproven_direct_link_recovers_after_cooldown_and_surfaces_for_probing() {
        let mut router = MultipathRouter::default();
        let underlays = vec![
            UnderlayAddr {
                tier: UnderlayTier::DirectThunderbolt,
                addr: "169.254.12.1:19471".into(),
                iface: "bridge0".into(),
                ula_v6: "fd00::1".into(),
            },
            UnderlayAddr {
                tier: UnderlayTier::Wan,
                addr: "100.70.0.1:19471".into(),
                iface: "wan".into(),
                ula_v6: "fd00::2".into(),
            },
        ];
        router.record_failure("169.254.12.1:19471");
        let during_cooldown = router.rank_candidates(&underlays, "100.70.0.1:19471");
        assert_eq!(during_cooldown[0].1, "100.70.0.1:19471");
        assert!(
            router
                .stale_higher_tier_candidates(&underlays, "100.70.0.1:19471")
                .is_empty()
        );
        router.health.get_mut("169.254.12.1:19471").unwrap().cooldown_until_ms = 0;
        let recovered = router.rank_candidates(&underlays, "100.70.0.1:19471");
        assert_eq!(recovered[0].1, "169.254.12.1:19471");

        router.health.remove("169.254.12.1:19471");
        router.record_success("100.70.0.1:19471", 25_000);
        let stale = router.stale_higher_tier_candidates(&underlays, "100.70.0.1:19471");
        assert_eq!(stale, vec!["169.254.12.1:19471".to_string()]);
    }
}
