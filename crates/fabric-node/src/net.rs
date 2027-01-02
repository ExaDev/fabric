//! Embedded pure-Rust peer DNS (RFC 1035 `*.fabric.internal`) and bridge-scoped DHCPv4 server
//! for Linux `virtio-net` TAP guests (`02:fa:b0:*` MAC prefix).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::Mutex;
use std::time::Duration;

use fabric_schema::identity::FabricId;
use tokio::net::UdpSocket;

use crate::stop_signal::StopSignal;

pub const FABRIC_DNS_SUFFIX: &str = ".fabric.internal";
pub const FABRIC_BRIDGE_DEFAULT: &str = "fabricbr0";

/// The address of this host on that bridge, where its microVMs ask for names.
pub const FABRIC_BRIDGE_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);

/// The bridge of this host that microVMs are on if it is there: `FABRIC_NET_BRIDGE`, or else [`FABRIC_BRIDGE_DEFAULT`].
pub fn host_bridge() -> String {
    std::env::var("FABRIC_NET_BRIDGE").unwrap_or_else(|_| FABRIC_BRIDGE_DEFAULT.to_string())
}
pub const FABRIC_BRIDGE_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
pub const FABRIC_BRIDGE_SUBNET: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
pub const FABRIC_MAC_PREFIX: [u8; 3] = [0x02, 0xfa, 0xb0];

/// Parsed minimal RFC 1035 single-question DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parse the header and first question of an RFC 1035 UDP DNS query packet.
pub fn parse_dns_query(pkt: &[u8]) -> Option<DnsQuery> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    pos += 4;
    Some(DnsQuery {
        id,
        qname: labels.join("."),
        qtype,
        qclass,
        question_end: pos,
    })
}

/// Encode an RFC 1035 DNS A-record response (or NXDOMAIN when `ips` is empty).
pub fn build_dns_a_response(query_pkt: &[u8], query: &DnsQuery, ips: &[[u8; 4]], ttl: u32) -> Vec<u8> {
    let q_slice = &query_pkt[12..query.question_end.min(query_pkt.len())];
    let rd_flag = query_pkt.get(2).copied().unwrap_or(0) & 0x01;
    let is_a_query = query.qtype == 1 && query.qclass == 1;
    let answers = if is_a_query { ips } else { &[] };
    let rcode = if !is_a_query {
        0u8 // NOERROR empty answer for AAAA etc.
    } else if answers.is_empty() {
        3u8 // NXDOMAIN
    } else {
        0u8
    };

    let mut out = Vec::with_capacity(12 + q_slice.len() + answers.len() * 16);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.push(0x80 | 0x04 | rd_flag); // QR=1, AA=1, RD mirrored
    out.push(0x80 | rcode); // RA=1, RCODE
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    let ancount = u16::try_from(answers.len()).unwrap_or(0);
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(q_slice);
    for ip in answers {
        out.extend_from_slice(&[0xc0, 0x0c]); // Name pointer to offset 12
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        out.extend_from_slice(ip);
    }
    out
}

/// Encode a minimal RFC 1035 single-question DNS A query packet (used by unit tests & probes).
pub fn build_dns_a_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

/// Check whether a normalized DNS query name targets `*.fabric.internal` (ASCII case-insensitive).
pub fn extract_fabric_node_label(name: &str) -> Option<&str> {
    let (node, fabric) = fabric_dns_target(name)?;
    fabric.is_none().then_some(node)
}

/// Parse a short node name or a node name qualified by its fabric ID.
pub(crate) fn fabric_dns_target(name: &str) -> Option<(&str, Option<FabricId>)> {
    let clean = name.trim().trim_end_matches('.');
    let split = clean.len().checked_sub(FABRIC_DNS_SUFFIX.len())?;
    let (label, suffix) = clean.split_at_checked(split)?;
    if label.is_empty() || !suffix.eq_ignore_ascii_case(FABRIC_DNS_SUFFIX) {
        return None;
    }
    match label.split_once('.') {
        Some((node, fabric)) if !node.is_empty() => Some((node, Some(FabricId::from_hex(fabric).ok()?))),
        Some(_) => None,
        None => Some((label, None)),
    }
}

/// Read host upstream IPv4 nameservers from `/etc/resolv.conf` (falling back to 1.1.1.1 / 8.8.8.8).
pub fn load_upstream_nameservers() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("nameserver") {
                if let Some(ip_str) = rest.split_whitespace().next() {
                    if let Ok(IpAddr::V4(v4)) = ip_str.parse::<IpAddr>() {
                        if v4 != FABRIC_BRIDGE_IP && !v4.is_loopback() {
                            servers.push(SocketAddr::new(IpAddr::V4(v4), 53));
                        }
                    }
                }
            }
        }
    }
    if servers.is_empty() {
        servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    }
    servers
}

/// Forward a raw UDP DNS query to host upstream nameservers with bounded timeout.
pub async fn forward_dns_upstream(pkt: &[u8], upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    for &up in upstreams {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        if sock.send_to(pkt, up).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await
        {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

/// Spawn an RFC 1035 UDP DNS server resolving `*.fabric.internal` via `resolve_fn` and forwarding
/// all other domains upstream.
pub async fn spawn_fabric_dns_server<F, Fut>(
    bind_addr: SocketAddr,
    shutdown: Arc<StopSignal>,
    resolve_fn: F,
) -> std::io::Result<SocketAddr>
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Vec<[u8; 4]>> + Send + 'static,
{
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let local = sock.local_addr()?;
    let upstreams = Arc::new(load_upstream_nameservers());
    let resolver = Arc::new(resolve_fn);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                () = shutdown.notified() => break,
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, src)) = res else { break; };
                    let pkt = buf[..n].to_vec();
                    let sock_c = Arc::clone(&sock);
                    let up_c = Arc::clone(&upstreams);
                    let res_c = Arc::clone(&resolver);
                    tokio::spawn(async move {
                        let Some(query) = parse_dns_query(&pkt) else {
                            return;
                        };
                        if query.qname.ends_with(FABRIC_DNS_SUFFIX)
                            || query.qname == "fabric.internal"
                        {
                            let ips = res_c(query.qname.clone()).await;
                            let reply = build_dns_a_response(&pkt, &query, &ips, 10);
                            let _ = sock_c.send_to(&reply, src).await;
                        } else if let Some(reply) = forward_dns_upstream(&pkt, &up_c).await {
                            let _ = sock_c.send_to(&reply, src).await;
                        }
                    });
                }
            }
        }
    });
    Ok(local)
}

/// Deterministic bridge IPv4 allocator scoped to Fabric guest MAC prefix `02:fa:b0:*`.
#[derive(Debug, Default)]
pub struct DhcpLeaseTable {
    leases: BTreeMap<[u8; 6], Ipv4Addr>,
}

impl DhcpLeaseTable {
    pub fn assign(&mut self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        if mac[0..3] != FABRIC_MAC_PREFIX {
            return None;
        }
        if let Some(&ip) = self.leases.get(&mac) {
            return Some(ip);
        }
        let h = blake3::hash(&mac);
        let start = 10u8 + (h.as_bytes()[0] % 240);
        for offset in 0..240u8 {
            let last = 10u8 + ((start - 10 + offset) % 240);
            let candidate = Ipv4Addr::new(10, 200, 0, last);
            if !self.leases.values().any(|&v| v == candidate) {
                self.leases.insert(mac, candidate);
                return Some(candidate);
            }
        }
        None
    }

    /// Look up an already-leased IPv4 address for a guest MAC.
    pub fn lookup(&self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        self.leases.get(&mac).copied()
    }
}

/// Handle one raw DHCPv4 packet and return `(response_bytes, broadcast_dest_port_68)` if the
/// packet came from a Fabric `02:fa:b0:*` MAC address (`DHCPDISCOVER` -> `OFFER`,
/// `DHCPREQUEST` -> `ACK`).
pub fn handle_dhcp_packet(pkt: &[u8], leases: &mut DhcpLeaseTable) -> Option<Vec<u8>> {
    const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
    const DHCPDISCOVER: u8 = 1;
    const DHCPOFFER: u8 = 2;
    const DHCPREQUEST: u8 = 3;
    const DHCPACK: u8 = 5;

    if pkt.len() < 240 || pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 6 {
        return None;
    }
    if pkt[236..240] != MAGIC_COOKIE {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&pkt[28..34]);
    let assigned_ip = leases.assign(mac)?;

    let mut msg_type = None;
    let mut pos = 240usize;
    while pos < pkt.len() {
        let opt = pkt[pos];
        pos += 1;
        if opt == 255 {
            break;
        }
        if opt == 0 {
            continue;
        }
        let len = *pkt.get(pos)? as usize;
        pos += 1;
        let val = pkt.get(pos..pos + len)?;
        if opt == 53 && len == 1 {
            msg_type = Some(val[0]);
        }
        pos += len;
    }

    let reply_type = match msg_type {
        Some(DHCPDISCOVER) => DHCPOFFER,
        Some(DHCPREQUEST) => DHCPACK,
        _ => return None,
    };

    let mut out = vec![0u8; 300];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = 6; // hlen
    out[4..8].copy_from_slice(&pkt[4..8]); // xid
    out[10..12].copy_from_slice(&pkt[10..12]); // flags
    out[16..20].copy_from_slice(&assigned_ip.octets()); // yiaddr
    out[20..24].copy_from_slice(&FABRIC_BRIDGE_IP.octets()); // siaddr
    out[28..34].copy_from_slice(&mac); // chaddr
    out[236..240].copy_from_slice(&MAGIC_COOKIE);

    let mut w = 240usize;
    let mut push_opt = |code: u8, data: &[u8]| {
        out[w] = code;
        out[w + 1] = data.len() as u8;
        out[w + 2..w + 2 + data.len()].copy_from_slice(data);
        w += 2 + data.len();
    };
    push_opt(53, &[reply_type]); // DHCP Message Type
    push_opt(54, &FABRIC_BRIDGE_IP.octets()); // Server Identifier
    push_opt(51, &3600u32.to_be_bytes()); // Lease Time (1h)
    push_opt(1, &FABRIC_BRIDGE_SUBNET.octets()); // Subnet Mask
    push_opt(3, &FABRIC_BRIDGE_IP.octets()); // Router
    push_opt(6, &FABRIC_BRIDGE_IP.octets()); // DNS Server
    out[w] = 255; // End
    out.truncate(w + 1);
    Some(out)
}

/// Spawn a bridge-scoped pure-Rust DHCPv4 server bound directly to `bridge_name` (Linux only).
#[cfg(target_os = "linux")]
pub async fn spawn_bridge_dhcp_server(
    bridge_name: &str,
    shutdown: Arc<StopSignal>,
) -> std::io::Result<()> {
    spawn_bridge_dhcp_server_with_leases(
        bridge_name,
        Arc::new(Mutex::new(DhcpLeaseTable::default())),
        shutdown,
    )
    .await
}

/// Spawn a bridge-scoped DHCPv4 server sharing `leases` with `fabricd` for Level-0 guest IP lookup.
#[cfg(target_os = "linux")]
pub async fn spawn_bridge_dhcp_server_with_leases(
    bridge_name: &str,
    leases: Arc<Mutex<DhcpLeaseTable>>,
    shutdown: Arc<StopSignal>,
) -> std::io::Result<()> {
    if !std::path::Path::new("/sys/class/net").join(bridge_name).exists() {
        return Ok(());
    }
    let sock2 = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock2.set_reuse_address(true)?;
    sock2.set_broadcast(true)?;
    sock2.set_nonblocking(true)?;
    sock2.bind_device(Some(bridge_name.as_bytes()))?;
    let bind_addr: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 67);
    sock2.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock2.into();
    let sock = UdpSocket::from_std(std_sock)?;
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let bcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 68);
        loop {
            tokio::select! {
                () = shutdown.notified() => break,
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, _src)) = res else { break; };
                    let reply_opt = leases
                        .lock()
                        .ok()
                        .and_then(|mut tbl| handle_dhcp_packet(&buf[..n], &mut tbl));
                    if let Some(reply) = reply_opt {
                        let _ = sock.send_to(&reply, bcast).await;
                    }
                }
            }
        }
    });
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn spawn_bridge_dhcp_server(
    _bridge_name: &str,
    _shutdown: Arc<StopSignal>,
) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn spawn_bridge_dhcp_server_with_leases(
    _bridge_name: &str,
    _leases: Arc<std::sync::Mutex<DhcpLeaseTable>>,
    _shutdown: Arc<StopSignal>,
) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_parse_and_response_encode() {
        let q_bytes = build_dns_a_query(0x1234, "Alpha.Fabric.Internal");
        let parsed = parse_dns_query(&q_bytes).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.qname, "alpha.fabric.internal");
        assert_eq!(extract_fabric_node_label(&parsed.qname), Some("alpha"));

        let resp = build_dns_a_response(&q_bytes, &parsed, &[[10, 200, 0, 42]], 10);
        assert_eq!(&resp[0..2], &0x1234u16.to_be_bytes());
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT=1
        assert_eq!(&resp[resp.len() - 4..], &[10, 200, 0, 42]);

        let nx = build_dns_a_response(&q_bytes, &parsed, &[], 10);
        assert_eq!(nx[3] & 0x0f, 3); // NXDOMAIN
    }

    #[test]
    fn dhcp_mac_filter_and_discover_request_roundtrip() {
        let mut tbl = DhcpLeaseTable::default();
        let make_pkt = |mac: [u8; 6], msg_type: u8| {
            let mut p = vec![0u8; 244];
            p[0] = 1;
            p[1] = 1;
            p[2] = 6;
            p[4..8].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            p[28..34].copy_from_slice(&mac);
            p[236..240].copy_from_slice(&[99, 130, 83, 99]);
            p[240] = 53;
            p[241] = 1;
            p[242] = msg_type;
            p[243] = 255;
            p
        };

        // Non-Fabric MAC must be ignored so host LAN DHCP is never affected.
        assert!(handle_dhcp_packet(&make_pkt([0xaa, 0xbb, 0xcc, 1, 2, 3], 1), &mut tbl).is_none());

        let mac = [0x02, 0xfa, 0xb0, 0x12, 0x34, 0x56];
        let offer = handle_dhcp_packet(&make_pkt(mac, 1), &mut tbl).unwrap();
        assert_eq!(offer[0], 2);
        assert_eq!(offer[242], 2); // DHCPOFFER
        assert_eq!(&offer[16..19], &[10, 200, 0]);
        let ip_offer = offer[19];

        let ack = handle_dhcp_packet(&make_pkt(mac, 3), &mut tbl).unwrap();
        assert_eq!(ack[242], 5); // DHCPACK
        assert_eq!(ack[19], ip_offer);
    }
}
