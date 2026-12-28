#![forbid(unsafe_code)]
//! Pure-Rust built-in DHCPv4, DNS, ICMP echo, and outbound TCP/UDP NAT gateway for `core.vmm`.
//!
//! Leaves inbound TCP aimed at `NET_GW_IP` (`10.200.0.1`) completely untouched so Level 0
//! black-box `L2NetTcpBridge` SSH sessions over `net_socket` continue to work verbatim.

use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const NET_GW_MAC: [u8; 6] = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0xfe];
pub const NET_GW_IP: [u8; 4] = [10, 200, 0, 1];
pub const NET_GUEST_IP: [u8; 4] = [10, 200, 0, 42];
pub const NET_MASK: [u8; 4] = [255, 255, 255, 0];

const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];
const MAX_UDP_FLOWS: usize = 128;
const MAX_TCP_FLOWS: usize = 256;
const MAX_ETH_UDP_PAYLOAD: usize = 1472;
const TCP_MSS: usize = 1400;
const TCP_ADV_WIN: u32 = 65_535;
const TCP_MAX_IN_FLIGHT: u32 = 32_768;
const TCP_RETX_TIMEOUT: Duration = Duration::from_millis(250);
const TCP_MAX_RETRIES: u32 = 8;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) >= 0
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + l4.len());
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(l4.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(l4);
    internet_checksum(&pseudo)
}

fn build_eth_ipv4(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + l4_payload.len()) as u16;
    let mut out = Vec::with_capacity(14 + 20 + l4_payload.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&NET_GW_MAC);
    out.extend_from_slice(&[0x08, 0x00]); // IPv4
    out.push(0x45); // v4, IHL=5
    out.push(0x00);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x40, 0x00]); // id=0, DF
    out.push(64); // TTL
    out.push(proto);
    out.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&dst_ip);
    let ip_ck = internet_checksum(&out[14..34]);
    out[24..26].copy_from_slice(&ip_ck.to_be_bytes());
    out.extend_from_slice(l4_payload);
    out
}

fn build_eth_ipv4_udp(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0x00, 0x00]);
    udp.extend_from_slice(payload);
    let mut ck = l4_checksum(src_ip, dst_ip, 17, &udp);
    if ck == 0 {
        ck = 0xffff;
    }
    udp[6..8].copy_from_slice(&ck.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, 17, &udp)
}

#[allow(clippy::too_many_arguments)]
fn build_eth_ipv4_tcp(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let hdr_len = 20 + options.len();
    let data_off = ((hdr_len / 4) as u8) << 4;
    let mut tcp = Vec::with_capacity(hdr_len + payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(data_off);
    tcp.push(flags);
    tcp.extend_from_slice(&window.to_be_bytes());
    tcp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // checksum + urgent
    tcp.extend_from_slice(options);
    tcp.extend_from_slice(payload);
    let ck = l4_checksum(src_ip, dst_ip, 6, &tcp);
    tcp[16..18].copy_from_slice(&ck.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, 6, &tcp)
}

type ParsedIpv4<'a> = ([u8; 4], [u8; 4], u8, &'a [u8]);

fn parse_ipv4(eth: &[u8]) -> Option<ParsedIpv4<'_>> {
    if eth.len() < 34 || eth[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &eth[14..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl || total_len > ip.len() {
        return None;
    }
    let proto = ip[9];
    let src = [ip[12], ip[13], ip[14], ip[15]];
    let dst = [ip[16], ip[17], ip[18], ip[19]];
    Some((src, dst, proto, &ip[ihl..total_len]))
}

fn is_bcast_or_mcast(ip: [u8; 4]) -> bool {
    ip == [255, 255, 255, 255]
        || ip == [10, 200, 0, 255]
        || (ip[0] & 0xf0) == 0xe0
        || ip == [0, 0, 0, 0]
}

/// The IPv4 nameservers that this host uses, or public ones if it has none.
pub fn host_nameservers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(v4) = tok.parse::<Ipv4Addr>() {
                        if v4.octets() != NET_GW_IP && !v4.is_unspecified() {
                            out.push(SocketAddr::new(IpAddr::V4(v4), 53));
                        }
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct UdpFlowKey {
    guest_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
}

struct UdpFlow {
    sock: UdpSocket,
    reply_src_ip: [u8; 4],
    reply_src_port: u16,
    guest_ip: [u8; 4],
    last_active: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TcpFlowKey {
    guest_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
}

struct NatTxSeg {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
    sent_at: Instant,
    retries: u32,
}

impl NatTxSeg {
    fn end_seq(&self) -> u32 {
        self.seq
            .wrapping_add(self.payload.len() as u32)
            .wrapping_add(u32::from((self.flags & TCP_FIN) != 0))
    }
}

enum TcpConnState {
    Connecting,
    Established(TcpStream),
}

struct TcpFlow {
    conn_id: u64,
    guest_ip: [u8; 4],
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    guest_nxt: u32,
    peer_window: u16,
    syn_ack_sent_at: Option<Instant>,
    syn_ack_retries: u32,
    syn_ack_acked: bool,
    tx_to_host: VecDeque<u8>,
    guest_fin_received: bool,
    host_write_shutdown: bool,
    host_eof: bool,
    unacked: VecDeque<NatTxSeg>,
    state: TcpConnState,
    last_active: Instant,
}

struct ConnectResult {
    key: TcpFlowKey,
    conn_id: u64,
    stream: Result<TcpStream, String>,
}

/// Pure-Rust user-mode NAT gateway (DHCPv4, ICMP echo, DNS/UDP NAT, non-blocking TCP NAT).
pub struct CoreVmmNatGateway {
    nameservers: Box<dyn FnMut() -> Vec<SocketAddr> + Send>,
    udp_flows: BTreeMap<UdpFlowKey, UdpFlow>,
    tcp_flows: BTreeMap<TcpFlowKey, TcpFlow>,
    connect_tx: Sender<ConnectResult>,
    connect_rx: Mutex<Receiver<ConnectResult>>,
    next_conn_id: u64,
    next_iss: u32,
}

impl CoreVmmNatGateway {
    /// `nameservers` says, for each question that a guest has for the gateway, whom to ask.
    pub fn new(nameservers: impl FnMut() -> Vec<SocketAddr> + Send + 'static) -> Self {
        let (connect_tx, connect_rx) = mpsc::channel();
        Self {
            nameservers: Box::new(nameservers),
            udp_flows: BTreeMap::new(),
            tcp_flows: BTreeMap::new(),
            connect_tx,
            connect_rx: Mutex::new(connect_rx),
            next_conn_id: 1,
            next_iss: 0x4100_0000,
        }
    }

    fn alloc_iss(&mut self) -> u32 {
        let iss = self.next_iss;
        self.next_iss = self.next_iss.wrapping_add(64_000);
        iss
    }

    /// Process a guest TX Ethernet frame. Returns `true` if handled internally by the gateway
    /// (and therefore should NOT be forwarded to `net_socket` / `L2NetTcpBridge`).
    pub fn handle_guest_tx(
        &mut self,
        eth: &[u8],
        guest_mac: [u8; 6],
        rx_queue: &mut VecDeque<Vec<u8>>,
    ) -> bool {
        let Some((src_ip, dst_ip, proto, l4)) = parse_ipv4(eth) else {
            return false;
        };
        match proto {
            1 => self.handle_icmp(src_ip, dst_ip, l4, guest_mac, rx_queue),
            17 => self.handle_udp(src_ip, dst_ip, l4, guest_mac, rx_queue),
            6 => self.handle_tcp(src_ip, dst_ip, l4, guest_mac, rx_queue),
            _ => false,
        }
    }

    /// Drain async TCP connect completions, UDP/DNS replies, TCP reads, and retransmissions.
    pub fn poll_rx(&mut self, guest_mac: [u8; 6], rx_queue: &mut VecDeque<Vec<u8>>) {
        self.poll_udp(guest_mac, rx_queue);
        self.poll_tcp_connects(guest_mac, rx_queue);
        self.poll_tcp_flows(guest_mac, rx_queue);
    }

    fn handle_icmp(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        l4: &[u8],
        guest_mac: [u8; 6],
        rx_queue: &mut VecDeque<Vec<u8>>,
    ) -> bool {
        if dst_ip != NET_GW_IP || l4.len() < 8 || l4[0] != 8 || l4[1] != 0 {
            return false;
        }
        let mut reply = l4.to_vec();
        reply[0] = 0; // Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        let ck = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&ck.to_be_bytes());
        rx_queue.push_back(build_eth_ipv4(guest_mac, NET_GW_IP, src_ip, 1, &reply));
        true
    }

    fn handle_udp(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        l4: &[u8],
        guest_mac: [u8; 6],
        rx_queue: &mut VecDeque<Vec<u8>>,
    ) -> bool {
        if l4.len() < 8 {
            return false;
        }
        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
        if udp_len < 8 || udp_len > l4.len() {
            return false;
        }
        let payload = &l4[8..udp_len];

        // DHCPv4 server (BOOTP request 68 -> 67).
        if src_port == 68 && dst_port == 67 {
            return self.handle_dhcp(src_ip, payload, guest_mac, rx_queue);
        }

        // Only forward DNS queries aimed at the gateway; pass any other gateway UDP through.
        let is_gw_dns = dst_ip == NET_GW_IP && dst_port == 53;
        if dst_ip == NET_GW_IP && !is_gw_dns {
            return false;
        }
        if !is_gw_dns && is_bcast_or_mcast(dst_ip) {
            return false;
        }

        // The first that a datagram can be sent to gets it.
        let targets = if is_gw_dns {
            (self.nameservers)()
        } else {
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::from(dst_ip)), dst_port)]
        };

        let key = UdpFlowKey {
            guest_port: src_port,
            dst_ip,
            dst_port,
        };
        let now = Instant::now();
        self.udp_flows
            .retain(|_, f| now.duration_since(f.last_active) <= UDP_IDLE_TIMEOUT);
        if !self.udp_flows.contains_key(&key) {
            if self.udp_flows.len() >= MAX_UDP_FLOWS {
                if let Some(oldest_key) = self
                    .udp_flows
                    .iter()
                    .min_by_key(|(_, f)| f.last_active)
                    .map(|(k, _)| *k)
                {
                    self.udp_flows.remove(&oldest_key);
                }
            }
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
                return true;
            };
            if sock.set_nonblocking(true).is_err() {
                return true;
            }
            self.udp_flows.insert(
                key,
                UdpFlow {
                    sock,
                    reply_src_ip: if is_gw_dns { NET_GW_IP } else { dst_ip },
                    reply_src_port: if is_gw_dns { 53 } else { dst_port },
                    guest_ip: if src_ip == [0, 0, 0, 0] {
                        NET_GUEST_IP
                    } else {
                        src_ip
                    },
                    last_active: now,
                },
            );
        }
        if let Some(flow) = self.udp_flows.get_mut(&key) {
            flow.last_active = now;
            for target in targets {
                if flow.sock.send_to(payload, target).is_ok() {
                    break;
                }
            }
        }
        true
    }

    fn handle_dhcp(
        &mut self,
        src_ip: [u8; 4],
        bootp: &[u8],
        guest_mac: [u8; 6],
        rx_queue: &mut VecDeque<Vec<u8>>,
    ) -> bool {
        if bootp.len() < 240 || bootp[0] != 1 || bootp[236..240] != DHCP_MAGIC {
            return false;
        }
        let mut msg_type = None;
        let mut pos = 240usize;
        while pos < bootp.len() {
            let opt = bootp[pos];
            pos += 1;
            if opt == 0 {
                continue;
            }
            if opt == 255 {
                break;
            }
            if pos >= bootp.len() {
                break;
            }
            let len = bootp[pos] as usize;
            pos += 1;
            if pos + len > bootp.len() {
                break;
            }
            if opt == 53 && len == 1 {
                msg_type = Some(bootp[pos]);
            }
            pos += len;
        }
        let reply_type = match msg_type {
            Some(1) => 2u8, // DHCPDISCOVER -> DHCPOFFER
            Some(3) => 5u8, // DHCPREQUEST  -> DHCPACK
            _ => return false,
        };
        let mut reply = vec![0u8; 300];
        reply[0] = 2; // BOOTREPLY
        reply[1] = 1; // Ethernet
        reply[2] = 6; // MAC length
        reply[4..8].copy_from_slice(&bootp[4..8]); // xid
        reply[10..12].copy_from_slice(&bootp[10..12]); // flags
        reply[16..20].copy_from_slice(&NET_GUEST_IP); // yiaddr
        reply[20..24].copy_from_slice(&NET_GW_IP); // siaddr
        reply[28..44].copy_from_slice(&bootp[28..44]); // chaddr
        reply[236..240].copy_from_slice(&DHCP_MAGIC);
        let opts: &[u8] = &[
            53, 1, reply_type, // Message Type
            54, 4, NET_GW_IP[0], NET_GW_IP[1], NET_GW_IP[2], NET_GW_IP[3], // Server ID
            51, 4, 0x00, 0x01, 0x51, 0x80, // Lease 86400s
            1, 4, NET_MASK[0], NET_MASK[1], NET_MASK[2], NET_MASK[3], // Subnet Mask
            3, 4, NET_GW_IP[0], NET_GW_IP[1], NET_GW_IP[2], NET_GW_IP[3], // Router
            6, 4, NET_GW_IP[0], NET_GW_IP[1], NET_GW_IP[2], NET_GW_IP[3], // DNS
            255, // End
        ];
        reply[240..240 + opts.len()].copy_from_slice(opts);

        let flags = u16::from_be_bytes([bootp[10], bootp[11]]);
        let (dst_mac, dst_ip) = if (flags & 0x8000) != 0 {
            ([0xff; 6], [255, 255, 255, 255])
        } else {
            let mac = if guest_mac != [0; 6] {
                guest_mac
            } else {
                [
                    bootp[28], bootp[29], bootp[30], bootp[31], bootp[32], bootp[33],
                ]
            };
            let ip = NET_GUEST_IP;
            let _ = src_ip;
            (mac, ip)
        };
        rx_queue.push_back(build_eth_ipv4_udp(
            dst_mac, NET_GW_IP, 67, dst_ip, 68, &reply,
        ));
        true
    }

    fn poll_udp(&mut self, guest_mac: [u8; 6], rx_queue: &mut VecDeque<Vec<u8>>) {
        let now = Instant::now();
        let mut buf = [0u8; 2048];
        for (key, flow) in &mut self.udp_flows {
            for _ in 0..16 {
                match flow.sock.recv_from(&mut buf) {
                    Ok((n, _from)) => {
                        flow.last_active = now;
                        if n <= MAX_ETH_UDP_PAYLOAD {
                            rx_queue.push_back(build_eth_ipv4_udp(
                                guest_mac,
                                flow.reply_src_ip,
                                flow.reply_src_port,
                                flow.guest_ip,
                                key.guest_port,
                                &buf[..n],
                            ));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        self.udp_flows
            .retain(|_, f| now.duration_since(f.last_active) <= UDP_IDLE_TIMEOUT);
    }

    fn handle_tcp(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        l4: &[u8],
        guest_mac: [u8; 6],
        rx_queue: &mut VecDeque<Vec<u8>>,
    ) -> bool {
        // Strictly preserve Level 0 inbound SSH (`L2NetTcpBridge`) on `NET_GW_IP`.
        if dst_ip == NET_GW_IP || is_bcast_or_mcast(dst_ip) {
            return false;
        }
        if l4.len() < 20 {
            return false;
        }
        let guest_port = u16::from_be_bytes([l4[0], l4[1]]);
        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
        let data_off = ((l4[12] >> 4) as usize) * 4;
        if data_off < 20 || data_off > l4.len() {
            return false;
        }
        let flags = l4[13];
        let window = u16::from_be_bytes([l4[14], l4[15]]);
        let payload = &l4[data_off..];
        let key = TcpFlowKey {
            guest_port,
            dst_ip,
            dst_port,
        };
        let now = Instant::now();

        if (flags & TCP_RST) != 0 {
            self.tcp_flows.remove(&key);
            return true;
        }

        if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
            if let Some(existing) = self.tcp_flows.get_mut(&key) {
                if existing.guest_nxt == seq.wrapping_add(1) {
                    if matches!(existing.state, TcpConnState::Established(_))
                        && !existing.syn_ack_acked
                    {
                        let mss_opt = [2u8, 4, 0x05, 0xb4];
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            dst_ip,
                            dst_port,
                            existing.guest_ip,
                            guest_port,
                            existing.iss,
                            existing.guest_nxt,
                            TCP_SYN | TCP_ACK,
                            TCP_ADV_WIN as u16,
                            &mss_opt,
                            &[],
                        ));
                    }
                    return true;
                }
            }
            self.tcp_flows
                .retain(|_, f| now.duration_since(f.last_active) <= TCP_IDLE_TIMEOUT);
            if self.tcp_flows.len() >= MAX_TCP_FLOWS {
                if let Some(oldest_key) = self
                    .tcp_flows
                    .iter()
                    .min_by_key(|(_, f)| f.last_active)
                    .map(|(k, _)| *k)
                {
                    self.tcp_flows.remove(&oldest_key);
                }
            }
            let conn_id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            let iss = self.alloc_iss();
            let flow = TcpFlow {
                conn_id,
                guest_ip: src_ip,
                iss,
                snd_una: iss,
                snd_nxt: iss.wrapping_add(1),
                guest_nxt: seq.wrapping_add(1),
                peer_window: window.max(TCP_MSS as u16),
                syn_ack_sent_at: None,
                syn_ack_retries: 0,
                syn_ack_acked: false,
                tx_to_host: VecDeque::new(),
                guest_fin_received: false,
                host_write_shutdown: false,
                host_eof: false,
                unacked: VecDeque::new(),
                state: TcpConnState::Connecting,
                last_active: now,
            };
            self.tcp_flows.insert(key, flow);

            let tx = self.connect_tx.clone();
            let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(dst_ip)), dst_port);
            let _ = std::thread::Builder::new()
                .name("core-vmm-nat-conn".into())
                .spawn(move || {
                    let res = TcpStream::connect_timeout(&target, Duration::from_secs(5))
                        .and_then(|s| {
                            let _ = s.set_nodelay(true);
                            s.set_nonblocking(true)?;
                            Ok(s)
                        })
                        .map_err(|e| e.to_string());
                    let _ = tx.send(ConnectResult {
                        key,
                        conn_id,
                        stream: res,
                    });
                });
            return true;
        }

        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            // Unknown flow: emit RST so guest clears stale sockets quickly.
            if (flags & TCP_RST) == 0 {
                let rst_seq = if (flags & TCP_ACK) != 0 { ack } else { 0 };
                let rst_ack = seq
                    .wrapping_add(payload.len() as u32)
                    .wrapping_add(u32::from((flags & TCP_FIN) != 0));
                rx_queue.push_back(build_eth_ipv4_tcp(
                    guest_mac,
                    dst_ip,
                    dst_port,
                    src_ip,
                    guest_port,
                    rst_seq,
                    rst_ack,
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                ));
            }
            return true;
        };
        flow.last_active = now;

        if (flags & TCP_ACK) != 0 {
            if !flow.syn_ack_acked
                && matches!(flow.state, TcpConnState::Established(_))
                && seq_ge(ack, flow.iss.wrapping_add(1))
            {
                flow.syn_ack_acked = true;
                flow.snd_una = flow.iss.wrapping_add(1);
            }
            if flow.syn_ack_acked && seq_gt(ack, flow.snd_una) && seq_le(ack, flow.snd_nxt) {
                flow.snd_una = ack;
                while let Some(front) = flow.unacked.front() {
                    if seq_le(front.end_seq(), flow.snd_una) {
                        flow.unacked.pop_front();
                    } else {
                        break;
                    }
                }
            }
            flow.peer_window = window;
        }

        let mut need_ack = false;
        let mut reset_flow = false;
        if !payload.is_empty() {
            let diff = seq.wrapping_sub(flow.guest_nxt) as i32;
            if diff <= 0 {
                let skip = (-diff) as usize;
                if skip < payload.len() {
                    let fresh = &payload[skip..];
                    let avail = (TCP_ADV_WIN as usize).saturating_sub(flow.tx_to_host.len());
                    let take = fresh.len().min(avail);
                    if take > 0 {
                        flow.tx_to_host.extend(&fresh[..take]);
                        flow.guest_nxt = flow.guest_nxt.wrapping_add(take as u32);
                    }
                }
            }
            need_ack = true;
        }

        if (flags & TCP_FIN) != 0 && !flow.guest_fin_received {
            let fin_seq = seq.wrapping_add(payload.len() as u32);
            if fin_seq == flow.guest_nxt {
                flow.guest_fin_received = true;
                flow.guest_nxt = flow.guest_nxt.wrapping_add(1);
                need_ack = true;
            }
        }

        if let TcpConnState::Established(ref mut stream) = flow.state {
            if !flow.tx_to_host.is_empty() {
                let contiguous = flow.tx_to_host.make_contiguous();
                match stream.write(contiguous) {
                    Ok(0) => reset_flow = true,
                    Ok(n) => {
                        flow.tx_to_host.drain(..n);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => reset_flow = true,
                }
            }
            if flow.guest_fin_received && flow.tx_to_host.is_empty() && !flow.host_write_shutdown {
                let _ = stream.shutdown(Shutdown::Write);
                flow.host_write_shutdown = true;
            }
        }

        if reset_flow {
            let g_ip = flow.guest_ip;
            let s_nxt = flow.snd_nxt;
            let g_nxt = flow.guest_nxt;
            self.tcp_flows.remove(&key);
            rx_queue.push_back(build_eth_ipv4_tcp(
                guest_mac,
                dst_ip,
                dst_port,
                g_ip,
                guest_port,
                s_nxt,
                g_nxt,
                TCP_RST | TCP_ACK,
                0,
                &[],
                &[],
            ));
            return true;
        }

        if need_ack && matches!(flow.state, TcpConnState::Established(_)) {
            let adv_win = TCP_ADV_WIN
                .saturating_sub(flow.tx_to_host.len() as u32)
                .min(u32::from(u16::MAX)) as u16;
            rx_queue.push_back(build_eth_ipv4_tcp(
                guest_mac,
                dst_ip,
                dst_port,
                flow.guest_ip,
                guest_port,
                flow.snd_nxt,
                flow.guest_nxt,
                TCP_ACK,
                adv_win,
                &[],
                &[],
            ));
        }

        if flow.host_eof
            && flow.guest_fin_received
            && flow.unacked.is_empty()
            && flow.tx_to_host.is_empty()
        {
            self.tcp_flows.remove(&key);
        }
        true
    }

    fn poll_tcp_connects(&mut self, guest_mac: [u8; 6], rx_queue: &mut VecDeque<Vec<u8>>) {
        let ready: Vec<ConnectResult> = self
            .connect_rx
            .lock()
            .ok()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default();
        for res in ready {
            let Some(flow) = self.tcp_flows.get_mut(&res.key) else {
                continue;
            };
            if flow.conn_id != res.conn_id {
                continue;
            }
            match res.stream {
                Ok(stream) => {
                    flow.state = TcpConnState::Established(stream);
                    flow.syn_ack_sent_at = Some(Instant::now());
                    flow.syn_ack_retries = 0;
                    flow.last_active = Instant::now();
                    let mss_opt = [2u8, 4, 0x05, 0xb4];
                    rx_queue.push_back(build_eth_ipv4_tcp(
                        guest_mac,
                        res.key.dst_ip,
                        res.key.dst_port,
                        flow.guest_ip,
                        res.key.guest_port,
                        flow.iss,
                        flow.guest_nxt,
                        TCP_SYN | TCP_ACK,
                        TCP_ADV_WIN as u16,
                        &mss_opt,
                        &[],
                    ));
                }
                Err(_) => {
                    let g_ip = flow.guest_ip;
                    let g_nxt = flow.guest_nxt;
                    self.tcp_flows.remove(&res.key);
                    rx_queue.push_back(build_eth_ipv4_tcp(
                        guest_mac,
                        res.key.dst_ip,
                        res.key.dst_port,
                        g_ip,
                        res.key.guest_port,
                        0,
                        g_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    ));
                }
            }
        }
    }

    fn poll_tcp_flows(&mut self, guest_mac: [u8; 6], rx_queue: &mut VecDeque<Vec<u8>>) {
        let now = Instant::now();
        let mut drop_keys = Vec::new();
        let mut rbuf = [0u8; TCP_MSS];
        let mss_opt = [2u8, 4, 0x05, 0xb4];

        for (key, flow) in &mut self.tcp_flows {
            if now.duration_since(flow.last_active) > TCP_IDLE_TIMEOUT {
                drop_keys.push(*key);
                continue;
            }
            let TcpConnState::Established(ref mut stream) = flow.state else {
                continue;
            };

            if !flow.syn_ack_acked {
                if let Some(sent_at) = flow.syn_ack_sent_at {
                    if now.duration_since(sent_at) >= TCP_RETX_TIMEOUT {
                        if flow.syn_ack_retries >= TCP_MAX_RETRIES {
                            rx_queue.push_back(build_eth_ipv4_tcp(
                                guest_mac,
                                key.dst_ip,
                                key.dst_port,
                                flow.guest_ip,
                                key.guest_port,
                                flow.iss,
                                flow.guest_nxt,
                                TCP_RST | TCP_ACK,
                                0,
                                &[],
                                &[],
                            ));
                            drop_keys.push(*key);
                            continue;
                        }
                        flow.syn_ack_retries += 1;
                        flow.syn_ack_sent_at = Some(now);
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            flow.iss,
                            flow.guest_nxt,
                            TCP_SYN | TCP_ACK,
                            TCP_ADV_WIN as u16,
                            &mss_opt,
                            &[],
                        ));
                    }
                }
                continue;
            }

            if !flow.tx_to_host.is_empty() {
                let contiguous = flow.tx_to_host.make_contiguous();
                match stream.write(contiguous) {
                    Ok(0) => {
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            flow.snd_nxt,
                            flow.guest_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            &[],
                            &[],
                        ));
                        drop_keys.push(*key);
                        continue;
                    }
                    Ok(n) => {
                        flow.tx_to_host.drain(..n);
                        flow.last_active = now;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => {
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            flow.snd_nxt,
                            flow.guest_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            &[],
                            &[],
                        ));
                        drop_keys.push(*key);
                        continue;
                    }
                }
            }
            if flow.guest_fin_received && flow.tx_to_host.is_empty() && !flow.host_write_shutdown {
                let _ = stream.shutdown(Shutdown::Write);
                flow.host_write_shutdown = true;
            }

            if let Some(front) = flow.unacked.front_mut() {
                if now.duration_since(front.sent_at) >= TCP_RETX_TIMEOUT {
                    if front.retries >= TCP_MAX_RETRIES {
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            front.seq,
                            flow.guest_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            &[],
                            &[],
                        ));
                        drop_keys.push(*key);
                        continue;
                    }
                    front.retries += 1;
                    front.sent_at = now;
                    let adv_win = TCP_ADV_WIN
                        .saturating_sub(flow.tx_to_host.len() as u32)
                        .min(u32::from(u16::MAX)) as u16;
                    rx_queue.push_back(build_eth_ipv4_tcp(
                        guest_mac,
                        key.dst_ip,
                        key.dst_port,
                        flow.guest_ip,
                        key.guest_port,
                        front.seq,
                        flow.guest_nxt,
                        front.flags,
                        adv_win,
                        &[],
                        &front.payload,
                    ));
                }
            }

            let win_cap = u32::from(flow.peer_window).min(TCP_MAX_IN_FLIGHT);
            while !flow.host_eof {
                let in_flight = flow.snd_nxt.wrapping_sub(flow.snd_una);
                if in_flight >= win_cap {
                    break;
                }
                let budget = (win_cap - in_flight).min(TCP_MSS as u32) as usize;
                match stream.read(&mut rbuf[..budget]) {
                    Ok(0) => {
                        flow.host_eof = true;
                        flow.last_active = now;
                        let seq = flow.snd_nxt;
                        flow.snd_nxt = flow.snd_nxt.wrapping_add(1);
                        let adv_win = TCP_ADV_WIN
                            .saturating_sub(flow.tx_to_host.len() as u32)
                            .min(u32::from(u16::MAX)) as u16;
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            seq,
                            flow.guest_nxt,
                            TCP_FIN | TCP_ACK,
                            adv_win,
                            &[],
                            &[],
                        ));
                        flow.unacked.push_back(NatTxSeg {
                            seq,
                            flags: TCP_FIN | TCP_ACK,
                            payload: Vec::new(),
                            sent_at: now,
                            retries: 0,
                        });
                        break;
                    }
                    Ok(n) => {
                        flow.last_active = now;
                        let seq = flow.snd_nxt;
                        flow.snd_nxt = flow.snd_nxt.wrapping_add(n as u32);
                        let data = rbuf[..n].to_vec();
                        let adv_win = TCP_ADV_WIN
                            .saturating_sub(flow.tx_to_host.len() as u32)
                            .min(u32::from(u16::MAX)) as u16;
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            seq,
                            flow.guest_nxt,
                            TCP_PSH | TCP_ACK,
                            adv_win,
                            &[],
                            &data,
                        ));
                        flow.unacked.push_back(NatTxSeg {
                            seq,
                            flags: TCP_PSH | TCP_ACK,
                            payload: data,
                            sent_at: now,
                            retries: 0,
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        rx_queue.push_back(build_eth_ipv4_tcp(
                            guest_mac,
                            key.dst_ip,
                            key.dst_port,
                            flow.guest_ip,
                            key.guest_port,
                            flow.snd_nxt,
                            flow.guest_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            &[],
                            &[],
                        ));
                        drop_keys.push(*key);
                        break;
                    }
                }
            }

            if flow.host_eof
                && flow.guest_fin_received
                && flow.unacked.is_empty()
                && flow.tx_to_host.is_empty()
            {
                drop_keys.push(*key);
            }
        }

        for k in drop_keys {
            self.tcp_flows.remove(&k);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::net::TcpListener;

    pub(in crate::core_vmm) fn build_guest_udp(
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut udp = Vec::with_capacity(8 + payload.len());
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        build_eth_ipv4(NET_GW_MAC, src_ip, dst_ip, 17, &udp)
    }

    fn build_guest_dhcp(msg_type: u8, flags: u16, xid: [u8; 4], mac: [u8; 6]) -> Vec<u8> {
        let mut bootp = vec![0u8; 260];
        bootp[0] = 1;
        bootp[1] = 1;
        bootp[2] = 6;
        bootp[4..8].copy_from_slice(&xid);
        bootp[10..12].copy_from_slice(&flags.to_be_bytes());
        bootp[28..34].copy_from_slice(&mac);
        bootp[236..240].copy_from_slice(&DHCP_MAGIC);
        bootp[240..244].copy_from_slice(&[53, 1, msg_type, 255]);
        build_guest_udp([0, 0, 0, 0], 68, [255, 255, 255, 255], 67, &bootp)
    }

    fn parse_dhcp_type(eth: &[u8]) -> Option<(u8, [u8; 4])> {
        let (_src, _dst, proto, l4) = parse_ipv4(eth)?;
        if proto != 17 || l4.len() < 8 + 244 {
            return None;
        }
        let bootp = &l4[8..];
        let yiaddr = [bootp[16], bootp[17], bootp[18], bootp[19]];
        let mut pos = 240usize;
        while pos < bootp.len() {
            let opt = bootp[pos];
            pos += 1;
            if opt == 0 {
                continue;
            }
            if opt == 255 {
                break;
            }
            let len = bootp[pos] as usize;
            pos += 1;
            if opt == 53 && len == 1 {
                return Some((bootp[pos], yiaddr));
            }
            pos += len;
        }
        None
    }

    #[test]
    fn dhcp_discover_and_request_assign_guest_ip() {
        let mut gw = CoreVmmNatGateway::new(host_nameservers);
        let mut rx = VecDeque::new();
        let mac = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];
        let xid = [0xde, 0xad, 0xbe, 0xef];

        assert!(gw.handle_guest_tx(&build_guest_dhcp(1, 0x8000, xid, mac), mac, &mut rx));
        let offer = rx.pop_front().expect("DHCPOFFER");
        assert_eq!(&offer[0..6], &[0xff; 6]);
        assert_eq!(parse_dhcp_type(&offer), Some((2, NET_GUEST_IP)));

        assert!(gw.handle_guest_tx(&build_guest_dhcp(3, 0x0000, xid, mac), mac, &mut rx));
        let ack = rx.pop_front().expect("DHCPACK");
        assert_eq!(&ack[0..6], &mac);
        assert_eq!(parse_dhcp_type(&ack), Some((5, NET_GUEST_IP)));
    }

    #[test]
    fn icmp_echo_replies_and_gateway_tcp_passes_through() {
        let mut gw = CoreVmmNatGateway::new(host_nameservers);
        let mut rx = VecDeque::new();
        let mac = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];

        let mut icmp = vec![8u8, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];
        let ck = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        let eth = build_eth_ipv4(NET_GW_MAC, NET_GUEST_IP, NET_GW_IP, 1, &icmp);
        assert!(gw.handle_guest_tx(&eth, mac, &mut rx));
        let reply = rx.pop_front().expect("ICMP reply");
        let (rsrc, rdst, rproto, rl4) = parse_ipv4(&reply).unwrap();
        assert_eq!((rsrc, rdst, rproto, rl4[0]), (NET_GW_IP, NET_GUEST_IP, 1, 0));
        assert_eq!(internet_checksum(rl4), 0);

        // Inbound/gateway TCP MUST return false so Level 0 L2NetTcpBridge is unaffected.
        let gw_tcp = build_eth_ipv4_tcp(
            NET_GW_MAC,
            NET_GUEST_IP,
            40000,
            NET_GW_IP,
            22,
            100,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
        );
        assert!(!gw.handle_guest_tx(&gw_tcp, mac, &mut rx));
        assert!(rx.is_empty());
    }

    #[test]
    fn udp_nat_echo_roundtrip() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_port = server.local_addr().unwrap().port();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let srv_t = std::thread::spawn(move || {
            let mut b = [0u8; 64];
            let (n, src) = server.recv_from(&mut b).unwrap();
            server.send_to(&b[..n], src).unwrap();
        });

        let mut gw = CoreVmmNatGateway::new(host_nameservers);
        let mut rx = VecDeque::new();
        let mac = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];
        let pkt = build_guest_udp(NET_GUEST_IP, 51234, [127, 0, 0, 1], srv_port, b"hello-udp");
        assert!(gw.handle_guest_tx(&pkt, mac, &mut rx));

        let mut reply = None;
        for _ in 0..40 {
            gw.poll_rx(mac, &mut rx);
            if let Some(f) = rx.pop_front() {
                reply = Some(f);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        srv_t.join().unwrap();
        let f = reply.expect("UDP reply");
        let (rsrc, rdst, rproto, rl4) = parse_ipv4(&f).unwrap();
        assert_eq!((rsrc, rdst, rproto), ([127, 0, 0, 1], NET_GUEST_IP, 17));
        assert_eq!(u16::from_be_bytes([rl4[0], rl4[1]]), srv_port);
        assert_eq!(u16::from_be_bytes([rl4[2], rl4[3]]), 51234);
        assert_eq!(&rl4[8..], b"hello-udp");
    }

    #[test]
    fn tcp_nat_outbound_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_port = listener.local_addr().unwrap().port();
        let srv_t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).unwrap();
            s.write_all(&b[..n]).unwrap();
        });

        let mut gw = CoreVmmNatGateway::new(host_nameservers);
        let mut rx = VecDeque::new();
        let mac = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];

        let syn = build_eth_ipv4_tcp(
            NET_GW_MAC,
            NET_GUEST_IP,
            45678,
            [127, 0, 0, 1],
            srv_port,
            1000,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
        );
        assert!(gw.handle_guest_tx(&syn, mac, &mut rx));

        let mut syn_ack = None;
        for _ in 0..80 {
            gw.poll_rx(mac, &mut rx);
            if let Some(f) = rx.pop_front() {
                syn_ack = Some(f);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let sa = syn_ack.expect("SYN|ACK");
        let (_, _, proto, l4) = parse_ipv4(&sa).unwrap();
        assert_eq!(proto, 6);
        assert_eq!(l4[13], TCP_SYN | TCP_ACK);
        let srv_iss = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);

        let ack_data = build_eth_ipv4_tcp(
            NET_GW_MAC,
            NET_GUEST_IP,
            45678,
            [127, 0, 0, 1],
            srv_port,
            1001,
            srv_iss.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            65535,
            &[],
            b"ping-tcp",
        );
        assert!(gw.handle_guest_tx(&ack_data, mac, &mut rx));

        let mut echoed = Vec::new();
        for _ in 0..80 {
            gw.poll_rx(mac, &mut rx);
            while let Some(f) = rx.pop_front() {
                if let Some((_, _, 6, seg)) = parse_ipv4(&f) {
                    let off = ((seg[12] >> 4) as usize) * 4;
                    if seg.len() > off {
                        echoed.extend_from_slice(&seg[off..]);
                    }
                }
            }
            if echoed == b"ping-tcp" {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        srv_t.join().unwrap();
        assert_eq!(echoed, b"ping-tcp");
    }
}
