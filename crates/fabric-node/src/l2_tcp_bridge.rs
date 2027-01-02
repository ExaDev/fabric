//! Pure-Rust userspace L2/ARP/IPv4/TCP single-connection bridge for Level 0 black-box
//! `core.vmm` guests (`virtio-net`, guest `10.200.0.42`, gateway `10.200.0.1`).
//!
//! Keeps TCP sequence state, receive buffer, and retransmit queue alive across underlying
//! Ethernet Unix/TCP transport reconnects so open SSH sessions survive cross-OS live
//! migration and `SIGKILL` `shadow_live` failover without dropping the client stream.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

pub const L2_GUEST_MAC: [u8; 6] = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0x01];
pub const L2_GW_MAC: [u8; 6] = [0x02, 0xfa, 0xb0, 0x00, 0x00, 0xfe];
pub const L2_GUEST_IP: [u8; 4] = [10, 200, 0, 42];
pub const L2_GW_IP: [u8; 4] = [10, 200, 0, 1];

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

const MAX_TCP_SEG_BYTES: usize = 1400;
const MAX_INFLIGHT_BYTES: usize = 64 * 1024;
const SYN_RETRANSMIT_MS: u64 = 250;
const SYN_TIMEOUT_SECS: u64 = 12;
const RETRANSMIT_MS: u64 = 200;
const PEER_IDLE_TIMEOUT_SECS: u64 = 600;
const RECONNECT_RETRY_MS: u64 = 150;
const RECONNECT_TIMEOUT_SECS: u64 = 15;

static NEXT_SRC_PORT: AtomicU16 = AtomicU16::new(40_000);
static NEXT_ISS: AtomicU32 = AtomicU32::new(0x1357_2468);

fn alloc_src_port() -> u16 {
    loop {
        let cur = NEXT_SRC_PORT.load(Ordering::Relaxed);
        let next = if !(40_000..60_000).contains(&cur) {
            40_000
        } else {
            cur + 1
        };
        if NEXT_SRC_PORT
            .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return cur;
        }
    }
}

fn alloc_iss() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    NEXT_ISS.fetch_add(0x0001_3579 ^ (nanos & 0xffff), Ordering::Relaxed)
}

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Compute RFC 1071 ones-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add(u32::from(data[i]) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compute TCP checksum over IPv4 pseudo-header + TCP segment.
pub fn tcp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_seg: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + tcp_seg.len());
    buf.extend_from_slice(&src_ip);
    buf.extend_from_slice(&dst_ip);
    buf.push(0);
    buf.push(6); // IPPROTO_TCP
    buf.extend_from_slice(&(tcp_seg.len() as u16).to_be_bytes());
    buf.extend_from_slice(tcp_seg);
    internet_checksum(&buf)
}

/// Build an ARP reply frame for gateway `10.200.0.1` if `eth` is a matching ARP request.
pub fn maybe_arp_reply(eth: &[u8]) -> Option<Vec<u8>> {
    if eth.len() < 42 || eth[12..14] != [0x08, 0x06] {
        return None;
    }
    if eth[14..20] != [0x00, 0x01, 0x08, 0x00, 0x06, 0x04] {
        return None;
    }
    if eth[20..22] != [0x00, 0x01] || eth[38..42] != L2_GW_IP {
        return None;
    }
    let sender_mac = &eth[22..28];
    let sender_ip = &eth[28..32];
    let mut out = vec![0u8; 42];
    out[0..6].copy_from_slice(sender_mac);
    out[6..12].copy_from_slice(&L2_GW_MAC);
    out[12..14].copy_from_slice(&[0x08, 0x06]);
    out[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
    out[20..22].copy_from_slice(&[0x00, 0x02]);
    out[22..28].copy_from_slice(&L2_GW_MAC);
    out[28..32].copy_from_slice(&L2_GW_IP);
    out[32..38].copy_from_slice(sender_mac);
    out[38..42].copy_from_slice(sender_ip);
    Some(out)
}

/// Build an Ethernet + IPv4 + TCP frame from gateway (`10.200.0.1:src_port`) to guest (`10.200.0.42:dst_port`).
pub fn build_eth_ipv4_tcp(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let options: &[u8] = if (flags & TCP_SYN) != 0 {
        // MSS = 1460
        &[0x02, 0x04, 0x05, 0xb4]
    } else {
        &[]
    };
    let tcp_hdr_len = 20 + options.len();
    let tcp_len = tcp_hdr_len + payload.len();
    let ip_total_len = 20 + tcp_len;

    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
    if !options.is_empty() {
        tcp[20..20 + options.len()].copy_from_slice(options);
    }
    if !payload.is_empty() {
        tcp[tcp_hdr_len..].copy_from_slice(payload);
    }
    let tsum = tcp_checksum(L2_GW_IP, L2_GUEST_IP, &tcp);
    tcp[16..18].copy_from_slice(&tsum.to_be_bytes());

    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64; // TTL
    ip[9] = 6; // TCP
    ip[12..16].copy_from_slice(&L2_GW_IP);
    ip[16..20].copy_from_slice(&L2_GUEST_IP);
    let isum = internet_checksum(&ip);
    ip[10..12].copy_from_slice(&isum.to_be_bytes());

    let frame_len = (14 + ip_total_len).max(60);
    let mut eth = vec![0u8; frame_len];
    eth[0..6].copy_from_slice(&L2_GUEST_MAC);
    eth[6..12].copy_from_slice(&L2_GW_MAC);
    eth[12..14].copy_from_slice(&[0x08, 0x00]);
    eth[14..34].copy_from_slice(&ip);
    eth[34..34 + tcp.len()].copy_from_slice(&tcp);
    eth
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTcpSegment<'a> {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

/// Parse an Ethernet + IPv4 + TCP frame.
pub fn parse_eth_ipv4_tcp(eth: &[u8]) -> Option<ParsedTcpSegment<'_>> {
    if eth.len() < 14 + 20 + 20 || eth[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &eth[14..];
    if (ip[0] >> 4) != 4 || ip[9] != 6 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ihl < 20 || total_len < ihl + 20 || ip.len() < total_len {
        return None;
    }
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
    let tcp = &ip[ihl..total_len];
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off < 20 || tcp.len() < data_off {
        return None;
    }
    Some(ParsedTcpSegment {
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        payload: &tcp[data_off..],
    })
}

async fn write_eth_frame<T: AsyncWrite + Unpin>(stream: &mut T, frame: &[u8]) -> std::io::Result<()> {
    let len_b = (frame.len() as u32).to_le_bytes();
    stream.write_all(&len_b).await?;
    stream.write_all(frame).await?;
    stream.flush().await
}

async fn read_eth_frame<T: AsyncRead + Unpin>(stream: &mut T) -> std::io::Result<Vec<u8>> {
    let mut len_b = [0u8; 4];
    stream.read_exact(&mut len_b).await?;
    let len = u32::from_le_bytes(len_b) as usize;
    if len == 0 || len > 65536 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bad L2 frame len {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

struct TxSeg {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
    last_sent: Instant,
}

impl TxSeg {
    fn seq_len(&self) -> u32 {
        (self.payload.len() as u32)
            .wrapping_add(u32::from((self.flags & TCP_SYN) != 0))
            .wrapping_add(u32::from((self.flags & TCP_FIN) != 0))
    }
}

/// How a stream to a guest ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The client or the program ended it.
    Whole,
    /// The microVM was lost, and with it an unknown part of what was sent.
    Lost,
}

/// Bridge an async client stream (`AsyncRead + AsyncWrite`) to guest `10.200.0.42:<dst_port>`
/// over a reconnectable framed Ethernet transport (`[u32 LE len][eth frame]`). `established_to` is told when the guest accepts the connection.
pub(crate) async fn bridge_l2_tcp_stream<S, T, F, Fut>(
    mut client: S,
    dst_port: u16,
    initial_eth: T,
    mut reconnect: F,
    mut established_to: Option<oneshot::Sender<()>>,
) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    T: AsyncRead + AsyncWrite + Unpin + Send,
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = Option<T>> + Send,
{
    let src_port = alloc_src_port();
    let iss = alloc_iss();
    let mut snd_una = iss;
    let mut snd_nxt = iss.wrapping_add(1);
    let mut rcv_nxt = 0u32;
    let mut peer_win: usize = 65_535;
    let mut established = false;
    let mut client_eof = false;
    let mut guest_eof = false;
    let mut eth_opt: Option<T> = Some(initial_eth);
    let mut tx_q: VecDeque<TxSeg> = VecDeque::new();
    let mut inflight_bytes: usize = 0;
    let mut cli_buf = vec![0u8; MAX_TCP_SEG_BYTES];

    let syn_started = Instant::now();
    let mut last_syn_tx = Instant::now() - Duration::from_secs(1);
    let mut last_peer_activity = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if eth_opt.is_none() {
            let deadline = Instant::now() + Duration::from_secs(RECONNECT_TIMEOUT_SECS);
            let mut restored = None;
            while Instant::now() < deadline {
                if let Some(s) = reconnect().await {
                    restored = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(RECONNECT_RETRY_MS)).await;
            }
            let Some(mut s) = restored else {
                return Ended::Lost;
            };
            // Upon reconnect, immediately re-transmit oldest un-acked segment or send a keepalive ACK
            // so the guest re-learns the active host path immediately.
            let ok = if !established {
                let syn = build_eth_ipv4_tcp(src_port, dst_port, iss, 0, TCP_SYN, 65_535, &[]);
                write_eth_frame(&mut s, &syn).await.is_ok()
            } else if let Some(front) = tx_q.front_mut() {
                front.last_sent = Instant::now();
                let pkt = build_eth_ipv4_tcp(
                    src_port,
                    dst_port,
                    front.seq,
                    rcv_nxt,
                    front.flags,
                    65_535,
                    &front.payload,
                );
                write_eth_frame(&mut s, &pkt).await.is_ok()
            } else {
                let ka = build_eth_ipv4_tcp(src_port, dst_port, snd_nxt, rcv_nxt, TCP_ACK, 65_535, &[]);
                write_eth_frame(&mut s, &ka).await.is_ok()
            };
            if ok {
                eth_opt = Some(s);
                last_peer_activity = Instant::now();
            }
            continue;
        }

        let eth = eth_opt.as_mut().expect("checked Some");
        let allow_cli_read = established
            && !client_eof
            && inflight_bytes < MAX_INFLIGHT_BYTES.min(peer_win.max(MAX_TCP_SEG_BYTES));

        tokio::select! {
            _ = tick.tick() => {
                if !established {
                    if syn_started.elapsed() > Duration::from_secs(SYN_TIMEOUT_SECS) {
                        return Ended::Lost;
                    }
                    if last_syn_tx.elapsed() >= Duration::from_millis(SYN_RETRANSMIT_MS) {
                        let syn = build_eth_ipv4_tcp(src_port, dst_port, iss, 0, TCP_SYN, 65_535, &[]);
                        last_syn_tx = Instant::now();
                        if write_eth_frame(eth, &syn).await.is_err() {
                            eth_opt = None;
                        }
                    }
                } else {
                    if last_peer_activity.elapsed() > Duration::from_secs(PEER_IDLE_TIMEOUT_SECS) {
                        return Ended::Lost;
                    }
                    if let Some(front) = tx_q.front_mut() {
                        if front.last_sent.elapsed() >= Duration::from_millis(RETRANSMIT_MS) {
                            front.last_sent = Instant::now();
                            let pkt = build_eth_ipv4_tcp(
                                src_port,
                                dst_port,
                                front.seq,
                                rcv_nxt,
                                front.flags,
                                65_535,
                                &front.payload,
                            );
                            if write_eth_frame(eth, &pkt).await.is_err() {
                                eth_opt = None;
                            }
                        }
                    }
                }
            }
            cli_res = client.read(&mut cli_buf), if allow_cli_read => {
                match cli_res {
                    Ok(0) | Err(_) => {
                        client_eof = true;
                        let seq = snd_nxt;
                        snd_nxt = snd_nxt.wrapping_add(1);
                        let fin = build_eth_ipv4_tcp(
                            src_port,
                            dst_port,
                            seq,
                            rcv_nxt,
                            TCP_FIN | TCP_ACK,
                            65_535,
                            &[],
                        );
                        tx_q.push_back(TxSeg {
                            seq,
                            flags: TCP_FIN | TCP_ACK,
                            payload: Vec::new(),
                            last_sent: Instant::now(),
                        });
                        if write_eth_frame(eth, &fin).await.is_err() {
                            eth_opt = None;
                        }
                    }
                    Ok(n) => {
                        let data = cli_buf[..n].to_vec();
                        let seq = snd_nxt;
                        snd_nxt = snd_nxt.wrapping_add(n as u32);
                        inflight_bytes = inflight_bytes.saturating_add(n);
                        let pkt = build_eth_ipv4_tcp(
                            src_port,
                            dst_port,
                            seq,
                            rcv_nxt,
                            TCP_PSH | TCP_ACK,
                            65_535,
                            &data,
                        );
                        tx_q.push_back(TxSeg {
                            seq,
                            flags: TCP_PSH | TCP_ACK,
                            payload: data,
                            last_sent: Instant::now(),
                        });
                        if write_eth_frame(eth, &pkt).await.is_err() {
                            eth_opt = None;
                        }
                    }
                }
            }
            frame_res = read_eth_frame(eth) => {
                let Ok(frame) = frame_res else {
                    eth_opt = None;
                    continue;
                };
                if let Some(arp_reply) = maybe_arp_reply(&frame) {
                    if write_eth_frame(eth, &arp_reply).await.is_err() {
                        eth_opt = None;
                    }
                    continue;
                }
                let Some(seg) = parse_eth_ipv4_tcp(&frame) else {
                    continue;
                };
                if seg.src_ip != L2_GUEST_IP
                    || seg.dst_ip != L2_GW_IP
                    || seg.src_port != dst_port
                    || seg.dst_port != src_port
                {
                    continue;
                }
                last_peer_activity = Instant::now();
                peer_win = usize::from(seg.window);
                if (seg.flags & TCP_RST) != 0 {
                    return Ended::Lost;
                }
                if !established {
                    if (seg.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                        && seg.ack == snd_nxt
                    {
                        snd_una = seg.ack;
                        rcv_nxt = seg.seq.wrapping_add(1);
                        established = true;
                        if let Some(established_to) = established_to.take() {
                            // Nobody may be waiting for it any more.
                            let _ = established_to.send(());
                        }
                        let ack_pkt = build_eth_ipv4_tcp(
                            src_port,
                            dst_port,
                            snd_nxt,
                            rcv_nxt,
                            TCP_ACK,
                            65_535,
                            &[],
                        );
                        if write_eth_frame(eth, &ack_pkt).await.is_err() {
                            eth_opt = None;
                        }
                    }
                    continue;
                }
                if (seg.flags & TCP_ACK) != 0 && seq_gt(seg.ack, snd_una) {
                    snd_una = seg.ack;
                    while let Some(front) = tx_q.front() {
                        let end = front.seq.wrapping_add(front.seq_len());
                        if !seq_lt(snd_una, end) {
                            let popped = tx_q.pop_front().expect("checked front");
                            inflight_bytes = inflight_bytes.saturating_sub(popped.payload.len());
                        } else {
                            break;
                        }
                    }
                }
                let mut send_ack = false;
                if !seg.payload.is_empty() {
                    let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);
                    if seg.seq == rcv_nxt {
                        if client.write_all(seg.payload).await.is_err() {
                            break;
                        }
                        let _ = client.flush().await;
                        rcv_nxt = seg_end;
                        send_ack = true;
                    } else if seq_lt(seg.seq, rcv_nxt) && seq_gt(seg_end, rcv_nxt) {
                        let skip = rcv_nxt.wrapping_sub(seg.seq) as usize;
                        if skip < seg.payload.len() {
                            if client.write_all(&seg.payload[skip..]).await.is_err() {
                                break;
                            }
                            let _ = client.flush().await;
                            rcv_nxt = seg_end;
                        }
                        send_ack = true;
                    } else if seq_lt(seg.seq, rcv_nxt) {
                        send_ack = true;
                    }
                }
                if (seg.flags & TCP_FIN) != 0 {
                    let fin_seq = seg.seq.wrapping_add(seg.payload.len() as u32);
                    if !guest_eof && fin_seq == rcv_nxt {
                        guest_eof = true;
                        rcv_nxt = rcv_nxt.wrapping_add(1);
                        // A client that is gone is found when it is read from.
                        let _ = client.shutdown().await;
                    }
                    // The guest sends it again until it is acknowledged.
                    send_ack = true;
                }
                if send_ack {
                    let ack_pkt = build_eth_ipv4_tcp(
                        src_port,
                        dst_port,
                        snd_nxt,
                        rcv_nxt,
                        TCP_ACK,
                        65_535,
                        &[],
                    );
                    if write_eth_frame(eth, &ack_pkt).await.is_err() {
                        eth_opt = None;
                    }
                }
                // Each side may send on after the other has finished.
                if guest_eof && client_eof && tx_q.is_empty() {
                    break;
                }
            }
        }
    }
    Ended::Whole
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{DuplexStream, duplex};
    use tokio::sync::Mutex;
    use tokio::task::JoinHandle;

    #[test]
    fn checksum_and_arp_and_tcp_roundtrip_encode() {
        let pkt = build_eth_ipv4_tcp(41234, 22, 100, 200, TCP_PSH | TCP_ACK, 65535, b"hello");
        assert_eq!(internet_checksum(&pkt[14..34]), 0);
        let parsed = parse_eth_ipv4_tcp(&pkt).unwrap();
        assert_eq!(parsed.src_port, 41234);
        assert_eq!(parsed.dst_port, 22);
        assert_eq!(parsed.seq, 100);
        assert_eq!(parsed.ack, 200);
        assert_eq!(parsed.payload, b"hello");

        let mut arp_req = vec![0u8; 42];
        arp_req[12..14].copy_from_slice(&[0x08, 0x06]);
        arp_req[14..20].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04]);
        arp_req[20..22].copy_from_slice(&[0x00, 0x01]);
        arp_req[22..28].copy_from_slice(&L2_GUEST_MAC);
        arp_req[28..32].copy_from_slice(&L2_GUEST_IP);
        arp_req[38..42].copy_from_slice(&L2_GW_IP);
        let reply = maybe_arp_reply(&arp_req).unwrap();
        assert_eq!(&reply[20..22], &[0x00, 0x02]);
        assert_eq!(&reply[28..32], &L2_GW_IP);
    }

    /// A frame from port 22 of the guest to `dst_port` of the gateway.
    fn guest_tcp(dst_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let ip_len = 20 + tcp_len;
        let mut tcp = vec![0u8; tcp_len];
        tcp[0..2].copy_from_slice(&22u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(&L2_GUEST_IP);
        ip[16..20].copy_from_slice(&L2_GW_IP);
        let mut eth = vec![0u8; (14 + ip_len).max(60)];
        eth[0..6].copy_from_slice(&L2_GW_MAC);
        eth[6..12].copy_from_slice(&L2_GUEST_MAC);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        eth[14..34].copy_from_slice(&ip);
        eth[34..34 + tcp.len()].copy_from_slice(&tcp);
        eth
    }

    /// The program in a guest that has taken a connection, and how far it is.
    struct Program {
        eth: DuplexStream,
        port: u16,
        seq: u32,
        ack: u32,
    }

    impl Program {
        async fn send(&mut self, flags: u8, payload: &[u8]) {
            write_eth_frame(&mut self.eth, &guest_tcp(self.port, self.seq, self.ack, flags | TCP_ACK, payload)).await.unwrap();
            self.seq += u32::try_from(payload.len()).unwrap() + u32::from(flags & (TCP_SYN | TCP_FIN) != 0);
        }

        /// The next bytes of the client, or nothing once it has finished. They are acknowledged.
        async fn receive(&mut self) -> Vec<u8> {
            loop {
                let frame = read_eth_frame(&mut self.eth).await.unwrap();
                let segment = parse_eth_ipv4_tcp(&frame).unwrap();
                let is_end = segment.flags & TCP_FIN != 0;
                if segment.seq == self.ack && (is_end || !segment.payload.is_empty()) {
                    self.ack += u32::try_from(segment.payload.len()).unwrap() + u32::from(is_end);
                    self.send(0, &[]).await;
                    return segment.payload.to_vec();
                }
            }
        }
    }

    /// A client whose connection the program in a guest has taken.
    async fn connected() -> (DuplexStream, Program, JoinHandle<Ended>) {
        let (client, near) = duplex(1024);
        let (to_guest, mut eth) = duplex(1024);
        let bridge = tokio::spawn(bridge_l2_tcp_stream(near, 22, to_guest, || async { None }, None));
        let frame = read_eth_frame(&mut eth).await.unwrap();
        let syn = parse_eth_ipv4_tcp(&frame).unwrap();
        let mut program = Program { eth, port: syn.src_port, seq: 5000, ack: syn.seq + 1 };
        program.send(TCP_SYN, &[]).await;
        (client, program, bridge)
    }

    #[tokio::test]
    async fn a_client_that_has_finished_gets_the_whole_answer() {
        let (mut client, mut program, bridge) = connected().await;
        client.write_all(b"question").await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(program.receive().await, b"question");
        assert_eq!(program.receive().await, b"");
        program.send(TCP_PSH, b"the whole ").await;
        program.send(TCP_PSH, b"answer").await;
        program.send(TCP_FIN, &[]).await;
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert_eq!(answer, "the whole answer");
        assert_eq!(bridge.await.unwrap(), Ended::Whole);
    }

    #[tokio::test]
    async fn a_program_that_has_finished_gets_the_rest_from_its_client() {
        let (mut client, mut program, bridge) = connected().await;
        program.send(TCP_FIN, &[]).await;
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        client.write_all(b"the rest").await.unwrap();
        assert_eq!(program.receive().await, b"the rest");
        client.shutdown().await.unwrap();
        assert_eq!(program.receive().await, b"");
        assert_eq!(bridge.await.unwrap(), Ended::Whole);
    }

    #[tokio::test]
    async fn l2_tcp_bridge_survives_mid_stream_reconnect_and_retransmit() {
        let (mut cli_app, cli_bridge) = duplex(16 * 1024);
        let (eth_b1, mut eth_g1) = duplex(64 * 1024);
        let (eth_b2, mut eth_g2) = duplex(64 * 1024);
        let reconnect_slot = Arc::new(Mutex::new(Some(eth_b2)));
        let r_clone = Arc::clone(&reconnect_slot);

        let bridge_task = tokio::spawn(async move {
            bridge_l2_tcp_stream(cli_bridge, 22, eth_b1, move || {
                let rc = Arc::clone(&r_clone);
                async move { rc.lock().await.take() }
            }, None)
            .await;
        });

        // 1. Handshake on link 1.
        let syn_f = read_eth_frame(&mut eth_g1).await.unwrap();
        let syn = parse_eth_ipv4_tcp(&syn_f).unwrap();
        assert_eq!(syn.flags & TCP_SYN, TCP_SYN);
        let cli_port = syn.src_port;
        let g_iss = 5000u32;
        write_eth_frame(&mut eth_g1, &guest_tcp(cli_port, g_iss, syn.seq + 1, TCP_SYN | TCP_ACK, &[]))
            .await
            .unwrap();
        let ack_f = read_eth_frame(&mut eth_g1).await.unwrap();
        let ack = parse_eth_ipv4_tcp(&ack_f).unwrap();
        assert_eq!(ack.ack, g_iss + 1);

        // 2. Client writes "ping", guest receives on link 1, then drops link 1 WITHOUT acking.
        cli_app.write_all(b"ping").await.unwrap();
        let data1_f = read_eth_frame(&mut eth_g1).await.unwrap();
        let data1 = parse_eth_ipv4_tcp(&data1_f).unwrap();
        assert_eq!(data1.payload, b"ping");
        drop(eth_g1);

        // 3. After reconnect to link 2, bridge must retransmit "ping".
        let retx_f = read_eth_frame(&mut eth_g2).await.unwrap();
        let retx = parse_eth_ipv4_tcp(&retx_f).unwrap();
        assert_eq!(retx.seq, data1.seq);
        assert_eq!(retx.payload, b"ping");

        // 4. Guest acks "ping" and sends "pong" on link 2.
        write_eth_frame(
            &mut eth_g2,
            &guest_tcp(cli_port, g_iss + 1, retx.seq + 4, TCP_PSH | TCP_ACK, b"pong"),
        )
        .await
        .unwrap();
        let mut resp = [0u8; 4];
        cli_app.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        // 5. Both close cleanly.
        let mut program = Program { eth: eth_g2, port: cli_port, seq: g_iss + 5, ack: retx.seq + 4 };
        program.send(TCP_FIN, &[]).await;
        drop(cli_app);
        assert_eq!(program.receive().await, b"");
        bridge_task.await.unwrap();
    }
}
