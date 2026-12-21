//! Layer 6 `fabric-proxy` (`STREAM_RESUME` + `wg_vip`) SSH / TCP proxy helpers:
//! - Guest IPv4 lookup on macOS (`/var/db/dhcpd_leases` matched by deterministic MAC)
//! - `SessionProxyController` stream lifecycle tracking & 1-RTT resume tokens
//! - Wire request/response types for `PeerFrameOp::VmTcpProxy`

use std::net::Ipv4Addr;
use std::sync::Arc;

use fabric_proxy::SessionProxyController;
use fabric_schema::clock::BootTime;
use fabric_schema::identity::{EntityId, HostId};
use fabric_schema::runtime::LivenessAndIdleSource;
use minicbor::{Decode, Encode};

/// Default local SSH proxy listener port on each `fabricd` host.
pub const DEFAULT_SSH_PROXY_PORT: u16 = 2222;

/// Request sent over `PeerFrameOp::VmTcpProxy` to stream TCP directly to a guest's `eth0:<port>`
/// (Level 0 black-box path) or `AF_VSOCK` `127.0.0.1:<port>` fallback (Level 2).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct VmTcpProxyReq {
    #[n(0)]
    pub vm_name_or_id: String,
    #[n(1)]
    pub port: u16,
    #[n(2)]
    pub stream_id: [u8; 16],
    #[n(3)]
    pub resume_key: Option<Vec<u8>>,
    #[n(4)]
    pub resume: Option<bool>,
    #[n(5)]
    pub ack_seq: Option<u64>,
    #[n(6)]
    pub resume_mac: Option<Vec<u8>>,
}

/// Format a 6-byte MAC address as lowercase colon-separated hex (`02:fa:b0:xx:yy:zz`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Derive a deterministic locally-administered MAC address with Fabric prefix `02:fa:b0:*`.
pub fn derive_vm_mac(vm_id: &[u8; 16]) -> [u8; 6] {
    let h = blake3::hash(vm_id);
    let b = h.as_bytes();
    [0x02, 0xfa, 0xb0, b[3], b[4], b[5]]
}

/// Parse macOS `/var/db/dhcpd_leases` contents to locate the IPv4 leased to `target_mac`.
pub fn parse_macos_dhcpd_lease_ip(contents: &str, target_mac: &str) -> Option<Ipv4Addr> {
    let norm_target = normalize_mac_key(target_mac);
    let mut in_block = false;
    let mut cur_ip: Option<Ipv4Addr> = None;
    let mut cur_mac: Option<String> = None;

    for raw in contents.lines() {
        let line = raw.trim();
        if line == "{" {
            in_block = true;
            cur_ip = None;
            cur_mac = None;
            continue;
        }
        if line == "}" {
            if in_block {
                if let (Some(ip), Some(mac)) = (cur_ip, cur_mac.as_deref()) {
                    if mac == norm_target {
                        return Some(ip);
                    }
                }
            }
            in_block = false;
            continue;
        }
        if !in_block {
            continue;
        }
        if let Some(val) = line.strip_prefix("ip_address=") {
            cur_ip = val.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(val) = line.strip_prefix("hw_address=") {
            // Format is typically "1,62:10:19:7a:17:47"
            let mac_part = val.split(',').next_back().unwrap_or(val).trim();
            cur_mac = Some(normalize_mac_key(mac_part));
        }
    }
    None
}

fn normalize_mac_key(mac: &str) -> String {
    mac.split(':')
        .filter(|s| !s.is_empty())
        .map(|oct| {
            let trimmed = oct.trim().to_ascii_lowercase();
            if trimmed.len() == 1 {
                format!("0{trimmed}")
            } else {
                trimmed
            }
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Thin wrapper binding `fabric_proxy::SessionProxyController` for live SSH proxy session tracking.
#[derive(Debug, Clone)]
pub struct SshSessionProxy {
    inner: Arc<SessionProxyController>,
}

impl SshSessionProxy {
    pub fn new(local_host_id: HostId) -> Self {
        Self {
            inner: Arc::new(SessionProxyController::new(local_host_id)),
        }
    }

    pub fn register_vm_endpoint(&self, vm_name: &str, wg_vip: std::net::Ipv6Addr, host: HostId) {
        let ent = EntityId(*blake3::hash(format!("fabric/ssh-proxy/{vm_name}").as_bytes()).as_bytes());
        self.inner.register_session(
            ent,
            wg_vip,
            LivenessAndIdleSource::HostFlowAndProxy,
            vec![host],
            60_000,
            BootTime::now(),
        );
    }

    pub fn record_stream_frame(&self, stream_id: [u8; 16], key: [u8; 32], seq: u64, data: &[u8]) {
        self.inner
            .buffer_stream_frame(stream_id, key, seq, data.to_vec());
    }

    pub fn resume_stream(&self, stream_id: [u8; 16], key: &[u8; 32], ack_seq: u64) -> bool {
        let mac = SessionProxyController::compute_resume_mac(key, &stream_id, ack_seq);
        self.inner.resume_stream_1rtt(stream_id, &mac, ack_seq).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_macos_dhcpd_leases_matches_zero_padded_mac() {
        let sample = r#"
{
    name=other
    ip_address=192.168.64.5
    hw_address=1,aa:bb:cc:dd:ee:01
}
{
    name=fabric-guest
    ip_address=192.168.64.17
    hw_address=1,2:fa:b0:12:3:ab
}
"#;
        assert_eq!(
            parse_macos_dhcpd_lease_ip(sample, "02:fa:b0:12:03:ab"),
            Some(Ipv4Addr::new(192, 168, 64, 17))
        );
        assert_eq!(parse_macos_dhcpd_lease_ip(sample, "02:fa:b0:ff:ff:ff"), None);
    }

    #[test]
    fn ssh_proxy_stream_resume_mac_roundtrip() {
        let p = SshSessionProxy::new(HostId([1; 32]));
        let sid = [7u8; 16];
        let key = [9u8; 32];
        p.record_stream_frame(sid, key, 1, b"hello");
        assert!(p.resume_stream(sid, &key, 0));
    }
}
