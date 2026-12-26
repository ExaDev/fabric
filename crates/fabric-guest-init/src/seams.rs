//! Pure-Rust in-RAM Level-2 transparent guest seams (`sockbridge`, `remexec`, `devlease`),
//! pure-Rust `busybox udhcpc` event handler, and `127.0.0.53:53` guest DNS proxy.
//!
//! All staged artifacts live strictly under `/run/fabric` (tmpfs) so persistent rootfs disks
//! remain completely unmodified.

use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
#[cfg(target_os = "linux")]
use std::net::TcpStream;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::{
    GuestExecId, GuestFleetReq, GuestFleetResp, PoolExecNodeResult, PoolNodeRefusal,
};
#[cfg(target_os = "linux")]
use fabric_schema::guest_rpc::GuestLoopbackRoute;

use crate::agent::{read_frame, write_frame};
use crate::offload_signals::{SentSignals, ask_with_signals, end_like, new_exec_id};
use crate::own_state::own_process_attributes;

pub const FABRIC_RUN_DIR: &str = "/run/fabric";
pub const FABRIC_BIN_DIR: &str = "/run/fabric/bin";
pub const FABRIC_LIB_DIR: &str = "/run/fabric/lib";
pub const FABRIC_STUB_EXEC_PATH: &str = "/run/fabric/stub-exec";
pub const FABRIC_UPSTREAM_DNS_PATH: &str = "/run/fabric/upstream-dns";
pub const FABRIC_RESOLV_CONF_PATH: &str = "/run/fabric/resolv.conf";
pub const FABRIC_GPU_SYSFS_DIR: &str = "/run/fabric/sys/class/fabric-gpu";
pub const FABRIC_DNS_SUFFIX: &str = ".fabric.internal";

/// Connection to the host `fabricd`, which takes one request.
pub(crate) trait FleetStream: Read + Write + AsFd {}
impl<T: Read + Write + AsFd> FleetStream for T {}

/// Connect to the host `fabricd` (`AF_VSOCK` CID 2 port `5001`, or unix test override). After an error the host knows of no request.
pub(crate) fn connect_fleet(unix_override: Option<&str>) -> io::Result<Box<dyn FleetStream>> {
    if let Some(path) = unix_override {
        #[cfg(unix)]
        return Ok(Box::new(std::os::unix::net::UnixStream::connect(path)?));
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unix override unsupported",
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        use fabric_schema::guest_rpc::HOST_FLEET_VSOCK_PORT;
        let stream = vsock::VsockStream::connect_with_cid_port(
            vsock::VMADDR_CID_HOST,
            HOST_FLEET_VSOCK_PORT,
        )?;
        Ok(Box::new(stream))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_VSOCK requires Linux guest",
        ))
    }
}

pub(crate) fn ask_fleet(mut fleet: impl FleetStream, req: &GuestFleetReq) -> io::Result<GuestFleetResp> {
    write_frame(&mut fleet, req)?;
    read_frame(&mut fleet)
}

/// Send one `GuestFleetReq` to the host `fabricd`, or to the unix socket `unix_override`.
pub fn send_fleet_rpc(req: &GuestFleetReq, unix_override: Option<&str>) -> io::Result<GuestFleetResp> {
    ask_fleet(connect_fleet(unix_override)?, req)
}

/// Handle `busybox udhcpc -s /init <event>` in pure Rust (zero shell scripts in repo).
pub fn handle_udhcpc_event(event: &str) -> i32 {
    let iface = std::env::var("interface").unwrap_or_else(|_| "eth0".into());
    match event {
        "deconfig" => {
            let _ = Command::new("/bin/busybox")
                .args(["ifconfig", &iface, "0.0.0.0", "up"])
                .status();
            0
        }
        "bound" | "renew" => {
            let ip = match std::env::var("ip") {
                Ok(v) if !v.is_empty() => v,
                _ => return 0,
            };
            let mask = std::env::var("subnet").unwrap_or_else(|_| "255.255.255.0".into());
            let _ = Command::new("/bin/busybox")
                .args(["ifconfig", &iface, &ip, "netmask", &mask, "up"])
                .status();
            if let Ok(router) = std::env::var("router") {
                if let Some(gw) = router.split_whitespace().next() {
                    let _ = Command::new("/bin/busybox")
                        .args(["route", "del", "default", "dev", &iface])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = Command::new("/bin/busybox")
                        .args(["route", "add", "default", "gw", gw, "dev", &iface])
                        .status();
                }
            }
            if let Ok(dns) = std::env::var("dns") {
                let mut lines = String::new();
                for server in dns.split_whitespace() {
                    if !server.is_empty() {
                        lines.push_str(server);
                        lines.push('\n');
                    }
                }
                if !lines.is_empty() {
                    let _ = fs::create_dir_all(FABRIC_RUN_DIR);
                    let _ = fs::write(FABRIC_UPSTREAM_DNS_PATH, lines);
                }
            }
            0
        }
        _ => 0,
    }
}

/// Parse minimal RFC 1035 single-question DNS query `(id, lowercase_qname, qtype, qclass, question_end)`.
pub fn parse_guest_dns_query(pkt: &[u8]) -> Option<(u16, String, u16, u16, usize)> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[4], pkt[5]]) == 0 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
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
        let s = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(s.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    Some((id, labels.join("."), qtype, qclass, pos + 4))
}

fn build_guest_dns_a_reply(
    query_pkt: &[u8],
    id: u16,
    qtype: u16,
    qclass: u16,
    question_end: usize,
    ips: &[[u8; 4]],
) -> Vec<u8> {
    let q_slice = &query_pkt[12..question_end.min(query_pkt.len())];
    let rd = query_pkt.get(2).copied().unwrap_or(0) & 0x01;
    let is_a = qtype == 1 && qclass == 1;
    let answers = if is_a { ips } else { &[] };
    let rcode = if !is_a {
        0u8
    } else if answers.is_empty() {
        3u8
    } else {
        0u8
    };
    let mut out = Vec::with_capacity(12 + q_slice.len() + answers.len() * 16);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(0x84 | rd);
    out.push(0x80 | rcode);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&u16::try_from(answers.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(q_slice);
    for ip in answers {
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 10, 0, 4]);
        out.extend_from_slice(ip);
    }
    out
}

fn load_guest_upstream_dns() -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    if let Ok(raw) = fs::read_to_string(FABRIC_UPSTREAM_DNS_PATH) {
        for line in raw.lines() {
            if let Ok(ip) = line.trim().parse::<Ipv4Addr>() {
                if ip != Ipv4Addr::new(127, 0, 0, 53) {
                    servers.push(SocketAddr::new(IpAddr::V4(ip), 53));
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

/// Spawn the in-guest `127.0.0.53:53` DNS proxy forwarding `*.fabric.internal` over `AF_VSOCK`
/// port `5001` and all other queries to DHCP upstream nameservers.
pub fn spawn_guest_dns_proxy() {
    std::thread::spawn(|| {
        let Ok(sock) = UdpSocket::bind("127.0.0.53:53") else {
            return;
        };
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf) else {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            let pkt = buf[..n].to_vec();
            let Ok(reply_sock) = sock.try_clone() else {
                continue;
            };
            std::thread::spawn(move || {
                let Some((id, qname, qtype, qclass, qend)) = parse_guest_dns_query(&pkt) else {
                    return;
                };
                if qname.ends_with(FABRIC_DNS_SUFFIX) || qname == "fabric.internal" {
                    let ips = match send_fleet_rpc(&GuestFleetReq::DnsResolve { name: qname }, None)
                    {
                        Ok(GuestFleetResp::DnsResolved { ips }) => ips,
                        _ => Vec::new(),
                    };
                    let reply = build_guest_dns_a_reply(&pkt, id, qtype, qclass, qend, &ips);
                    let _ = reply_sock.send_to(&reply, src);
                    return;
                }
                for up in load_guest_upstream_dns() {
                    let Ok(u) = UdpSocket::bind("0.0.0.0:0") else {
                        continue;
                    };
                    let _ = u.set_read_timeout(Some(Duration::from_secs(2)));
                    if u.send_to(&pkt, up).is_err() {
                        continue;
                    }
                    let mut rbuf = [0u8; 4096];
                    if let Ok((rn, _)) = u.recv_from(&mut rbuf) {
                        let _ = reply_sock.send_to(&rbuf[..rn], src);
                        return;
                    }
                }
            });
        }
    });
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` contents and extract listening local ports (`st == 0A`).
pub fn parse_proc_net_listen_ports(contents: &str) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for line in contents.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let _sl = parts.next();
        let Some(local_addr) = parts.next() else {
            continue;
        };
        let _rem_addr = parts.next();
        let Some(state) = parts.next() else {
            continue;
        };
        if state != "0A" {
            continue;
        }
        if let Some((_ip_hex, port_hex)) = local_addr.rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                if port > 0 && port != 53 {
                    ports.insert(port);
                }
            }
        }
    }
    ports
}

/// Bind a strict non-reusable TCP listener on `127.0.0.1:<port>` (`SO_REUSEADDR=false`,
/// `SO_REUSEPORT=false`) so conflicting local binds fail with kernel `-EADDRINUSE`.
#[cfg(unix)]
pub fn bind_strict_loopback_listener(port: u16) -> io::Result<TcpListener> {
    use rustix::net::{
        AddressFamily, SocketAddrV4, SocketType, bind, listen, socket, sockopt,
    };

    let fd = socket(AddressFamily::INET, SocketType::STREAM, None)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    sockopt::set_socket_reuseaddr(&fd, false)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let _ = sockopt::set_socket_reuseport(&fd, false);
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    bind(&fd, &addr).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    listen(&fd, 128).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    Ok(TcpListener::from(fd))
}

#[cfg(not(unix))]
pub fn bind_strict_loopback_listener(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

/// Whether every guest has a service of its own on loopback port `port`: SSH, DNS, OTLP and the egress gateway. Such a port is neither offered to other guests nor taken from them.
#[cfg(any(target_os = "linux", test))]
fn is_own_port(port: u16) -> bool {
    matches!(port, 0 | 22 | 53 | crate::egress::EGRESS_PORT) || crate::otlp::OTLP_PORTS.contains(&port)
}

/// Spawn the in-guest transparent `127.0.0.1:<port>` loopback mesh thread (`sockbridge`).
pub fn spawn_loopback_mesh_thread() {
    #[cfg(target_os = "linux")]
    std::thread::spawn(|| {
        let mut active_proxies: BTreeMap<u16, (String, String, Arc<AtomicBool>)> = BTreeMap::new();
        loop {
            let mut local_ports = BTreeSet::new();
            for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
                if let Ok(text) = fs::read_to_string(proc_file) {
                    local_ports.extend(parse_proc_net_listen_ports(&text));
                }
            }
            for &proxy_port in active_proxies.keys() {
                local_ports.remove(&proxy_port);
            }
            let advertised: Vec<u16> = local_ports
                .into_iter()
                .filter(|&p| !is_own_port(p))
                .collect();
            if let Ok(GuestFleetResp::LoopbackRoutes(routes)) =
                send_fleet_rpc(&GuestFleetReq::LoopbackSync { local_ports: advertised }, None)
            {
                let mut wanted: BTreeMap<u16, GuestLoopbackRoute> = BTreeMap::new();
                for r in routes {
                    if !is_own_port(r.port) {
                        wanted.insert(r.port, r);
                    }
                }
                crate::ebpf::update_reserved_ports(wanted.keys().copied().collect());
                // Tear down proxies whose route disappeared or changed owner.
                let mut to_remove = Vec::new();
                for (&port, (owner, vm_id, stop_flag)) in &active_proxies {
                    match wanted.get(&port) {
                        Some(w) if w.owner_node == *owner && w.vm_id_hex == *vm_id => {}
                        _ => {
                            stop_flag.store(true, Ordering::Release);
                            to_remove.push(port);
                        }
                    }
                }
                for port in to_remove {
                    active_proxies.remove(&port);
                }

                // Bind new strict non-reusable loopback proxies for remote peer listeners.
                for (port, route) in wanted {
                    if active_proxies.contains_key(&port) {
                        continue;
                    }
                    let Ok(listener) = bind_strict_loopback_listener(port) else {
                        continue;
                    };
                    let _ = listener.set_nonblocking(true);
                    let stop_flag = Arc::new(AtomicBool::new(false));
                    let sf_clone = Arc::clone(&stop_flag);
                    let owner = route.owner_node.clone();
                    let vm_id = route.vm_id_hex.clone();
                    active_proxies.insert(port, (owner.clone(), vm_id.clone(), stop_flag));
                    std::thread::spawn(move || {
                        while !sf_clone.load(Ordering::Acquire) {
                            match listener.accept() {
                                Ok((client, _)) => {
                                    let _ = client.set_nonblocking(false);
                                    let ow = owner.clone();
                                    let vid = vm_id.clone();
                                    std::thread::spawn(move || {
                                        proxy_loopback_to_fleet(client, ow, vid, port);
                                    });
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(25));
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    });
}

#[cfg(target_os = "linux")]
fn proxy_loopback_to_fleet(client: TcpStream, owner_node: String, vm_id_hex: String, port: u16) {
    let req = GuestFleetReq::FleetTcpConnect {
        peer: owner_node,
        vm_id: Some(vm_id_hex),
        addr: format!("127.0.0.1:{port}"),
    };
    // The client sees its connection close.
    let _ = relay_to_fleet(client.as_fd(), &req, None);
}

/// Ask the host `fabricd`, or the unix socket `unix_override`, for the stream that `req` names, and copy bytes between it and the socket `client` until both have been closed.
pub(crate) fn relay_to_fleet(
    client: BorrowedFd<'_>,
    req: &GuestFleetReq,
    unix_override: Option<&str>,
) -> io::Result<()> {
    let mut fleet = connect_fleet(unix_override)?;
    write_frame(&mut fleet, req)?;
    match read_frame(&mut fleet)? {
        GuestFleetResp::StreamReady => {}
        other => return Err(io::Error::other(format!("host refused a stream: {other:?}"))),
    }
    let client = fs::File::from(client.try_clone_to_owned()?);
    let fleet = fs::File::from(fleet.as_fd().try_clone_to_owned()?);
    std::thread::scope(|scope| {
        let to_fleet = scope.spawn(|| copy_until_closed(&client, &fleet));
        let to_client = copy_until_closed(&fleet, &client);
        to_fleet
            .join()
            .map_err(|_| io::Error::other("relay thread panicked"))?
            .and(to_client)
    })
}

/// Copy from the socket `from` to the socket `to` until `from` is closed for reading, and close `to` for writing.
fn copy_until_closed(mut from: &fs::File, mut to: &fs::File) -> io::Result<()> {
    let copied = io::copy(&mut from, &mut to);
    // The peer may have closed it already.
    let _ = rustix::net::shutdown(to, rustix::net::Shutdown::Write);
    copied.map(drop)
}

/// Inspect a raw ELF header and return the foreign architecture name if supported.
pub fn detect_elf_arch(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != 2 && e_type != 3 {
        // ET_EXEC or ET_DYN
        return None;
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    match e_machine {
        0x003e => Some("x86_64"),
        0x00b7 => Some("aarch64"),
        _ => None,
    }
}

/// Return the `binfmt_misc` registration rule for matching foreign-ISA `ET_EXEC`/`ET_DYN` ELFs
/// (`e_machine=0x3e` on `aarch64`, `e_machine=0xb7` on `x86_64`).
pub fn foreign_binfmt_registration(guest_arch: &str, interpreter: &str) -> Option<(&'static str, String)> {
    match guest_arch {
        "aarch64" => Some((
            "fabric-x86_64",
            format!(
                ":fabric-x86_64:M::\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\x3e\\x00:\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:{interpreter}:PF"
            ),
        )),
        "x86_64" => Some((
            "fabric-aarch64",
            format!(
                ":fabric-aarch64:M::\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\xb7\\x00:\\xff\\xff\\xff\\xff\\xff\\xfe\\xfe\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:{interpreter}:PF"
            ),
        )),
        _ => None,
    }
}

/// Check whether `elf_header` matches a `binfmt_misc` `(magic, mask)` pair.
pub fn elf_matches_binfmt_mask(elf_header: &[u8], magic: &[u8], mask: &[u8]) -> bool {
    if elf_header.len() < magic.len() || magic.len() != mask.len() {
        return false;
    }
    for i in 0..magic.len() {
        if (elf_header[i] & mask[i]) != (magic[i] & mask[i]) {
            return false;
        }
    }
    true
}

/// Mount `binfmt_misc` and register the foreign-ISA ELF interpreter pointing at `/run/fabric/stub-exec`.
#[cfg(target_os = "linux")]
pub fn register_foreign_binfmt_misc() {
    use rustix::mount::{MountFlags, mount};

    let mount_pt = Path::new("/proc/sys/fs/binfmt_misc");
    let _ = fs::create_dir_all(mount_pt);
    if !mount_pt.join("register").exists() {
        let _ = mount("binfmt_misc", mount_pt, "binfmt_misc", MountFlags::empty(), None);
    }
    let Some((name, rule)) =
        foreign_binfmt_registration(std::env::consts::ARCH, FABRIC_STUB_EXEC_PATH)
    else {
        return;
    };
    if mount_pt.join(name).exists() {
        let _ = fs::write(mount_pt.join(name), b"-1");
    }
    if fs::write(mount_pt.join("register"), rule.as_bytes()).is_ok() {
        println!("FABRIC_SEAM_BINFMT_READY name={name} interpreter={FABRIC_STUB_EXEC_PATH}");
        let _ = io::stdout().flush();
    }
}

#[cfg(not(target_os = "linux"))]
pub fn register_foreign_binfmt_misc() {}

/// Whether a request without process state gives the command no more than `process` has: root with every capability. Its limits, umask and signals are lost that way.
const fn is_unrestricted_root(process: &ProcessAttributes) -> bool {
    process.uid == 0 && process.dropped_caps.bounding == 0
}

/// Ask the fleet for the command that `with_state` starts under an id and with the state of this process, and forward signals to it. If nobody can apply that state, `plain` asks for the command without it, unless that would give the command more than this process has.
pub(crate) fn ask_for_command(
    unix_override: Option<&str>,
    with_state: impl FnOnce(GuestExecId, ProcessAttributes) -> GuestFleetReq,
    plain: impl FnOnce() -> GuestFleetReq,
) -> io::Result<(GuestFleetResp, SentSignals)> {
    let process = own_process_attributes()?;
    let exec_id = new_exec_id()?;
    let unrestricted_root = is_unrestricted_root(&process);
    let request = with_state(exec_id, process);
    let connect = || connect_fleet(unix_override);
    match ask_with_signals(connect()?, &request, exec_id, connect)? {
        (GuestFleetResp::NotStarted { .. }, _) if unrestricted_root => {
            send_fleet_rpc(&plain(), unix_override).map(without_signals)
        }
        answer => Ok(answer),
    }
}

/// Ask the fleet for commands that have no id, as [`ask_for_command`] does for one.
pub(crate) fn ask_with_state(
    unix_override: Option<&str>,
    with_state: impl FnOnce(ProcessAttributes) -> GuestFleetReq,
    plain: impl FnOnce() -> GuestFleetReq,
) -> io::Result<GuestFleetResp> {
    let process = own_process_attributes()?;
    let unrestricted_root = is_unrestricted_root(&process);
    match send_fleet_rpc(&with_state(process), unix_override)? {
        GuestFleetResp::NotStarted { .. } if unrestricted_root => {
            send_fleet_rpc(&plain(), unix_override)
        }
        answer => Ok(answer),
    }
}

/// The answer to a request that names no command, which therefore got no signals.
fn without_signals(answer: GuestFleetResp) -> (GuestFleetResp, SentSignals) {
    (answer, SentSignals::default())
}

/// Print the output of a command that ran elsewhere and end the way it did.
pub(crate) fn end_with(stdout: &[u8], stderr: &[u8], exit_code: i32, sent: SentSignals) -> i32 {
    let _ = io::stdout().write_all(stdout);
    let _ = io::stdout().flush();
    let _ = io::stderr().write_all(stderr);
    let _ = io::stderr().flush();
    end_like(exit_code, sent)
}

/// Multi-call `/run/fabric/stub-exec` entrypoint handling:
/// 1. Foreign-ISA `binfmt_misc` invocation (`stub-exec <bin_path> <orig_argv0> [args...]`)
/// 2. Depth-1 / native-GPU offload (`stub-exec [--gpu-native <backend>] --depth1 [--arch ARCH] [--peer PEER] -- <cmd> ...`)
pub fn run_stub_exec(args: &[String]) -> i32 {
    if matches!(
        args.first().map(String::as_str),
        Some("--depth1" | "--gpu-native")
    ) {
        return run_depth1_offload(args);
    }
    let Some(bin_path) = args.first() else {
        eprintln!("stub-exec: missing binary path");
        return 127;
    };
    let binary_bytes = match fs::read(bin_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("stub-exec: read {bin_path}: {e}");
            return 127;
        }
    };
    let Some(target_arch) = detect_elf_arch(&binary_bytes) else {
        eprintln!("stub-exec: unsupported or non-ELF binary {bin_path}");
        return 126;
    };
    let argv: Vec<String> = if args.len() >= 2 {
        args[1..].to_vec()
    } else {
        vec![bin_path.clone()]
    };
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "LD_LIBRARY_PATH" | "LD_PRELOAD" | "SHLVL" | "_"
            )
        })
        .collect();
    let mut stdin_bytes = Vec::new();
    #[cfg(unix)]
    let stdin_is_tty = rustix::termios::isatty(rustix::stdio::stdin());
    #[cfg(not(unix))]
    let stdin_is_tty = false;
    if !stdin_is_tty {
        let _ = io::stdin().lock().read_to_end(&mut stdin_bytes);
    }

    let unix_override = std::env::var("FABRIC_STUB_EXEC_UNIX").ok();
    let answer = ask_for_command(
        unix_override.as_deref(),
        |exec_id, process| GuestFleetReq::FleetExecBinaryProcess {
            target_arch: target_arch.to_string(),
            binary_bytes: binary_bytes.clone(),
            argv: argv.clone(),
            env: env.clone(),
            cwd: cwd.clone(),
            stdin: stdin_bytes.clone(),
            sync_workspace: true,
            exec_id: Some(exec_id),
            process: Some(process),
        },
        // This guest cannot run the binary itself, so the only other place is a host without a microVM for it.
        || GuestFleetReq::FleetExecBinary {
            target_arch: target_arch.to_string(),
            binary_bytes: binary_bytes.clone(),
            argv: argv.clone(),
            env: env.clone(),
            cwd: cwd.clone(),
            stdin: stdin_bytes.clone(),
            sync_workspace: true,
        },
    );
    match answer {
        Ok((GuestFleetResp::ExecResult { exit_code, stdout, stderr, .. }, sent)) => {
            end_with(&stdout, &stderr, exit_code, sent)
        }
        Ok((GuestFleetResp::Error { message } | GuestFleetResp::NotStarted { message }, _)) => {
            eprintln!("stub-exec error: {message}");
            126
        }
        Ok((other, _)) => {
            eprintln!("stub-exec unexpected response: {other:?}");
            126
        }
        Err(e) => {
            eprintln!("stub-exec transport error: {e}");
            126
        }
    }
}

/// Replace this program with the command it stands in for. Returns only if that fails.
fn run_here(prog: &str, args: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;

    let err = Command::new(prog).args(args).env("FABRIC_REMEXEC_DEPTH", "1").exec();
    eprintln!("stub-exec local exec {prog}: {err}");
    127
}

fn run_depth1_offload(args: &[String]) -> i32 {
    let mut peer = None;
    let mut arch = None;
    let mut require_gpu = None;
    let mut cmd_argv = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--depth1" => i += 1,
            "--gpu-native" if i + 1 < args.len() => {
                require_gpu = Some(args[i + 1].clone());
                i += 2;
            }
            "--peer" if i + 1 < args.len() => {
                peer = Some(args[i + 1].clone());
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = Some(args[i + 1].clone());
                i += 2;
            }
            "--" => {
                cmd_argv.extend(args[i + 1..].iter().cloned());
                break;
            }
            other => {
                cmd_argv.push(other.to_string());
                i += 1;
            }
        }
    }
    let Some((prog, prog_args)) = cmd_argv.split_first() else {
        eprintln!("stub-exec --depth1: command required");
        return 2;
    };
    // Strict depth-1 invariant: never recursively offload if already running at depth >= 1.
    let depth = std::env::var("FABRIC_REMEXEC_DEPTH")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    if depth >= 1 {
        let status = Command::new(prog)
            .args(prog_args)
            .env("FABRIC_REMEXEC_DEPTH", (depth + 1).to_string())
            .status();
        return match status {
            Ok(st) => st.code().unwrap_or(1),
            Err(e) => {
                eprintln!("stub-exec local exec {prog}: {e}");
                127
            }
        };
    }

    let unix_override = std::env::var("FABRIC_STUB_EXEC_UNIX").ok();
    let runs_here = peer.is_none() && arch.is_none();
    let plain = GuestFleetReq::FleetExec {
        peer: peer.clone(),
        arch: arch.clone(),
        argv: cmd_argv.clone(),
        sync_workspace: true,
        require_gpu: require_gpu.clone(),
    };
    // A native GPU command runs on the host itself, which has none of the users of this guest.
    let answer = if require_gpu.is_some() {
        send_fleet_rpc(&plain, unix_override.as_deref()).map(without_signals)
    } else {
        let process = match own_process_attributes() {
            Ok(process) => process,
            Err(e) => {
                eprintln!("stub-exec --depth1: read own process state: {e}");
                return 1;
            }
        };
        let exec_id = match new_exec_id() {
            Ok(exec_id) => exec_id,
            Err(e) => {
                eprintln!("stub-exec --depth1: name the command: {e}");
                return 1;
            }
        };
        let unrestricted_root = is_unrestricted_root(&process);
        let req = GuestFleetReq::FleetExecProcess {
            peer,
            arch,
            argv: cmd_argv.clone(),
            sync_workspace: true,
            exec_id: Some(exec_id),
            process: Some(process),
        };
        let connect = || connect_fleet(unix_override.as_deref());
        let fleet = match connect() {
            Ok(fleet) => fleet,
            Err(_) if runs_here => return run_here(prog, prog_args),
            Err(e) => {
                eprintln!("stub-exec --depth1 transport error: {e}");
                return 1;
            }
        };
        match ask_with_signals(fleet, &req, exec_id, connect) {
            Ok((GuestFleetResp::NotStarted { .. }, _)) if runs_here => {
                return run_here(prog, prog_args);
            }
            Ok((GuestFleetResp::NotStarted { .. }, _)) if unrestricted_root => {
                send_fleet_rpc(&plain, unix_override.as_deref()).map(without_signals)
            }
            answer => answer,
        }
    };
    match answer {
        Ok((GuestFleetResp::ExecResult { exit_code, stdout, stderr, .. }, sent)) => {
            end_with(&stdout, &stderr, exit_code, sent)
        }
        Ok((GuestFleetResp::Error { message } | GuestFleetResp::NotStarted { message }, _)) => {
            eprintln!("stub-exec --depth1 error: {message}");
            1
        }
        Ok((other, _)) => {
            eprintln!("stub-exec --depth1 unexpected response: {other:?}");
            1
        }
        Err(e) => {
            eprintln!("stub-exec --depth1 transport error: {e}");
            1
        }
    }
}

/// In-guest `fabric-gpu <cmd...>` wrapper dispatching full-stack GPU jobs natively to a
/// matching GPU peer with `/workspace` sync and stripped guest shim library paths (`M22-4`).
pub fn run_fabric_gpu(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: fabric-gpu [--backend cuda|metal] [--peer NODE] [--] <cmd> [args...]");
        return 2;
    }
    let mut backend = "cuda".to_string();
    let mut peer = None;
    let mut cmd_argv = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--backend" if i + 1 < args.len() => {
                backend = args[i + 1].clone();
                i += 2;
            }
            "--peer" if i + 1 < args.len() => {
                peer = Some(args[i + 1].clone());
                i += 2;
            }
            "--" => {
                cmd_argv.extend(args[i + 1..].iter().cloned());
                break;
            }
            _other => {
                cmd_argv.extend(args[i..].iter().cloned());
                break;
            }
        }
    }
    let mut fwd = vec!["--gpu-native".to_string(), backend];
    if let Some(p) = peer {
        fwd.push("--peer".to_string());
        fwd.push(p);
    }
    fwd.push("--depth1".to_string());
    fwd.push("--".to_string());
    fwd.extend(cmd_argv);
    run_depth1_offload(&fwd)
}

/// Format a distributed runtime hostfile (`mpi`, `ray`, `torch`, `dask`) from `PoolNodeInfo`. Ray and Dask take every word of the file for a host, and the launchers for MPI and Torch read the slots after it.
pub fn format_pool_hostfile(runtime: &str, nodes: &[fabric_schema::guest_rpc::PoolNodeInfo]) -> String {
    let mut lines = Vec::new();
    match runtime {
        "ray" | "dask" => lines.extend(nodes.iter().map(|n| n.mesh_fqdn.clone())),
        _ => {
            for n in nodes {
                lines.push(format!("{} slots={}", n.mesh_fqdn, n.vcpus.max(1)));
            }
        }
    }
    lines.join("\n") + "\n"
}

/// In-guest `fabric-pool status|exec|hostfile` CLI talking to `HOST_FLEET_VSOCK_PORT` (`M22-6`).
pub fn run_fabric_pool(args: &[String]) -> i32 {
    let unix_override = std::env::var("FABRIC_STUB_EXEC_UNIX").ok();
    match args.first().map(String::as_str).unwrap_or("status") {
        "status" => match send_fleet_rpc(&GuestFleetReq::PoolStatus, unix_override.as_deref()) {
            Ok(GuestFleetResp::PoolStatus {
                total_vcpus,
                total_mem_bytes,
                nodes,
            }) => {
                println!(
                    "pool_nodes={} total_vcpus={} total_mem_gib={:.1}",
                    nodes.len(),
                    total_vcpus,
                    (total_mem_bytes as f64) / (1024.0 * 1024.0 * 1024.0)
                );
                for n in nodes {
                    println!(
                        "  {} ({}/{}) vcpus={} mem_free_gib={:.1}/{:.1} gpus={:?} host={}",
                        n.node_name,
                        n.os,
                        n.arch,
                        n.vcpus,
                        (n.mem_free_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                        (n.mem_total_bytes as f64) / (1024.0 * 1024.0 * 1024.0),
                        n.gpus,
                        n.mesh_fqdn
                    );
                }
                0
            }
            Ok(GuestFleetResp::Error { message }) => {
                eprintln!("fabric-pool status error: {message}");
                1
            }
            other => {
                eprintln!("fabric-pool status failed: {other:?}");
                1
            }
        },
        "hostfile" => {
            let mut runtime = "mpi".to_string();
            let mut out_path = "/run/fabric/pool-hostfile".to_string();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--runtime" if i + 1 < args.len() => {
                        runtime = args[i + 1].clone();
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_path = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            match send_fleet_rpc(&GuestFleetReq::PoolStatus, unix_override.as_deref()) {
                Ok(GuestFleetResp::PoolStatus { nodes, .. }) => {
                    let body = format_pool_hostfile(&runtime, &nodes);
                    let _ = fs::create_dir_all("/run/fabric");
                    if let Err(e) = fs::write(&out_path, &body) {
                        eprintln!("write {out_path}: {e}");
                        return 1;
                    }
                    if let Ok(json) = serde_json::to_string_pretty(&nodes) {
                        let _ = fs::write("/run/fabric/pool-nodes.json", format!("{json}\n"));
                    }
                    print!("{body}");
                    0
                }
                other => {
                    eprintln!("fabric-pool hostfile failed: {other:?}");
                    1
                }
            }
        }
        "exec" => {
            let mut nodes = Vec::new();
            let mut argv = Vec::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--all" => i += 1,
                    "--nodes" if i + 1 < args.len() => {
                        nodes.extend(
                            args[i + 1]
                                .split(',')
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned),
                        );
                        i += 2;
                    }
                    "--" => {
                        argv.extend(args[i + 1..].iter().cloned());
                        break;
                    }
                    other => {
                        argv.push(other.to_string());
                        i += 1;
                    }
                }
            }
            if argv.is_empty() {
                eprintln!("usage: fabric-pool exec [--all|--nodes a,b] -- <cmd> [args...]");
                return 2;
            }
            run_pool_command(&nodes, &argv, unix_override.as_deref())
        }
        other => {
            eprintln!("unknown fabric-pool subcommand '{other}' (expected status|exec|hostfile)");
            2
        }
    }
}

/// Run `argv` with the state of this process on `nodes`, or on every node if there are none, and print what each made of it. Returns the first exit code that is not 0.
///
/// A node that cannot apply the state is asked for the command without it, unless that would give the command more than this process has.
fn run_pool_command(nodes: &[String], argv: &[String], unix_override: Option<&str>) -> i32 {
    let plain = |nodes: &[String]| GuestFleetReq::PoolExec {
        nodes: nodes.to_vec(),
        argv: argv.to_vec(),
        sync_workspace: true,
    };
    let mut unrestricted_root = false;
    let answer = ask_with_state(
        unix_override,
        |process| {
            unrestricted_root = is_unrestricted_root(&process);
            GuestFleetReq::PoolExecProcess {
                nodes: nodes.to_vec(),
                argv: argv.to_vec(),
                sync_workspace: true,
                process,
            }
        },
        || plain(nodes),
    );
    let (mut results, mut not_started) = match answer {
        Ok(GuestFleetResp::PoolExecProcessResult { results, not_started }) => (results, not_started),
        Ok(GuestFleetResp::PoolExecResult { results }) => (results, Vec::new()),
        other => {
            eprintln!("fabric-pool exec failed: {other:?}");
            return 1;
        }
    };
    if unrestricted_root && !not_started.is_empty() {
        let refused: Vec<String> = not_started.iter().map(|node| node.node_name.clone()).collect();
        match send_fleet_rpc(&plain(&refused), unix_override) {
            Ok(GuestFleetResp::PoolExecResult { results: rest }) => {
                results.extend(rest);
                results.sort_by(|a, b| a.node_name.cmp(&b.node_name));
                not_started.clear();
            }
            other => eprintln!("fabric-pool exec without process state failed: {other:?}"),
        }
    }
    print_pool_results(&results, &not_started)
}

fn print_pool_results(results: &[PoolExecNodeResult], not_started: &[PoolNodeRefusal]) -> i32 {
    for r in results {
        print!("[{} exit={}] ", r.node_name, r.exit_code);
        let _ = io::stdout().write_all(&r.stdout);
        if !r.stdout.ends_with(b"\n") {
            println!();
        }
        let _ = io::stderr().write_all(&r.stderr);
    }
    for PoolNodeRefusal { node_name, message } in not_started {
        eprintln!("[{node_name} not started] {message}");
    }
    let failed = results.iter().map(|r| r.exit_code).find(|&code| code != 0);
    failed.unwrap_or(if not_started.is_empty() { 0 } else { 126 })
}

/// Periodically refresh `/run/fabric/cluster-headroom.json` from host `fabricd` (`M22-5`).
pub fn spawn_cluster_headroom_poller() {
    #[cfg(target_os = "linux")]
    std::thread::spawn(|| {
        loop {
            if let Ok(GuestFleetResp::ClusterHeadroom {
                local_vcpus,
                local_mem_bytes,
                best_peer_name,
                best_peer_vcpus,
                best_peer_mem_free_bytes,
                total_cluster_vcpus,
                total_cluster_mem_bytes,
            }) = send_fleet_rpc(&GuestFleetReq::ClusterHeadroom, None)
            {
                let json = serde_json::json!({
                    "local_vcpus": local_vcpus,
                    "local_mem_bytes": local_mem_bytes,
                    "best_peer_name": best_peer_name,
                    "best_peer_vcpus": best_peer_vcpus,
                    "best_peer_mem_free_bytes": best_peer_mem_free_bytes,
                    "total_cluster_vcpus": total_cluster_vcpus,
                    "total_cluster_mem_bytes": total_cluster_mem_bytes,
                });
                let _ = fs::create_dir_all("/run/fabric");
                let _ = fs::write(
                    crate::remexec_ctl::CLUSTER_HEADROOM_PATH,
                    format!("{json}\n"),
                );
            }
            std::thread::sleep(std::time::Duration::from_secs(10));
        }
    });
}

fn parse_kv(payload: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for part in payload.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&prefix) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Format an `nvidia-smi` response from `GuestFleetResp::GpuResult`.
pub fn format_nvidia_smi_output(
    args: &[String],
    executed_on_node: &str,
    device_name: &str,
    payload: &str,
) -> String {
    if args.iter().any(|a| a == "--list-gpus" || a == "-L") {
        return format!("GPU 0: {device_name} (UUID: GPU-fabric-{executed_on_node})\n");
    }
    let query_name = args
        .iter()
        .any(|a| a.starts_with("--query-gpu=") && a.contains("name"));
    let no_header = args.iter().any(|a| a.contains("noheader"));
    if query_name {
        return if no_header {
            format!("{device_name}\n")
        } else {
            format!("name\n{device_name}\n")
        };
    }
    let driver = parse_kv(payload, "driver").unwrap_or_else(|| "unknown".into());
    let mem_mib = parse_kv(payload, "mem_mib").unwrap_or_else(|| "0".into());
    let temp_c = parse_kv(payload, "temp_c").unwrap_or_else(|| "N/A".into());
    let util = parse_kv(payload, "util").unwrap_or_else(|| "N/A".into());
    format!(
        "+-----------------------------------------------------------------------------------------+\n\
         | NVIDIA-SMI {driver:<12} Driver Version: {driver:<12} CUDA Version: 12.8              |\n\
         |-----------------------------------------+------------------------+----------------------+\n\
         |   0  {device_name:<34} |   {temp_c:<4}C  Util: {util:<6} | {mem_mib:>8}MiB (Fabric) |\n\
         |      Node: {executed_on_node:<28} | devlease RPC active    |                      |\n\
         +-----------------------------------------+------------------------+----------------------+\n"
    )
}

/// Multi-call `/run/fabric/bin/nvidia-smi` entrypoint backed by `AF_VSOCK` port `5001`.
pub fn run_nvidia_smi(args: &[String]) -> i32 {
    let unix_override = std::env::var("FABRIC_NVIDIA_SMI_UNIX").ok();
    let req = GuestFleetReq::GpuDispatch {
        peer: None,
        backend: Some("cuda".to_string()),
        op: "probe".to_string(),
    };
    match send_fleet_rpc(&req, unix_override.as_deref()) {
        Ok(GuestFleetResp::GpuResult {
            executed_on_node,
            device_name,
            payload,
            ..
        }) => {
            print!("{}", format_nvidia_smi_output(args, &executed_on_node, &device_name, &payload));
            let _ = io::stdout().flush();
            0
        }
        Ok(GuestFleetResp::Error { message }) => {
            eprintln!("NVIDIA-SMI has failed: {message}");
            9
        }
        Ok(other) => {
            eprintln!("NVIDIA-SMI unexpected response: {other:?}");
            9
        }
        Err(e) => {
            eprintln!("NVIDIA-SMI transport error: {e}");
            9
        }
    }
}

/// Populate `/run/fabric/sys/class/fabric-gpu/{gpu0,metal0}` in tmpfs asynchronously at boot so
/// both CUDA and Metal accelerators are transparently discoverable inside the guest.
pub fn spawn_gpu_sysfs_discovery() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(200));
        for (slot, backend) in [("gpu0", "cuda"), ("metal0", "metal")] {
            let req = GuestFleetReq::GpuDispatch {
                peer: None,
                backend: Some(backend.to_string()),
                op: "probe".to_string(),
            };
            if let Ok(GuestFleetResp::GpuResult {
                executed_on_node,
                backend: b_id,
                device_name,
                payload,
            }) = send_fleet_rpc(&req, None)
            {
                let dir = Path::new(FABRIC_GPU_SYSFS_DIR).join(slot);
                let _ = fs::create_dir_all(&dir);
                let _ = fs::write(dir.join("name"), format!("{device_name}\n"));
                let _ = fs::write(dir.join("backend"), format!("{b_id}\n"));
                let _ = fs::write(dir.join("node"), format!("{executed_on_node}\n"));
                let _ = fs::write(dir.join("payload"), format!("{payload}\n"));
            }
        }
    });
}

/// Shared helper to protect `/run/fabric` proxy port state during unit tests.
pub fn is_valid_proxy_port(port: u16) -> bool {
    port > 0 && port != 53
}

/// Unused helper kept strictly to ensure `Mutex` stays clean across targets.
#[allow(dead_code)]
fn _assert_sync<T: Send + Sync>() {
    let _ = std::marker::PhantomData::<Mutex<T>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binfmt_registration_matches_et_exec_and_et_dyn_pie() {
        let mut x86_exec = [0u8; 20];
        x86_exec[0..4].copy_from_slice(b"\x7fELF");
        x86_exec[4] = 2; // 64-bit
        x86_exec[5] = 1; // LE
        x86_exec[6] = 1; // EV_CURRENT
        x86_exec[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        x86_exec[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64

        let mut x86_dyn = x86_exec;
        x86_dyn[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)

        let mut arm64_exec = x86_exec;
        arm64_exec[18..20].copy_from_slice(&0xb7u16.to_le_bytes()); // EM_AARCH64

        assert_eq!(detect_elf_arch(&x86_exec), Some("x86_64"));
        assert_eq!(detect_elf_arch(&x86_dyn), Some("x86_64"));
        assert_eq!(detect_elf_arch(&arm64_exec), Some("aarch64"));

        let magic_x86: [u8; 20] = [
            0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0x3e, 0,
        ];
        let mask: [u8; 20] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xfe, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
        ];
        assert!(elf_matches_binfmt_mask(&x86_exec, &magic_x86, &mask));
        assert!(elf_matches_binfmt_mask(&x86_dyn, &magic_x86, &mask));
        assert!(!elf_matches_binfmt_mask(&arm64_exec, &magic_x86, &mask));

        let (name, rule) = foreign_binfmt_registration("aarch64", FABRIC_STUB_EXEC_PATH).unwrap();
        assert_eq!(name, "fabric-x86_64");
        assert!(rule.contains(":PF"));
    }

    #[test]
    fn proc_net_tcp_parser_and_strict_eaddrinuse() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:494D 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1\n\
   1: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1\n\
   2: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 102 1\n";
        let ports = parse_proc_net_listen_ports(sample);
        assert!(ports.contains(&0x494d));
        assert!(!ports.contains(&53));
        assert!(!ports.contains(&0x1f90));

        // The strict listener takes its own ephemeral port. Releasing a probed port and binding it again would race every other test for it.
        let strict = bind_strict_loopback_listener(0).unwrap();
        let port = strict.local_addr().unwrap().port();
        let conflict = TcpListener::bind(("127.0.0.1", port));
        assert!(conflict.is_err());
        assert_eq!(conflict.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(strict);
    }

    #[test]
    fn the_own_services_of_a_guest_are_not_shared_with_others() {
        for port in [22, 53, 4310, 4317, 4318] {
            assert!(is_own_port(port), "{port}");
        }
        assert!(!is_own_port(8080));
    }

    #[test]
    fn a_hostfile_has_the_format_that_its_runtime_reads() {
        let node = |name: &str, vcpus| fabric_schema::guest_rpc::PoolNodeInfo {
            node_name: name.into(),
            os: "linux".into(),
            arch: "aarch64".into(),
            vcpus,
            mem_total_bytes: 0,
            mem_free_bytes: 0,
            gpus: Vec::new(),
            mesh_fqdn: format!("{name}.fabric.internal"),
        };
        let nodes = [node("a", 8), node("b", 0)];
        for runtime in ["ray", "dask"] {
            let hosts = format_pool_hostfile(runtime, &nodes);
            assert_eq!(hosts, "a.fabric.internal\nb.fabric.internal\n", "{runtime}");
        }
        for runtime in ["mpi", "torch"] {
            let hosts = format_pool_hostfile(runtime, &nodes);
            let expected = "a.fabric.internal slots=8\nb.fabric.internal slots=1\n";
            assert_eq!(hosts, expected, "{runtime}");
        }
    }

    #[test]
    fn nvidia_smi_formatting_modes() {
        let q = format_nvidia_smi_output(
            &["--query-gpu=name".into(), "--format=csv,noheader".into()],
            "gpu-node",
            "NVIDIA GB10",
            "driver=580.95,mem_mib=122880,temp_c=41,util=0 %",
        );
        assert_eq!(q.trim(), "NVIDIA GB10");
        let full = format_nvidia_smi_output(
            &[],
            "gpu-node",
            "NVIDIA GB10",
            "driver=580.95,mem_mib=122880,temp_c=41,util=0 %",
        );
        assert!(full.contains("NVIDIA GB10") && full.contains("580.95") && full.contains("122880MiB"));
    }
}
