//! The network namespace of a pod, whose traffic a microVM takes over.
//!
//! Each interface of the namespace is paired with a TAP device there, and the kernel passes every frame that arrives at one of them on to the other. The guest has the hardware address, the addresses and the routes of the interface, so to the network of the pod it is the namespace. The Cloud Hypervisor process runs in the namespace, where the TAP devices are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use fabric_linux_ffi::network_namespace::NetworkNamespace;
use fabric_schema::guest_rpc::{GuestAddress, GuestInterface, GuestNeighbour, GuestNetwork, GuestRoute};
use fabric_traits::{FabricError, FabricResult};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::process::Command;

/// An interface as `ip -json address` shows it.
#[derive(Deserialize)]
struct ShownInterface {
    ifname: String,
    link_type: String,
    flags: Vec<String>,
    mtu: u32,
    /// The hardware address, which a tunnel may not have.
    address: Option<String>,
    addr_info: Vec<ShownAddress>,
}

impl ShownInterface {
    /// Whether a virtio-net device can stand for it. A kernel can give each namespace tunnel devices, which are down.
    fn is_taken(&self) -> bool {
        self.link_type == "ether" && self.flags.iter().any(|flag| flag == "UP")
    }
}

#[derive(Deserialize)]
struct ShownAddress {
    local: IpAddr,
    /// The other end of a point-to-point address.
    address: Option<IpAddr>,
    prefixlen: u8,
}

/// A route as `ip -json route` shows it.
#[derive(Deserialize)]
struct ShownRoute {
    #[serde(rename = "type")]
    kind: Option<String>,
    dst: String,
    gateway: Option<IpAddr>,
    /// The gateway, if it is of the other address family.
    via: Option<ShownVia>,
    dev: Option<String>,
    scope: Option<String>,
    prefsrc: Option<IpAddr>,
    metric: Option<u32>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    metrics: Vec<ShownMetrics>,
}

#[derive(Deserialize)]
struct ShownVia {
    host: IpAddr,
}

#[derive(Deserialize)]
struct ShownMetrics {
    mtu: Option<u32>,
}

/// A neighbour as `ip -json neighbour` shows it.
#[derive(Deserialize)]
struct ShownNeighbour {
    dst: IpAddr,
    dev: String,
    lladdr: Option<String>,
}

/// What a namespace has, as the `ip` command shows it.
struct Shown {
    interfaces: Vec<ShownInterface>,
    routes_v4: Vec<ShownRoute>,
    routes_v6: Vec<ShownRoute>,
    /// Those that never expire. The others are found again.
    neighbours: Vec<ShownNeighbour>,
}

fn is_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

/// The number that the kernel has for the scope of an IPv4 route.
fn scope_number(name: &str) -> Option<u8> {
    match name {
        "global" => Some(0),
        "site" => Some(200),
        "link" => Some(253),
        "host" => Some(254),
        "nowhere" => Some(255),
        number => number.parse().ok(),
    }
}

/// The address and the prefix length of `destination`, which is that of a route to `any` if it is `default`.
fn parse_destination(destination: &str, any: IpAddr) -> Option<(IpAddr, u8)> {
    if destination == "default" {
        return Some((any, 0));
    }
    let Some((address, prefix)) = destination.split_once('/') else {
        let address: IpAddr = destination.parse().ok()?;
        return Some((address, if address.is_ipv4() { 32 } else { 128 }));
    };
    Some((address.parse().ok()?, prefix.parse().ok()?))
}

/// What a guest has to have to stand for a namespace. Fails for one with a route that the guest cannot have.
fn guest_network(shown: Shown) -> FabricResult<GuestNetwork> {
    let mut interfaces = Vec::new();
    for interface in shown.interfaces.into_iter().filter(ShownInterface::is_taken) {
        let mac = interface.address.ok_or_else(|| {
            FabricError::Unsupported(format!("{} has no hardware address", interface.ifname))
        })?;
        interfaces.push(GuestInterface {
            mac,
            mtu: interface.mtu,
            // The kernel of the guest makes the link-local address from the hardware address, as the one of the host did.
            addresses: interface
                .addr_info
                .into_iter()
                .filter(|address| !is_link_local(address.local))
                .map(|address| GuestAddress {
                    local: address.local,
                    peer: address.address,
                    prefix: address.prefixlen,
                })
                .collect(),
            name: interface.ifname,
        });
    }
    let is_taken = |name: &str| interfaces.iter().any(|interface| interface.name == name);

    let mut routes = Vec::new();
    let of_family = |any: IpAddr| move |route: ShownRoute| (any, route);
    let v4 = shown.routes_v4.into_iter().map(of_family(Ipv4Addr::UNSPECIFIED.into()));
    let v6 = shown.routes_v6.into_iter().map(of_family(Ipv6Addr::UNSPECIFIED.into()));
    for (any, route) in v4.chain(v6) {
        let refused = |why: &str| FabricError::Unsupported(format!("the route to {} {why}", route.dst));
        let (destination, prefix) =
            parse_destination(&route.dst, any).ok_or_else(|| refused("has an unknown form"))?;
        if is_link_local(destination) {
            continue;
        }
        if route.kind.as_deref().is_some_and(|kind| kind != "unicast") {
            return Err(refused("is not a unicast route"));
        }
        let interface = route.dev.clone().ok_or_else(|| refused("does not lead to one interface"))?;
        if !is_taken(&interface) {
            return Err(refused(&format!("leads to {interface}, which a microVM cannot have")));
        }
        let scope = match route.scope.as_deref() {
            None => 0,
            Some(name) => scope_number(name).ok_or_else(|| refused("has an unknown scope"))?,
        };
        routes.push(GuestRoute {
            destination,
            prefix,
            gateway: route.gateway.or(route.via.map(|via| via.host)),
            interface,
            source: route.prefsrc,
            metric: route.metric,
            scope,
            on_link: route.flags.iter().any(|flag| flag == "onlink"),
            mtu: route.metrics.iter().find_map(|metrics| metrics.mtu),
        });
    }
    let neighbours = shown
        .neighbours
        .into_iter()
        .filter(|neighbour| is_taken(&neighbour.dev))
        .filter_map(|neighbour| {
            Some(GuestNeighbour {
                address: neighbour.dst,
                interface: neighbour.dev,
                mac: neighbour.lladdr?,
            })
        })
        .collect();
    Ok(GuestNetwork { interfaces, routes, neighbours })
}

/// The connection of a microVM to a network namespace.
#[derive(Debug)]
pub(crate) struct PodNetwork {
    namespace: NetworkNamespace,
    /// The commands that take away what was made in the namespace, in the reverse order.
    undo: Vec<Vec<String>>,
}

/// The devices of a microVM that stands for a network namespace, and what its guest does with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodDevices {
    /// Name and hardware address of each TAP device.
    pub taps: Vec<(String, String)>,
    pub network: GuestNetwork,
}

impl PodNetwork {
    /// Make a TAP device for each interface of the namespace at `path`, which cannot be that of this process, and connect the two. After an error the namespace is as it was.
    pub(crate) async fn connect(path: &Path) -> FabricResult<(Self, PodDevices)> {
        let namespace = NetworkNamespace::open(path)
            .map_err(|e| FabricError::NotFound(format!("network namespace {}: {e}", path.display())))?;
        // A microVM that stood for it would cut the host off.
        let is_own = namespace
            .is_own()
            .map_err(|e| FabricError::Transport(format!("tell network namespaces apart: {e}")))?;
        if is_own {
            return Err(FabricError::Unsupported(format!("{} is the network namespace of fabricd", path.display())));
        }
        let mut made = Self { namespace, undo: Vec::new() };
        match made.make_devices().await {
            Ok(devices) => Ok((made, devices)),
            Err(e) => {
                made.disconnect().await;
                Err(e)
            }
        }
    }

    pub(crate) fn namespace(&self) -> &NetworkNamespace {
        &self.namespace
    }

    /// Take away what [`Self::connect`] made.
    pub(crate) async fn disconnect(self) {
        for command in self.undo.iter().rev().take(0) {
            let [program, arguments @ ..] = command.as_slice() else { continue };
            let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
            if let Err(e) = run(&self.namespace, program, &arguments).await {
                eprintln!("fabricd: leave a network namespace: {e}");
            }
        }
    }

    async fn make_devices(&mut self) -> FabricResult<PodDevices> {
        let network = guest_network(self.read().await?)?;
        let mut taps = Vec::new();
        for (index, interface) in network.interfaces.iter().enumerate() {
            let (name, tap) = (interface.name.as_str(), format!("fbtap{index}"));
            let mtu = interface.mtu.to_string();
            // An interface has only one of these, so a second VM is refused here, before it makes anything.
            self.make(&["tc", "qdisc", "add", "dev", name, "ingress"], &["tc", "qdisc", "delete", "dev", name, "ingress"])
                .await?;
            self.make(&["ip", "tuntap", "add", "dev", &tap, "mode", "tap"], &["ip", "link", "delete", &tap]).await?;
            run(&self.namespace, "ip", &["link", "set", "dev", &tap, "mtu", &mtu, "up"]).await?;
            run(&self.namespace, "tc", &["qdisc", "add", "dev", &tap, "ingress"]).await?;
            for (from, to) in [(name, tap.as_str()), (tap.as_str(), name)] {
                let filter = ["filter", "add", "dev", from, "ingress", "protocol", "all", "matchall"];
                let action = ["action", "mirred", "egress", "redirect", "dev", to];
                run(&self.namespace, "tc", &[&filter[..], &action[..]].concat()).await?;
            }
            taps.push((tap, interface.mac.clone()));
        }
        Ok(PodDevices { taps, network })
    }

    /// Run `command`, the effect of which `undo` takes away.
    async fn make(&mut self, command: &[&str], undo: &[&str]) -> FabricResult<()> {
        if let [program, arguments @ ..] = command {
            run(&self.namespace, program, arguments).await?;
            self.undo.push(undo.iter().map(|&word| word.to_owned()).collect());
        }
        Ok(())
    }

    async fn read(&self) -> FabricResult<Shown> {
        Ok(Shown {
            interfaces: self.show(&["address", "show"]).await?,
            routes_v4: self.show(&["-4", "route", "show", "table", "main"]).await?,
            routes_v6: self.show(&["-6", "route", "show", "table", "main"]).await?,
            neighbours: self.show(&["neighbour", "show", "nud", "permanent"]).await?,
        })
    }

    async fn show<T: DeserializeOwned>(&self, arguments: &[&str]) -> FabricResult<Vec<T>> {
        let shown = run(&self.namespace, "ip", &[&["-json"][..], arguments].concat()).await?;
        // Without anything to show, some versions print nothing.
        if shown.trim_ascii().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&shown)
            .map_err(|e| FabricError::Transport(format!("read `ip {}`: {e}", arguments.join(" "))))
    }
}

/// Run a command in `namespace` and return what it prints.
async fn run(namespace: &NetworkNamespace, program: &str, arguments: &[&str]) -> FabricResult<Vec<u8>> {
    let failed = |why: String| FabricError::Transport(format!("`{program} {}`: {why}", arguments.join(" ")));
    let mut command = std::process::Command::new(program);
    command.args(arguments);
    namespace.start_in(&mut command);
    let output = Command::from(command).output().await.map_err(|e| failed(e.to_string()))?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(failed(format!("{}, {}", output.status, String::from_utf8_lossy(&output.stderr).trim())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(interfaces: &str, routes_v4: &str, routes_v6: &str, neighbours: &str) -> Shown {
        Shown {
            interfaces: serde_json::from_str(interfaces).unwrap(),
            routes_v4: serde_json::from_str(routes_v4).unwrap(),
            routes_v6: serde_json::from_str(routes_v6).unwrap(),
            neighbours: serde_json::from_str(neighbours).unwrap(),
        }
    }

    /// Interfaces of a pod: one that a virtio-net device can stand for, and what a kernel adds.
    const INTERFACES: &str = r#"[
        {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"link_type":"loopback","address":"00:00:00:00:00:00",
         "addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
        {"ifindex":2,"ifname":"tunl0","flags":["NOARP"],"mtu":1480,"link_type":"ipip","address":"0.0.0.0","addr_info":[]},
        {"ifindex":3,"ifname":"gretap0","flags":["BROADCAST"],"mtu":1462,"link_type":"ether","address":"00:00:00:00:00:00","addr_info":[]},
        {"ifindex":4,"ifname":"eth0","flags":["BROADCAST","UP"],"mtu":1450,"link_type":"ether","address":"02:00:00:00:00:01",
         "addr_info":[
            {"family":"inet","local":"10.1.0.2","prefixlen":24,"broadcast":"10.1.0.255","scope":"global","label":"eth0"},
            {"family":"inet","local":"10.2.0.2","address":"10.2.0.1","prefixlen":32,"scope":"global"},
            {"family":"inet6","local":"fd00::2","prefixlen":64,"scope":"global"},
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}
    ]"#;

    #[test]
    fn a_guest_gets_what_the_namespace_has_but_not_what_its_kernel_makes() {
        let v4 = r#"[
            {"dst":"default","gateway":"10.1.0.1","dev":"eth0","metric":5,"flags":["onlink"],"metrics":[{"mtu":1400}]},
            {"dst":"10.1.0.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"10.1.0.2","flags":[]},
            {"dst":"10.3.0.7","via":{"family":"inet6","host":"fd00::1"},"dev":"eth0","flags":[]}]"#;
        let v6 = r#"[
            {"dst":"fd00::/64","dev":"eth0","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},
            {"dst":"fe80::/64","dev":"eth0","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},
            {"dst":"default","gateway":"fe80::9","dev":"eth0","metric":1024,"flags":[],"pref":"medium"}]"#;
        let neighbours = r#"[
            {"dst":"10.1.0.1","dev":"eth0","lladdr":"02:00:00:00:00:09","state":["PERMANENT"]},
            {"dst":"10.9.0.1","dev":"tunl0","lladdr":"10.0.0.9","state":["PERMANENT"]}]"#;
        let network = guest_network(shown(INTERFACES, v4, v6, neighbours)).unwrap();

        let ip = |address: &str| address.parse::<IpAddr>().unwrap();
        let address = |local, peer: Option<&str>, prefix| GuestAddress { local: ip(local), peer: peer.map(ip), prefix };
        let route = |destination, prefix, gateway: Option<&str>| GuestRoute {
            destination: ip(destination),
            prefix,
            gateway: gateway.map(ip),
            interface: "eth0".into(),
            source: None,
            metric: None,
            scope: 0,
            on_link: false,
            mtu: None,
        };
        let expected = GuestNetwork {
            interfaces: vec![GuestInterface {
                name: "eth0".into(),
                mac: "02:00:00:00:00:01".into(),
                mtu: 1450,
                addresses: vec![
                    address("10.1.0.2", None, 24),
                    address("10.2.0.2", Some("10.2.0.1"), 32),
                    address("fd00::2", None, 64),
                ],
            }],
            routes: vec![
                GuestRoute { metric: Some(5), on_link: true, mtu: Some(1400), ..route("0.0.0.0", 0, Some("10.1.0.1")) },
                GuestRoute { scope: 253, source: Some(ip("10.1.0.2")), ..route("10.1.0.0", 24, None) },
                route("10.3.0.7", 32, Some("fd00::1")),
                GuestRoute { metric: Some(256), ..route("fd00::", 64, None) },
                GuestRoute { metric: Some(1024), ..route("::", 0, Some("fe80::9")) },
            ],
            neighbours: vec![GuestNeighbour {
                address: ip("10.1.0.1"),
                interface: "eth0".into(),
                mac: "02:00:00:00:00:09".into(),
            }],
        };
        assert_eq!(network, expected);
        assert_eq!(minicbor::decode::<GuestNetwork>(&minicbor::to_vec(&network).unwrap()).unwrap(), expected);
    }

    #[test]
    fn a_route_that_a_guest_cannot_have_is_refused() {
        for (route, why) in [
            (r#"{"dst":"default","nexthops":[{"gateway":"10.1.0.1","dev":"eth0"}],"flags":[]}"#, "one interface"),
            (r#"{"type":"blackhole","dst":"10.4.0.0/16","flags":[]}"#, "unicast"),
            (r#"{"dst":"10.4.0.0/16","dev":"tunl0","flags":[]}"#, "tunl0"),
            (r#"{"dst":"somewhere","dev":"eth0","flags":[]}"#, "form"),
            (r#"{"dst":"10.4.0.0/16","dev":"eth0","scope":"nearby","flags":[]}"#, "scope"),
        ] {
            let refused = guest_network(shown(INTERFACES, &format!("[{route}]"), "[]", "[]")).unwrap_err();
            assert!(refused.to_string().contains(why), "{refused}");
        }
    }
}

/// These make network namespaces, which takes root.
#[cfg(all(test, target_os = "linux"))]
mod root_tests {
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use fabric_traits::kvm_internal::VmmDriver;

    use super::*;
    use crate::cloud_hypervisor::{CloudHypervisorDriver, LiveKvmVmSpec};

    fn sh(script: &str) -> String {
        let output = Command::new("sh").args(["-ec", script]).output().unwrap();
        let printed = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{script}: {printed}{}", String::from_utf8_lossy(&output.stderr));
        printed
    }

    /// A pod with the address 10.77.0.2, and the gateway that it is connected to, as network namespaces.
    struct Pod {
        name: String,
        gateway: String,
    }

    impl Pod {
        fn new(test: &str) -> Self {
            let name = format!("fabric-{test}-{}", std::process::id());
            let gateway = format!("{name}-gw");
            sh(&format!(
                "ip netns add {name}; ip netns add {gateway}
                 ip -n {name} link add eth0 mtu 1400 address 02:00:00:00:00:77 type veth peer name port netns {gateway}
                 ip -n {name} address add 10.77.0.2/24 dev eth0; ip -n {gateway} address add 10.77.0.1/24 dev port
                 ip -n {name} link set eth0 up; ip -n {gateway} link set port up
                 ip -n {name} route add default via 10.77.0.1"
            ));
            Self { name, gateway }
        }

        fn path(&self) -> PathBuf {
            Path::new("/run/netns").join(&self.name)
        }

        /// What a VM changes in the namespace: the devices with their MTUs, and what passes their frames on. The kernel updates the flags of a TAP device only some time after its program is gone.
        fn state(&self) -> String {
            let name = &self.name;
            sh(&format!(
                "ip -n {name} -o link show | cut -d' ' -f 2,4,5; ip netns exec {name} tc qdisc show"
            ))
        }
    }

    impl Drop for Pod {
        fn drop(&mut self) {
            for name in [&self.name, &self.gateway] {
                let _ = Command::new("ip").args(["netns", "delete", name]).status();
            }
        }
    }

    /// Answers the ARP requests and echo requests for 10.77.0.2 that arrive at a TAP device, as a guest does. The time to live of 77 in an answer tells it from one of the kernel.
    const GUEST: &str = r#"
import fcntl, os, struct
tap = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH", b"fbtap0", 0x1002))
print("ready", flush=True)
MAC = bytes.fromhex("020000000077")
def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return struct.pack("!H", ~total & 0xFFFF)
while True:
    frame = os.read(tap, 2000)
    source, kind, body = frame[6:12], frame[12:14], frame[14:]
    if kind == b"\x08\x06" and body[6:8] == b"\0\1" and body[24:28] == bytes([10, 77, 0, 2]):
        os.write(tap, source + MAC + kind + body[:6] + b"\0\2" + MAC + body[24:28] + body[8:18])
    elif kind == b"\x08\0" and body[9] == 1 and body[20] == 8:
        length = struct.unpack("!H", body[2:4])[0]
        header = body[:8] + bytes([77, 1, 0, 0]) + body[16:20] + body[12:16]
        header = header[:10] + checksum(header) + header[12:]
        echo = b"\0\0\0\0" + body[24:length]
        echo = echo[:2] + checksum(echo + b"\0" * (len(echo) % 2)) + echo[4:]
        os.write(tap, source + MAC + kind + header + echo)
"#;

    #[tokio::test]
    #[ignore = "takes root"]
    async fn the_traffic_of_a_namespace_reaches_the_vm_that_stands_for_it_until_it_is_released() {
        let pod = Pod::new("traffic");
        let before = pod.state();
        let dir = tempfile::tempdir().unwrap();
        let driver = CloudHypervisorDriver::open(dir.path(), "/bin/false").unwrap();
        let vm = driver.claim_warm_vm(1, 1 << 27).await.unwrap();
        assert!(!driver.has_pod_network(vm).await);
        let devices = driver.attach_pod_network(vm, &pod.path()).await.unwrap();
        assert!(driver.has_pod_network(vm).await);
        assert_eq!(devices.taps, [("fbtap0".to_owned(), "02:00:00:00:00:77".to_owned())]);
        let [interface] = devices.network.interfaces.as_slice() else { panic!("{devices:?}") };
        assert_eq!((interface.name.as_str(), interface.mtu), ("eth0", 1400));
        assert_eq!(devices.network.routes.len(), 2, "{devices:?}");
        let tap = sh(&format!("ip -n {} link show fbtap0", pod.name));
        assert!(tap.contains("mtu 1400"), "{tap}");

        let mut guest = Command::new("ip")
            .args(["netns", "exec", &pod.name, "python3", "-c", GUEST])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        guest.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
        let answered = Command::new("ip")
            .args(["netns", "exec", &pod.gateway, "ping", "-c", "1", "-W", "10", "10.77.0.2"])
            .output()
            .unwrap();
        guest.kill().unwrap();
        guest.wait().unwrap();
        let answered = String::from_utf8_lossy(&answered.stdout);
        assert!(answered.contains("ttl=77"), "{answered}");

        // A second VM cannot stand for it too, and does not disturb the first.
        let during = pod.state();
        let other = driver.claim_warm_vm(1, 1 << 27).await.unwrap();
        driver.attach_pod_network(other, &pod.path()).await.unwrap_err();
        assert_eq!(pod.state(), during);

        driver.quiesce(vm).await.unwrap();
        assert_eq!(pod.state(), before);
    }

    #[tokio::test]
    #[ignore = "takes root"]
    async fn the_vmm_runs_in_the_namespace_which_cannot_be_that_of_the_host() {
        let pod = Pod::new("vmm");
        let dir = tempfile::tempdir().unwrap();
        let (vmm, seen) = (dir.path().join("vmm"), dir.path().join("seen"));
        // In place of Cloud Hypervisor.
        fs::write(&vmm, format!("#!/bin/sh\nls /sys/class/net > {}\nip -o link show >> {0}\n", seen.display())).unwrap();
        fs::set_permissions(&vmm, fs::Permissions::from_mode(0o755)).unwrap();
        let driver = CloudHypervisorDriver::open(dir.path(), &vmm).unwrap();
        let vm = driver.claim_warm_vm(1, 1 << 27).await.unwrap();
        for (path, why) in [("/dev/null", "ip"), ("/proc/self/ns/net", "of fabricd"), ("/absent", "/absent")] {
            let refused = driver.attach_pod_network(vm, Path::new(path)).await.unwrap_err();
            assert!(refused.to_string().contains(why), "{refused}");
        }
        let devices = driver.attach_pod_network(vm, &pod.path()).await.unwrap();
        let spec = LiveKvmVmSpec {
            kernel_path: "kernel".into(),
            initrd_path: None,
            cmdline: String::new(),
            vcpus: 1,
            memory_bytes: 1 << 27,
            seccomp: true,
            enable_vsock: false,
            disks: Vec::new(),
            pmem_files: Vec::new(),
            virtiofs_sockets: Vec::new(),
            net_taps: devices.taps,
        };
        driver.boot_live_vm(vm, &spec).await.unwrap_err();
        let seen = fs::read_to_string(&seen).unwrap();
        let (listed, shown) = seen.split_once("1: ").unwrap();
        let mut listed: Vec<&str> = listed.split_whitespace().filter(|name| ["eth0", "fbtap0"].contains(name)).collect();
        listed.sort_unstable();
        assert_eq!(listed, ["eth0", "fbtap0"], "{seen}");
        assert!(shown.contains("fbtap0"), "{seen}");
        driver.quiesce(vm).await.unwrap();
    }
}