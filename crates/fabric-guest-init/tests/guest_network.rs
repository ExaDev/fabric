#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
//! The guest agent takes over the network of a namespace of the host. The devices are in a network namespace, which takes root; run this with `sudo` as the test runner. `veth` devices stand in for the virtio-net ones, which only a VM has.

use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::process::Command;

use fabric_guest_init::agent::{read_frame, serve_guest_agent_stream, write_frame};
use fabric_guest_init::network::{bring_up_loopback, change_hardware_addresses};
use fabric_schema::guest_rpc::{
    GuestAddress, GuestAgentReq, GuestAgentResp, GuestInterface, GuestNeighbour, GuestNetwork, GuestRoute,
    NewHardwareAddress,
};

/// Set for the run of the test inside namespaces of its own.
const IN_NAMESPACE: &str = "FABRIC_TEST_IN_NAMESPACE";

fn sh(script: &str) -> String {
    let output = Command::new("sh").args(["-ec", script]).output().unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{script}: {printed}{}", String::from_utf8_lossy(&output.stderr));
    printed
}

fn configure(network: GuestNetwork) -> GuestAgentResp {
    let (mut client, server) = UnixStream::pair().unwrap();
    std::thread::spawn(move || serve_guest_agent_stream(server, false, "test", None));
    write_frame(&mut client, &GuestAgentReq::ConfigureNetwork { network }).unwrap();
    read_frame(&mut client).unwrap()
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

fn interface(name: &str, mac: &str, mtu: u32, addresses: Vec<GuestAddress>) -> GuestInterface {
    GuestInterface { name: name.into(), mac: mac.into(), mtu, addresses }
}

fn address(local: &str, peer: Option<&str>, prefix: u8) -> GuestAddress {
    GuestAddress { local: ip(local), peer: peer.map(ip), prefix }
}

fn route(destination: &str, prefix: u8, gateway: Option<&str>, interface: &str) -> GuestRoute {
    GuestRoute {
        destination: ip(destination),
        prefix,
        gateway: gateway.map(ip),
        interface: interface.into(),
        source: None,
        metric: None,
        scope: 0,
        on_link: false,
        mtu: None,
    }
}

/// Run the test `name` again in namespaces of its own, unless this is that run already. Returns whether it is.
fn in_namespaces(name: &str) -> bool {
    if std::env::var_os(IN_NAMESPACE).is_some() {
        sh("mount -t sysfs sysfs /sys");
        return true;
    }
    let again = Command::new("unshare")
        .args(["--net", "--mount", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--ignored", "--nocapture", name])
        .env(IN_NAMESPACE, "1")
        .status()
        .unwrap();
    assert!(again.success());
    false
}

#[test]
#[ignore = "takes root"]
fn a_clone_changes_its_hardware_addresses() {
    if !in_namespaces("a_clone_changes_its_hardware_addresses") {
        return;
    }
    sh("ip link add eth0 address 02:00:00:00:00:01 type veth peer name far0
        ip link add eth1 address 02:00:00:00:00:02 type veth peer name far1
        ip link set far0 up; ip link set far1 up; ip link set eth0 up; ip link set eth1 up
        ip address add fd00::5/64 dev eth0 nodad
        ip address add 192.0.2.5/24 dev eth0; ip address add 198.51.100.5/24 dev eth0");
    let change = |from: &str, to: &str| NewHardwareAddress { from: from.into(), to: to.into() };

    // One takes the address that the other had.
    let swapped = [change("02:00:00:00:00:01", "02:00:00:00:00:02"), change("02:00:00:00:00:02", "02:00:00:00:00:03")];
    change_hardware_addresses(&swapped).unwrap();
    for (name, mac) in [("eth0", "02:00:00:00:00:02"), ("eth1", "02:00:00:00:00:03")] {
        let link = sh(&format!("ip -o link show dev {name}"));
        assert!(link.contains(mac) && link.contains("UP"), "{link}");
    }
    assert_eq!(sh("ip -o address show dev eth0 scope global"), "");

    let refused = change_hardware_addresses(&[change("02:00:00:00:00:09", "02:00:00:00:00:0a")]).unwrap_err().to_string();
    assert!(refused.contains("02:00:00:00:00:09"), "{refused}");
}

#[test]
#[ignore = "takes root"]
fn a_guest_takes_over_the_network_it_is_given() {
    if !in_namespaces("a_guest_takes_over_the_network_it_is_given") {
        return;
    }

    bring_up_loopback().unwrap();
    let loopback = sh("ip -o address show dev lo");
    assert!(loopback.contains("127.0.0.1/8") && loopback.contains("::1/128"), "{loopback}");

    // The kernel gave each the name that the other has in the pod.
    sh("ip link add eth0 address 02:00:00:00:00:02 type veth peer name far0
        ip link add eth1 address 02:00:00:00:00:01 type veth peer name far1
        ip link set far0 up; ip link set far1 up");
    let first = vec![
        address("10.1.0.2", None, 24),
        address("10.2.0.2", Some("10.2.0.1"), 32),
        address("fd00::2", None, 64),
    ];
    let network = GuestNetwork {
        interfaces: vec![
            interface("eth0", "02:00:00:00:00:01", 1450, first),
            interface("eth1", "02:00:00:00:00:02", 1500, vec![address("10.3.0.2", None, 24)]),
        ],
        // Those through a gateway come before those that lead to it.
        routes: vec![
            GuestRoute { mtu: Some(1400), ..route("0.0.0.0", 0, Some("10.1.0.1"), "eth0") },
            GuestRoute { scope: 253, source: Some(ip("10.1.0.2")), ..route("10.1.0.0", 24, None, "eth0") },
            GuestRoute { metric: Some(7), on_link: true, ..route("10.4.0.0", 16, Some("192.0.2.1"), "eth1") },
            route("10.5.0.7", 32, Some("fd00::1"), "eth0"),
            GuestRoute { metric: Some(1024), ..route("::", 0, Some("fd00::1"), "eth0") },
            GuestRoute { metric: Some(256), ..route("fd00::", 64, None, "eth0") },
        ],
        neighbours: vec![GuestNeighbour {
            address: ip("10.1.0.1"),
            interface: "eth0".into(),
            mac: "02:00:00:00:00:09".into(),
        }],
    };
    assert_eq!(configure(network.clone()), GuestAgentResp::Ack);

    let words = |script: &str| -> Vec<String> {
        sh(script).lines().map(|line| line.split_whitespace().collect::<Vec<_>>().join(" ")).collect()
    };
    for (name, mac, mtu) in [("eth0", "02:00:00:00:00:01", "1450"), ("eth1", "02:00:00:00:00:02", "1500")] {
        let link = sh(&format!("ip -o link show dev {name}"));
        assert!(link.contains(mac) && link.contains(&format!("mtu {mtu}")) && link.contains("UP"), "{link}");
    }
    let addresses = words("ip -o address show scope global | cut -d' ' -f 2-");
    let has = |shown: &[String], wanted: &str| {
        assert!(shown.iter().any(|line| line.contains(wanted)), "{wanted} is not in {shown:#?}");
    };
    for wanted in ["eth0 inet 10.1.0.2/24", "eth0 inet 10.2.0.2 peer 10.2.0.1/32", "eth0 inet6 fd00::2/64", "eth1 inet 10.3.0.2/24"] {
        has(&addresses, wanted);
    }
    // The namespace had no route to 10.3.0.0/24 or 10.2.0.1, so neither has the guest.
    let routes = words("ip -4 route show");
    assert_eq!(routes.len(), 4, "{routes:#?}");
    for wanted in [
        "default via 10.1.0.1 dev eth0 proto static mtu 1400",
        "10.1.0.0/24 dev eth0 proto static scope link src 10.1.0.2",
        "10.4.0.0/16 via 192.0.2.1 dev eth1 proto static metric 7 onlink",
        "10.5.0.7 via inet6 fd00::1 dev eth0 proto static",
    ] {
        has(&routes, wanted);
    }
    let routes = words("ip -6 route show | grep -v ^fe80::");
    assert_eq!(routes.len(), 2, "{routes:#?}");
    for wanted in ["default via fd00::1 dev eth0 proto static metric 1024", "fd00::/64 dev eth0 proto static metric 256"] {
        has(&routes, wanted);
    }
    has(&words("ip neighbour show"), "10.1.0.1 dev eth0 lladdr 02:00:00:00:00:09 PERMANENT");

    // What is not there is named, and so is what the kernel refuses.
    let refusal = |network| match configure(network) {
        GuestAgentResp::Error { message } => message,
        other => panic!("not refused: {other:?}"),
    };
    let absent = GuestNetwork { interfaces: vec![interface("eth2", "02:00:00:00:00:03", 1500, Vec::new())], ..Default::default() };
    let refused = refusal(absent);
    assert!(refused.contains("02:00:00:00:00:03"), "{refused}");
    let unreachable = GuestNetwork {
        interfaces: vec![interface("eth0", "02:00:00:00:00:01", 1450, Vec::new())],
        routes: vec![route("10.6.0.0", 16, Some("198.51.100.1"), "eth0")],
        neighbours: Vec::new(),
    };
    let refused = refusal(unreachable);
    assert!(refused.contains("10.6.0.0/16") && refused.contains("unreachable"), "{refused}");
}
