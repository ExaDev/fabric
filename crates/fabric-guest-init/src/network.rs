//! The interfaces, addresses and routes of a guest that stands for a network namespace of its host.
//!
//! An initramfs for containers has no `ip` command, so this speaks to the kernel itself, over a netlink socket.

use std::fmt::Display;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::path::Path;

use fabric_schema::guest_rpc::{GuestInterface, GuestNetwork, GuestRoute, NewHardwareAddress};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

/// Where the kernel lists the interfaces.
pub(crate) const INTERFACES_DIR: &str = "/sys/class/net";

/// Numbers of `linux/netlink.h`, `linux/rtnetlink.h`, `linux/if_link.h`, `linux/if_addr.h` and `linux/neighbour.h`.
pub(crate) mod number {
    pub const NLMSG_ERROR: u16 = 2;
    pub const NLM_F_REQUEST: u16 = 0x1;
    pub const NLM_F_ACK: u16 = 0x4;
    pub const NLM_F_REPLACE: u16 = 0x100;
    pub const NLM_F_EXCL: u16 = 0x200;
    pub const NLM_F_CREATE: u16 = 0x400;

    pub const RTM_NEWLINK: u16 = 16;
    pub const RTM_NEWADDR: u16 = 20;
    pub const RTM_DELADDR: u16 = 21;
    pub const RTM_NEWROUTE: u16 = 24;
    pub const RTM_DELROUTE: u16 = 25;
    pub const RTM_NEWNEIGH: u16 = 28;

    pub const IFF_UP: u32 = 1;
    pub const IFLA_ADDRESS: u16 = 1;
    pub const IFLA_IFNAME: u16 = 3;
    pub const IFLA_MTU: u16 = 4;

    pub const IFA_ADDRESS: u16 = 1;
    pub const IFA_LOCAL: u16 = 2;
    pub const IFA_FLAGS: u16 = 8;
    pub const IFA_F_NODAD: u32 = 0x02;
    pub const IFA_F_NOPREFIXROUTE: u32 = 0x200;

    pub const RT_TABLE_MAIN: u8 = 254;
    pub const RTPROT_STATIC: u8 = 4;
    pub const RTN_UNICAST: u8 = 1;
    pub const RTNH_F_ONLINK: u32 = 4;
    pub const RTA_DST: u16 = 1;
    pub const RTA_OIF: u16 = 4;
    pub const RTA_GATEWAY: u16 = 5;
    pub const RTA_PRIORITY: u16 = 6;
    pub const RTA_PREFSRC: u16 = 7;
    pub const RTA_METRICS: u16 = 8;
    pub const RTA_VIA: u16 = 18;
    pub const RTAX_MTU: u16 = 2;

    pub const NDA_DST: u16 = 1;
    pub const NDA_LLADDR: u16 = 2;
    pub const NUD_PERMANENT: u16 = 0x80;
}

/// Bring up the loopback interface, which the kernel gives its addresses then.
pub fn bring_up_loopback() -> io::Result<()> {
    set_up(&route_socket()?, "lo", index_of("lo")?)
}

/// Give this guest the interfaces, addresses, routes and neighbours of `network`. Its virtio-net devices are found by their hardware addresses. Nothing else may have configured them, and after an error only a part of it is there.
pub fn configure(network: &GuestNetwork) -> io::Result<()> {
    let socket = route_socket()?;
    let mut found: Vec<(&GuestInterface, u32)> = Vec::new();
    for interface in &network.interfaces {
        found.push((interface, index_with_mac(&interface.mac)?));
    }
    // The name of one can be the one that the kernel gave to another.
    for (position, (interface, index)) in found.iter().enumerate() {
        link_message(*index, 0)
            .text(number::IFLA_IFNAME, &format!("fabric-net{position}"))
            .send(&socket, format_args!("rename {}", interface.name))?;
    }
    for (interface, index) in &found {
        link_message(*index, 0)
            .text(number::IFLA_IFNAME, &interface.name)
            .attribute(number::IFLA_MTU, &interface.mtu.to_ne_bytes())
            .send(&socket, format_args!("set the name and the MTU of {}", interface.name))?;
        set_up(&socket, &interface.name, *index)?;
        for address in &interface.addresses {
            let mut header = vec![family(address.local), address.prefix, 0, 0];
            header.extend(index.to_ne_bytes());
            // The routes of the namespace have what the addresses lead to, unless its owner took that away. Nothing else on the network of the pod has its addresses.
            let flags = number::IFA_F_NOPREFIXROUTE | number::IFA_F_NODAD;
            Message::new(number::RTM_NEWADDR, number::NLM_F_CREATE | number::NLM_F_EXCL, &header)
                .attribute(number::IFA_LOCAL, &octets(address.local))
                .attribute(number::IFA_ADDRESS, &octets(address.peer.unwrap_or(address.local)))
                .attribute(number::IFA_FLAGS, &flags.to_ne_bytes())
                .send(&socket, format_args!("give {} the address {}", interface.name, address.local))?;
        }
    }
    let index_named = |name: &str| {
        let named = found.iter().find(|(interface, _)| interface.name == name);
        named.map(|(_, index)| *index).ok_or_else(|| unknown_interface(name))
    };
    // The kernel takes a gateway only once there is a route to it.
    let (through, direct): (Vec<&GuestRoute>, Vec<_>) =
        network.routes.iter().partition(|route| route.gateway.is_some());
    for route in direct.into_iter().chain(through) {
        route_message(route, index_named(&route.interface)?)
            .send(&socket, format_args!("add the route to {}/{}", route.destination, route.prefix))?;
    }
    for neighbour in &network.neighbours {
        let mut header = vec![family(neighbour.address), 0, 0, 0];
        header.extend(index_named(&neighbour.interface)?.to_ne_bytes());
        header.extend(number::NUD_PERMANENT.to_ne_bytes());
        header.extend([0, 0]);
        Message::new(number::RTM_NEWNEIGH, number::NLM_F_CREATE | number::NLM_F_REPLACE, &header)
            .attribute(number::NDA_DST, &octets(neighbour.address))
            .attribute(number::NDA_LLADDR, &mac_octets(&neighbour.mac)?)
            .send(&socket, format_args!("add the neighbour {}", neighbour.address))?;
    }
    Ok(())
}

/// Give each interface that `changes` names its new hardware address, and take its IP addresses away. The kernel also forgets whom it knew there.
///
/// # Errors
///
/// An interface is not there or the kernel refuses. Those before it have their new address then.
pub fn change_hardware_addresses(changes: &[NewHardwareAddress]) -> io::Result<()> {
    let socket = route_socket()?;
    // All are looked up first, since one can get the address that another had.
    let found: Vec<u32> = changes.iter().map(|change| index_with_mac(&change.from)).collect::<io::Result<_>>()?;
    for (change, index) in changes.iter().zip(found) {
        // The kernel lets go of the IPv6 addresses of an interface that goes down.
        link_state(index, number::IFF_UP, 0).send(&socket, format_args!("take down {}", change.from))?;
        remove_ipv4_addresses(&socket, index)?;
        link_message(index, number::IFF_UP)
            .attribute(number::IFLA_ADDRESS, &mac_octets(&change.to)?)
            .send(&socket, format_args!("change the hardware address {} to {}", change.from, change.to))?;
    }
    Ok(())
}

fn remove_ipv4_addresses(socket: &OwnedFd, interface: u32) -> io::Result<()> {
    let mut header = vec![family(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0, 0, 0];
    header.extend(interface.to_ne_bytes());
    loop {
        // Without an address in it, this is about the first one that the interface has.
        match Message::new(number::RTM_DELADDR, 0, &header).send(socket, "remove an address") {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

fn route_message(route: &GuestRoute, interface: u32) -> Message {
    let flags = if route.on_link { number::RTNH_F_ONLINK } else { 0 };
    let mut header = vec![
        family(route.destination),
        route.prefix,
        0,
        0,
        number::RT_TABLE_MAIN,
        number::RTPROT_STATIC,
        route.scope,
        number::RTN_UNICAST,
    ];
    header.extend(flags.to_ne_bytes());
    let mut message = Message::new(number::RTM_NEWROUTE, number::NLM_F_CREATE | number::NLM_F_EXCL, &header)
        .attribute(number::RTA_OIF, &interface.to_ne_bytes());
    if route.prefix > 0 {
        message = message.attribute(number::RTA_DST, &octets(route.destination));
    }
    match route.gateway {
        Some(gateway) if gateway.is_ipv4() == route.destination.is_ipv4() => {
            message = message.attribute(number::RTA_GATEWAY, &octets(gateway));
        }
        Some(gateway) => {
            let mut via = u16::from(family(gateway)).to_ne_bytes().to_vec();
            via.extend(octets(gateway));
            message = message.attribute(number::RTA_VIA, &via);
        }
        None => {}
    }
    if let Some(source) = route.source {
        message = message.attribute(number::RTA_PREFSRC, &octets(source));
    }
    if let Some(metric) = route.metric {
        message = message.attribute(number::RTA_PRIORITY, &metric.to_ne_bytes());
    }
    if let Some(mtu) = route.mtu {
        message = message.attribute(number::RTA_METRICS, &encoded_attribute(number::RTAX_MTU, &mtu.to_ne_bytes()));
    }
    message
}

/// A message about the interface `index` that brings it up if `up` is [`number::IFF_UP`], and leaves that as it is for 0.
pub(crate) fn link_message(index: u32, up: u32) -> Message {
    link_state(index, up, up)
}

/// A message about the interface `index` that gives those of its flags that are in `changed` their values in `flags`.
fn link_state(index: u32, changed: u32, flags: u32) -> Message {
    let mut header = vec![0; 4];
    header.extend(index.to_ne_bytes());
    header.extend(flags.to_ne_bytes());
    header.extend(changed.to_ne_bytes());
    Message::new(number::RTM_NEWLINK, 0, &header)
}

fn set_up(socket: &OwnedFd, name: &str, index: u32) -> io::Result<()> {
    link_message(index, number::IFF_UP).send(socket, format_args!("bring up {name}"))
}

pub(crate) fn route_socket() -> io::Result<OwnedFd> {
    // No protocol is that of routes, `NETLINK_ROUTE`.
    Ok(rustix::net::socket_with(AddressFamily::NETLINK, SocketType::RAW, SocketFlags::CLOEXEC, None)?)
}

pub(crate) fn unknown_interface(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("there is no interface {name}"))
}

pub(crate) fn index_of(name: &str) -> io::Result<u32> {
    let shown = std::fs::read_to_string(Path::new(INTERFACES_DIR).join(name).join("ifindex"))?;
    shown.trim().parse().map_err(io::Error::other)
}

fn index_with_mac(mac: &str) -> io::Result<u32> {
    for entry in std::fs::read_dir(INTERFACES_DIR)? {
        let entry = entry?;
        let has_it = std::fs::read_to_string(entry.path().join("address"))
            .is_ok_and(|address| address.trim().eq_ignore_ascii_case(mac));
        if has_it {
            return index_of(&entry.file_name().to_string_lossy());
        }
    }
    Err(unknown_interface(&format!("with the hardware address {mac}")))
}

/// The number of the address family of `address`, which fits in a byte.
pub(crate) fn family(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 2,
        IpAddr::V6(_) => 10,
    }
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn mac_octets(mac: &str) -> io::Result<Vec<u8>> {
    let octets: Result<Vec<u8>, _> = mac.split(':').map(|octet| u8::from_str_radix(octet, 16)).collect();
    octets.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("hardware address {mac}: {e}")))
}

/// Netlink aligns whatever follows to four bytes.
fn pad(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

fn encoded_attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    const HEADER: usize = 4;
    // The kernel refuses a message that is shorter than an attribute of it says.
    let length = u16::try_from(HEADER + value.len()).unwrap_or(u16::MAX);
    let mut bytes = length.to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    pad(&mut bytes);
    bytes
}

/// A request to the kernel.
pub(crate) struct Message {
    kind: u16,
    flags: u16,
    body: Vec<u8>,
}

impl Message {
    /// Length of the header of a netlink message.
    pub(crate) const HEADER: usize = 16;

    pub(crate) fn new(kind: u16, flags: u16, header: &[u8]) -> Self {
        let mut body = header.to_vec();
        pad(&mut body);
        Self { kind, flags: flags | number::NLM_F_REQUEST | number::NLM_F_ACK, body }
    }

    pub(crate) fn attribute(mut self, kind: u16, value: &[u8]) -> Self {
        self.body.extend(encoded_attribute(kind, value));
        self
    }

    fn text(self, kind: u16, value: &str) -> Self {
        self.attribute(kind, &[value.as_bytes(), &[0]].concat())
    }

    /// Send it without waiting for the answer. Returns how many bytes it has.
    pub(crate) fn ask(self, socket: &OwnedFd) -> io::Result<usize> {
        let length = u32::try_from(Self::HEADER + self.body.len()).map_err(io::Error::other)?;
        let mut bytes = length.to_ne_bytes().to_vec();
        bytes.extend(self.kind.to_ne_bytes());
        bytes.extend(self.flags.to_ne_bytes());
        // The sequence number and the sender. There is only one request at a time, and the kernel fills in the sender.
        bytes.extend([0; 8]);
        bytes.extend(self.body);
        Ok(rustix::net::send(socket, &bytes, SendFlags::empty())?)
    }

    /// Send it and wait until the kernel has done what `what` names.
    pub(crate) fn send(self, socket: &OwnedFd, what: impl Display) -> io::Result<()> {
        let failed = |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
        let sent = self.ask(socket).map_err(failed)?;
        // The answer to a failed request has that request in it.
        let mut answer = vec![0; sent + 1024];
        let (received, _) =
            rustix::net::recv(socket, &mut answer[..], RecvFlags::empty()).map_err(|e| failed(e.into()))?;
        let unexpected = || failed(io::Error::new(io::ErrorKind::InvalidData, "an unknown answer of the kernel"));
        let answer = answer.get(..received).ok_or_else(unexpected)?;
        if answer.get(4..6).is_none_or(|kind| kind != number::NLMSG_ERROR.to_ne_bytes()) {
            return Err(unexpected());
        }
        let code = answer.get(Self::HEADER..).and_then(|error| error.first_chunk()).ok_or_else(unexpected)?;
        let code = i32::from_ne_bytes(*code);
        if code == 0 { Ok(()) } else { Err(failed(io::Error::from_raw_os_error(-code))) }
    }
}
