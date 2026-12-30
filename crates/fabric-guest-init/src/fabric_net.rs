//! The network interface by which this microVM reaches the others of its fabric.

/// Whether the interface `name` is that one.
///
/// # Errors
///
/// When there is no such interface.
#[cfg(target_os = "linux")]
pub(crate) fn is_fabric_nic(name: &str) -> std::io::Result<bool> {
    linux::is_fabric_nic(name)
}

/// Give the interface of the fabric the address `vip` and `mtu`, and route the fabric and the addresses `granted` of other fabrics through it. Routes to addresses that were granted before go, and so do other addresses of the interface that are routed, such as the one of the microVM that this one is a clone of.
#[cfg(not(target_os = "linux"))]
pub fn join(_vip: std::net::Ipv6Addr, _mtu: u16, _granted: &[std::net::Ipv6Addr]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the network of a fabric needs a Linux guest",
    ))
}

#[cfg(target_os = "linux")]
pub use linux::join;

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io;
    use std::net::Ipv6Addr;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    use fabric_schema::guest_rpc::{FABRIC_GATEWAY, FABRIC_NIC_PREFIX};

    use crate::network::{INTERFACES_DIR, Message, family, index_of, link_message, number, route_socket, unknown_interface};

    const ADDRESSES: &str = "/proc/net/if_inet6";
    const ROUTES: &str = "/proc/net/ipv6_route";
    /// Bits of an address that its fabric gives.
    const FABRIC_BITS: u8 = 48;
    /// Bits of the route to a single address.
    const ADDRESS_BITS: u8 = 128;
    /// Scope of a routed address in [`ADDRESSES`].
    const SCOPE_GLOBAL: &str = "00";

    pub(super) fn is_fabric_nic(name: &str) -> io::Result<bool> {
        let start = FABRIC_NIC_PREFIX.map(|byte| format!("{byte:02x}:")).concat();
        Ok(fs::read_to_string(Path::new(INTERFACES_DIR).join(name).join("address"))?.starts_with(&start))
    }

    /// Give the interface of the fabric the address `vip` and `mtu`, and route the fabric and the addresses `granted` of other fabrics through it. Routes to addresses that were granted before go, and so do other addresses of the interface that are routed, such as the one of the microVM that this one is a clone of.
    pub fn join(vip: Ipv6Addr, mtu: u16, granted: &[Ipv6Addr]) -> io::Result<()> {
        let (name, index) = interface()?;
        let socket = route_socket()?;
        link_message(index, number::IFF_UP)
            .attribute(number::IFLA_MTU, &u32::from(mtu).to_ne_bytes())
            .send(&socket, "bring up the interface of the fabric")?;
        let present = routed_addresses(&fs::read_to_string(ADDRESSES)?, index)?;
        for (kind, address) in address_changes(&present, vip) {
            change_address(&socket, kind, index, address)?;
        }
        let host_bits = 128 - u32::from(FABRIC_BITS);
        let fabric = Ipv6Addr::from(u128::from(vip) >> host_bits << host_bits);
        let granted_routes = granted.iter().map(|address| (*address, ADDRESS_BITS));
        for (destination, prefix) in std::iter::once((fabric, FABRIC_BITS)).chain(granted_routes) {
            route_message(number::RTM_NEWROUTE, number::NLM_F_CREATE | number::NLM_F_REPLACE, index, destination, prefix)
                .attribute(number::RTA_PREFSRC, &vip.octets())
                .send(&socket, format_args!("route {destination}/{prefix} to the fabric"))?;
        }
        for address in routed_through_fabric(&fs::read_to_string(ROUTES)?, &name)? {
            if !granted.contains(&address) {
                route_message(number::RTM_DELROUTE, 0, index, address, ADDRESS_BITS)
                    .send(&socket, format_args!("no longer route {address} to the fabric"))?;
            }
        }
        Ok(())
    }

    /// What leaves `vip` as the only one of the addresses `present`, in order. An address that is there is not added again: a kernel with a single IPv6 routing table takes the route by which it receives packets for the address for that of its prefix, and replaces it.
    fn address_changes(present: &[Ipv6Addr], vip: Ipv6Addr) -> Vec<(u16, Ipv6Addr)> {
        let missing = (!present.contains(&vip)).then_some((number::RTM_NEWADDR, vip));
        let others = present.iter().filter(|address| **address != vip);
        missing.into_iter().chain(others.map(|address| (number::RTM_DELADDR, *address))).collect()
    }

    /// Name and index of the interface of the fabric.
    fn interface() -> io::Result<(String, u32)> {
        for entry in fs::read_dir(INTERFACES_DIR)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if is_fabric_nic(&name)? {
                return Ok((name.to_string(), index_of(&name)?));
            }
        }
        Err(unknown_interface("for the fabric of this microVM"))
    }

    /// The routed addresses of the interface `index` in `table`, which is [`ADDRESSES`].
    fn routed_addresses(table: &str, index: u32) -> io::Result<Vec<Ipv6Addr>> {
        let mut addresses = Vec::new();
        for line in table.lines() {
            let mut fields = line.split_whitespace();
            let (Some(address), Some(interface), Some(_prefix), Some(scope)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(io::Error::other(format!("unknown line in {ADDRESSES}: {line}")));
            };
            if u32::from_str_radix(interface, 16).map_err(io::Error::other)? == index && scope == SCOPE_GLOBAL {
                addresses.push(u128::from_str_radix(address, 16).map_err(io::Error::other)?.into());
            }
        }
        Ok(addresses)
    }

    /// The single addresses that `table`, which is [`ROUTES`], sends to [`FABRIC_GATEWAY`] through the interface `name`.
    fn routed_through_fabric(table: &str, name: &str) -> io::Result<Vec<Ipv6Addr>> {
        let address = |shown: &str| u128::from_str_radix(shown, 16).map(Ipv6Addr::from).map_err(io::Error::other);
        let mut addresses = Vec::new();
        for line in table.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            // The destination, the source and the gateway, the first two with their prefixes, then the metric, two counters, the flags and the interface.
            let [destination, prefix, _, _, gateway, _, _, _, _, interface] = fields[..] else {
                return Err(io::Error::other(format!("unknown line in {ROUTES}: {line}")));
            };
            let single = u8::from_str_radix(prefix, 16).map_err(io::Error::other)? == ADDRESS_BITS;
            if interface == name && single && address(gateway)? == FABRIC_GATEWAY {
                addresses.push(address(destination)?);
            }
        }
        Ok(addresses)
    }

    fn change_address(socket: &OwnedFd, kind: u16, index: u32, address: Ipv6Addr) -> io::Result<()> {
        let mut header = vec![family(address.into()), 128, 0, 0];
        header.extend(index.to_ne_bytes());
        let flags = if kind == number::RTM_NEWADDR { number::NLM_F_CREATE } else { 0 };
        Message::new(kind, flags, &header)
            .attribute(number::IFA_LOCAL, &address.octets())
            .attribute(number::IFA_ADDRESS, &address.octets())
            // The host knows that nobody else has the address.
            .attribute(number::IFA_FLAGS, &number::IFA_F_NODAD.to_ne_bytes())
            .send(socket, format_args!("change the address {address} of the fabric"))
    }

    /// A message about the route to `destination`/`prefix` by [`FABRIC_GATEWAY`] and the interface `index`.
    fn route_message(kind: u16, flags: u16, index: u32, destination: Ipv6Addr, prefix: u8) -> Message {
        // `struct rtmsg`, whose last four bytes are flags.
        let header = [family(destination.into()), prefix, 0, 0, number::RT_TABLE_MAIN, number::RTPROT_STATIC, 0, number::RTN_UNICAST, 0, 0, 0, 0];
        Message::new(kind, flags, &header)
            .attribute(number::RTA_DST, &destination.octets())
            .attribute(number::RTA_GATEWAY, &FABRIC_GATEWAY.octets())
            .attribute(number::RTA_OIF, &index.to_ne_bytes())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_the_routed_addresses_of_the_interface_are_replaced() {
            let table = "00000000000000000000000000000001 01 80 10 80       lo\n\
                         fe80000000000000000000fffeb10102 02 40 20 80     eth0\n\
                         fd000000000000000000000000000007 02 80 00 82     eth0\n\
                         fd000000000000000000000000000008 0a 80 00 82     eth1\n";
            let addresses = |index| routed_addresses(table, index).unwrap();
            assert_eq!(addresses(2), ["fd00::7".parse::<Ipv6Addr>().unwrap()]);
            assert_eq!(addresses(10), ["fd00::8".parse::<Ipv6Addr>().unwrap()]);
            assert_eq!(addresses(1), Vec::<Ipv6Addr>::new());
            assert!(routed_addresses("short", 1).is_err());
        }

        #[test]
        fn only_the_routes_to_single_addresses_through_the_fabric_are_replaced() {
            let line = |destination: &str, prefix: u8, gateway: Ipv6Addr, interface: &str| {
                let [destination, gateway] = [destination.parse::<Ipv6Addr>().unwrap(), gateway].map(u128::from);
                format!("{destination:032x} {prefix:02x} {:032x} 00 {gateway:032x} 00000400 00000001 00000000 00000003 {interface:>8}\n", 0)
            };
            let table = [
                line("fd00:0:1::", 48, FABRIC_GATEWAY, "eth0"),
                line("fd00:0:2::7", 128, FABRIC_GATEWAY, "eth0"),
                line("fd00:0:2::8", 128, FABRIC_GATEWAY, "eth1"),
                line("fd00:0:2::9", 128, Ipv6Addr::UNSPECIFIED, "eth0"),
            ];
            let routed = routed_through_fabric(&table.concat(), "eth0").unwrap();
            assert_eq!(routed, ["fd00:0:2::7".parse::<Ipv6Addr>().unwrap()]);
            assert!(routed_through_fabric("short", "eth0").is_err());
        }

        #[test]
        fn an_address_that_is_there_is_not_added_again() {
            let [vip, old] = [7, 8].map(|host| Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, host));
            assert_eq!(address_changes(&[], vip), [(number::RTM_NEWADDR, vip)]);
            assert_eq!(address_changes(&[vip], vip), []);
            assert_eq!(address_changes(&[old], vip), [(number::RTM_NEWADDR, vip), (number::RTM_DELADDR, old)]);
            assert_eq!(address_changes(&[old, vip], vip), [(number::RTM_DELADDR, old)]);
        }
    }
}
