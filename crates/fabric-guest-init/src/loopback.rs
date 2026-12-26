//! Listeners of other microVMs at the loopback addresses of this guest, over the bridge and the BPF programs of `sockbridge`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};

use fabric_schema::guest_rpc::GuestLoopbackRoute;
use serde::Serialize;

/// Directory of an initramfs bundle that holds the guest artefacts.
pub const BUNDLED_LIB_DIR: &str = "/lib/fabric";
/// File name of the `sockbridge-ebpf` BPF object.
pub const PROGRAMS_OBJECT: &str = "sockbridge-ebpf.o";
/// File name of the `sockbridge-unix-connect` BPF object.
pub const UNIX_CONNECT_OBJECT: &str = "sockbridge-unix-connect.o";
/// Where [`LoopbackStatus`] is written.
pub const LOOPBACK_STATUS_PATH: &str = "/run/fabric/loopback.json";

/// The microVM that a loopback address of this guest leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetPeer {
    pub owner_node: String,
    pub vm_id_hex: String,
}

/// `AF_UNIX` events since the programs were attached. A socket that listens was bound before, so it is in both numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UnixEventCounts {
    pub binds: u64,
    pub listens: u64,
    pub releases: u64,
}

/// What the loopback bridge of this guest does, as [`LOOPBACK_STATUS_PATH`] shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoopbackStatus {
    /// How the kernel refuses a conflicting bind of a workload. `None` when the programs are not attached, and then only the listeners of the bridge refuse it.
    pub enforcement: Option<String>,
    /// Whether a connection to an `AF_UNIX` name can be redirected, which needs Linux 6.7.
    pub unix_connect_attached: bool,
    /// Why the programs are not attached.
    pub dataplane_error: Option<String>,
    /// Loopback addresses that lead to another microVM.
    pub routes: Vec<SocketAddr>,
    /// Routes that could not be set up at the last attempt. Each is tried again.
    pub route_errors: Vec<String>,
    /// Why the last question for the routes failed.
    pub sync_error: Option<String>,
    /// Connections that were closed because their microVM could not be reached.
    pub failed_dials: u64,
    pub established_socks: i64,
    pub unix_events: UnixEventCounts,
    /// Why the events or counters could not be read at the last attempt.
    pub telemetry_error: Option<String>,
}

/// Whether listeners on `port` stay in their own guest: SSH, DNS, OTLP and the egress gateway, which every guest has for itself.
fn stays_local(port: u16) -> bool {
    matches!(port, 0 | 22 | 53 | crate::egress::EGRESS_PORT) || crate::otlp::OTLP_PORTS.contains(&port)
}

/// The listeners of this guest that others may reach: those in `listening` that the bridge does not hold for another microVM at `routes`.
pub fn advertised_ports(listening: &BTreeSet<u16>, routes: &[SocketAddr]) -> Vec<u16> {
    listening
        .iter()
        .copied()
        .filter(|&port| !stays_local(port) && routes.iter().all(|route| route.port() != port))
        .collect()
}

/// The loopback address of each listener of another microVM.
pub fn wanted_routes(routes: Vec<GuestLoopbackRoute>) -> BTreeMap<SocketAddr, FleetPeer> {
    routes
        .into_iter()
        .filter(|route| !stays_local(route.port))
        .map(|route| {
            (
                SocketAddr::from((Ipv4Addr::LOCALHOST, route.port)),
                FleetPeer {
                    owner_node: route.owner_node,
                    vm_id_hex: route.vm_id_hex,
                },
            )
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub use linux::{DataplaneError, attach_dataplane, spawn_loopback_mesh_thread};

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp, HOST_FLEET_VSOCK_PORT};
    use sockbridge::{
        BpfLoaderError, BpfObjects, LoopbackBridge, PeerDialer, PeerStream, SockbridgeBpf,
        UnixBpfEvent,
    };
    use thiserror::Error;
    use vsock::VsockStream;

    use super::{
        FleetPeer, LOOPBACK_STATUS_PATH, LoopbackStatus, PROGRAMS_OBJECT, UNIX_CONNECT_OBJECT,
        UnixEventCounts, advertised_ports, wanted_routes,
    };
    use crate::agent::{read_frame, write_frame};
    use crate::seams::{FABRIC_LIB_DIR, parse_proc_net_listen_ports, send_fleet_rpc};

    /// The cgroup that PID 1 sits in. Workloads run in cgroups below it.
    const ROOT_CGROUP: &str = "/sys/fs/cgroup";
    /// Time between two questions for the routes.
    const SYNC_INTERVAL: Duration = Duration::from_millis(400);

    /// Why the BPF programs of the bridge are not attached.
    #[derive(Debug, Error)]
    pub enum DataplaneError {
        #[error("reading {}: {source}", path.display())]
        Object { path: PathBuf, source: io::Error },
        #[error(transparent)]
        Attach(#[from] BpfLoaderError),
    }

    /// Attaches the programs of both BPF objects in `dir` to `cgroup`. A kernel without the BPF LSM, or older than Linux 6.7, gets the programs that it supports.
    ///
    /// # Errors
    ///
    /// When either object cannot be read, or a program that the kernel supports does not attach.
    pub fn attach_dataplane(dir: &Path, cgroup: &Path) -> Result<SockbridgeBpf, DataplaneError> {
        let read = |name| {
            let path = dir.join(name);
            fs::read(&path).map_err(|source| DataplaneError::Object { path, source })
        };
        let (programs, unix_connect) = (read(PROGRAMS_OBJECT)?, read(UNIX_CONNECT_OBJECT)?);
        let objects = BpfObjects {
            programs: &programs,
            unix_connect: &unix_connect,
        };
        Ok(SockbridgeBpf::load_and_attach_with_fallback(
            objects, cgroup,
        )?)
    }

    struct FleetStream(VsockStream);

    impl Read for FleetStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for FleetStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl PeerStream for FleetStream {
        fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }

        fn shutdown_write(&self) -> io::Result<()> {
            self.0.shutdown(Shutdown::Write)
        }
    }

    /// Reaches a listener in another microVM through the `fabricd` of the host.
    struct FleetDialer;

    impl PeerDialer for FleetDialer {
        type Peer = FleetPeer;
        type Stream = FleetStream;

        fn dial(&self, peer: &FleetPeer, addr: SocketAddr) -> io::Result<FleetStream> {
            let mut stream =
                VsockStream::connect_with_cid_port(vsock::VMADDR_CID_HOST, HOST_FLEET_VSOCK_PORT)?;
            let request = GuestFleetReq::FleetTcpConnect {
                peer: peer.owner_node.clone(),
                vm_id: Some(peer.vm_id_hex.clone()),
                addr: addr.to_string(),
            };
            write_frame(&mut stream, &request)?;
            match read_frame(&mut stream)? {
                GuestFleetResp::StreamReady => Ok(FleetStream(stream)),
                other => Err(io::Error::other(format!("fabricd answered {other:?}"))),
            }
        }
    }

    impl UnixEventCounts {
        pub(super) fn add(&mut self, event: &UnixBpfEvent) {
            match event {
                UnixBpfEvent::Bound { .. } => self.binds += 1,
                UnixBpfEvent::Listening { .. } => self.listens += 1,
                UnixBpfEvent::Released { .. } => self.releases += 1,
            }
        }
    }

    fn listening_ports() -> io::Result<std::collections::BTreeSet<u16>> {
        let mut ports = parse_proc_net_listen_ports(&fs::read_to_string("/proc/net/tcp")?);
        // Absent in a kernel without IPv6.
        if Path::new("/proc/net/tcp6").exists() {
            ports.extend(parse_proc_net_listen_ports(&fs::read_to_string("/proc/net/tcp6")?));
        }
        Ok(ports)
    }

    fn sync_routes(
        bridge: &mut LoopbackBridge<FleetDialer>,
        status: &mut LoopbackStatus,
    ) -> io::Result<()> {
        let local_ports = advertised_ports(&listening_ports()?, &bridge.status().routes);
        let routes = match send_fleet_rpc(&GuestFleetReq::LoopbackSync { local_ports }, None)? {
            GuestFleetResp::LoopbackRoutes(routes) => routes,
            other => return Err(io::Error::other(format!("fabricd answered {other:?}"))),
        };
        status.route_errors = bridge
            .set_routes(wanted_routes(routes))
            .iter()
            .map(ToString::to_string)
            .collect();
        Ok(())
    }

    fn read_telemetry(
        bpf: &mut SockbridgeBpf,
        status: &mut LoopbackStatus,
    ) -> Result<(), BpfLoaderError> {
        for event in bpf.drain_unix_events()? {
            status.unix_events.add(&event);
        }
        status.established_socks = bpf.established_sock_count()?;
        Ok(())
    }

    fn write_status(status: &LoopbackStatus) -> io::Result<()> {
        let mut json = serde_json::to_vec_pretty(status)?;
        json.push(b'\n');
        fs::write(LOOPBACK_STATUS_PATH, json)
    }

    /// Starts the thread that advertises the listeners of this guest and puts those of other microVMs at its loopback addresses.
    ///
    /// Without the BPF programs the bridge still refuses a conflicting bind in its own network namespace. The console and the status say why they are missing.
    pub fn spawn_loopback_mesh_thread() {
        std::thread::spawn(|| {
            let cgroup = Path::new(ROOT_CGROUP);
            let mut status = LoopbackStatus::default();
            let mut bridge = match attach_dataplane(Path::new(FABRIC_LIB_DIR), cgroup) {
                Ok(bpf) => {
                    status.unix_connect_attached = bpf.unix_connect_attached();
                    println!(
                        "FABRIC_SEAM_EBPF_READY mode={:?} unix_connect={}",
                        bpf.enforcement_mode(),
                        status.unix_connect_attached
                    );
                    LoopbackBridge::with_dataplane(FleetDialer, bpf, cgroup.to_path_buf())
                }
                Err(error) => {
                    eprintln!("loopback bridge without BPF programs: {error}");
                    status.dataplane_error = Some(error.to_string());
                    LoopbackBridge::new(FleetDialer)
                }
            };
            let mut unwritten = None;
            loop {
                status.sync_error = sync_routes(&mut bridge, &mut status)
                    .err()
                    .map(|error| error.to_string());
                let bridged = bridge.status();
                status.enforcement = bridged.enforcement.map(|mode| format!("{mode:?}"));
                status.routes = bridged.routes;
                status.failed_dials = bridged.failed_dials;
                if let Some(bpf) = bridge.dataplane() {
                    status.telemetry_error = read_telemetry(bpf, &mut status)
                        .err()
                        .map(|error| error.to_string());
                }
                // Said once for each cause, because the loop runs for as long as the guest.
                let failure = write_status(&status).err().map(|error| error.to_string());
                if failure != unwritten {
                    if let Some(error) = &failure {
                        eprintln!("writing {LOOPBACK_STATUS_PATH}: {error}");
                    }
                    unwritten = failure;
                }
                std::thread::sleep(SYNC_INTERVAL);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(port: u16) -> GuestLoopbackRoute {
        GuestLoopbackRoute {
            port,
            owner_node: "node-b".into(),
            vm_id_hex: format!("{port:x}"),
        }
    }

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    #[test]
    fn services_of_every_guest_are_neither_advertised_nor_routed() {
        let listening = BTreeSet::from([22, 53, 4317, 4318, crate::egress::EGRESS_PORT, 8080]);
        assert_eq!(advertised_ports(&listening, &[]), [8080]);
        let routes = wanted_routes([22, 53, 4317, 4318, crate::egress::EGRESS_PORT, 8080].map(route).into());
        assert!(routes.keys().eq(&[at(8080)]));
        let peer = &routes[&at(8080)];
        assert_eq!((&*peer.owner_node, &*peer.vm_id_hex), ("node-b", "1f90"));
    }

    #[test]
    fn a_port_that_is_bridged_from_another_microvm_is_not_advertised_as_local() {
        let listening = BTreeSet::from([8080, 9090]);
        assert_eq!(advertised_ports(&listening, &[at(9090)]), [8080]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn each_kind_of_unix_event_has_its_own_count() {
        use sockbridge::{UnixBpfEvent, UnixSocketKind};

        let mut counts = UnixEventCounts::default();
        let bound = UnixBpfEvent::Bound {
            sock: 1,
            kind: UnixSocketKind::Stream,
            sun_path: b"/run/app.sock".to_vec(),
        };
        for event in [
            bound.clone(),
            bound.clone(),
            bound,
            UnixBpfEvent::Listening { sock: 1 },
            UnixBpfEvent::Listening { sock: 2 },
            UnixBpfEvent::Released { sock: 1 },
        ] {
            counts.add(&event);
        }
        assert_eq!((counts.binds, counts.listens, counts.releases), (3, 2, 1));
    }

    /// A bundle that lacks either object must say which, because with one of them the guest would look protected and miss half of the programs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_object_is_named() {
        use std::path::Path;

        let dir = tempfile::tempdir().unwrap();
        for missing in [PROGRAMS_OBJECT, UNIX_CONNECT_OBJECT] {
            for present in [PROGRAMS_OBJECT, UNIX_CONNECT_OBJECT] {
                std::fs::write(dir.path().join(present), b"object").unwrap();
            }
            std::fs::remove_file(dir.path().join(missing)).unwrap();
            let attached = attach_dataplane(dir.path(), Path::new("/sys/fs/cgroup"));
            let Err(DataplaneError::Object { path, .. }) = attached else {
                panic!("{missing} is not there, so nothing may be attached");
            };
            assert_eq!(path, dir.path().join(missing));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_object_that_is_not_one_is_refused() {
        use std::path::Path;

        let dir = tempfile::tempdir().unwrap();
        for name in [PROGRAMS_OBJECT, UNIX_CONNECT_OBJECT] {
            std::fs::write(dir.path().join(name), b"not an ELF object").unwrap();
        }
        let attached = attach_dataplane(dir.path(), Path::new("/sys/fs/cgroup"));
        assert!(matches!(attached, Err(DataplaneError::Attach(_))));
    }
}
