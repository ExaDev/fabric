#![cfg(unix)]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate M12 (B6): Cross-OS `bind`/`-EADDRINUSE` matrix (`sockbridge`), depth-1 `remexec`
//! `pipefs` cut-through from Mac VM (`Host A`) to Linux server (`Host B -> Host C`), and
//! heterogeneous `CUDA`/`ROCm` + `Metal`/`MLX` accelerator pooling (`devlease` + `fabric-sched`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use devlease::sysfs_udev::DisplayMode;
use devlease::{
    AppleAcceleratorRuntime, AppleBackendKind, ApplePreemptGate, ApplePreemptSnapshot,
    AppleThermalState, CasDirectFdHeader, DevleaseEngine, IoctlAction, LocalNodeBoundHandler,
    PciDeviceInfo, RegisteredDeviceSpec, SeccompIoctlPolicy, build_cuda_descriptor,
    build_rocm_descriptor, build_vfio_descriptor, build_virtio_gpu_descriptor,
    recv_cas_direct_fds, send_cas_direct_fds,
};
use ed25519_dalek::SigningKey;
use fabric_node::daemon::{DaemonConfig, FabricDaemon};
use fabric_sched::{
    FabricScheduler, HostCapacityProfile, StoragePoolHeadroom, StorageUse, SynchronicityClass,
    WorkloadPlacementRequest,
};
use fabric_schema::clock::BootTime;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry};
use fabric_schema::identity::{EntityId, FaultDomainTuple, HostId, MemberId};
use fabric_schema::lease::Digest32;
use fabric_schema::otel::W3cTraceContext;
use fabric_schema::resources::PairwiseLinkTier;
use fabric_schema::route::{ListenerContractVersion, ListenerUpdate};
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{
    EndpointTuple, ExecProcessHandle, ExecSpec, FabricError, FabricResult, LoopbackScope,
    RemoteDeviceTransport, RemoteRunner, RouteTableSync,
};
use overwire::HostRouteTable;
use remexec::{
    BprmExecContext, BypassReason, DispatchOutcome, DroppedCaps, GuestProfile, LocalSimulatedRemoteRunner, PeerCred,
    PipeRejectReason, PipefsCutThroughDecision, RemexecDispatcher, StdFdKind, StdFdStat, StubAgent,
    StubAgentConfig, StubHandoffRequest,
};
use sockbridge::{
    BindEnforcementMode, LocalRouteTableSync, SockDiagRecord, SockbridgeController, WaypipePlan,
    WaypipeRole,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn sample_fault_domain(site: &str, host: &str) -> FaultDomainTuple {
    FaultDomainTuple {
        site: site.to_string(),
        host: host.to_string(),
        rack_or_switch: Some("rack-1".to_string()),
        shared_domain_id: Some("mesh-b6".to_string()),
        asn: Some(64512),
    }
}

/// The session that every listener of this gate belongs to.
const SESSION: [u8; 16] = [0x5e; 16];

/// The route table of one host, with a control plane of its own.
fn host_route_table() -> HostRouteTable {
    HostRouteTable::new(Arc::new(LocalRouteTableSync::default()))
}

#[tokio::test]
async fn gate_m12_1_cross_os_bind_eaddrinuse_matrix_and_waypipe() {
    let host = HostId([0x12; 32]);
    let member = MemberId([0xed; 32]);
    let ent_a = EntityId([0xaa; 32]);
    let ent_b = EntityId([0xbb; 32]);

    for mode in [
        BindEnforcementMode::BpfLsmSocketBind,
        BindEnforcementMode::FourSocketSentinel,
    ] {
        let ctrl = SockbridgeController::new(SESSION, host, member, host_route_table(), mode);

        // 1. Multi-family loopback & wildcard bind matrix + ephemeral port=0 assignment.
        let (ep_v4, cnt_v4) = ctrl
            .bind_and_listen_tcp(
                1,
                ent_a,
                EndpointTuple::Ip {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 0,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                false,
                LoopbackScope::MeshShared,
            )
            .expect("v4 port=0 bind");
        assert_eq!(cnt_v4, 1);
        let assigned_port = match ep_v4 {
            EndpointTuple::Ip { port, .. } => {
                assert!(port >= 32_768, "unexpected ephemeral port {port}");
                port
            }
            _ => panic!("expected IP endpoint"),
        };

        // 2. Same port on MeshShared by a distinct EntityId must return -EADDRINUSE.
        let conflict = ctrl
            .bind_and_listen_tcp(
                2,
                ent_b,
                EndpointTuple::Ip {
                    ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    port: assigned_port,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                false,
                LoopbackScope::MeshShared,
            )
            .expect_err("distinct entity on MeshShared must fail with AddrInUse");
        assert!(matches!(conflict, FabricError::AddrInUse(_)), "{conflict:?}");

        if mode == BindEnforcementMode::FourSocketSentinel {
            let addrs = ctrl
                .sentinel_addrs("tcp", assigned_port)
                .expect("4-socket sentinel active");
            assert_eq!(addrs.len(), 4);
        }

        // 3. Isolated LoopbackScope permits independent bind on the same port.
        let (_, iso_cnt) = ctrl
            .bind_and_listen_tcp(
                3,
                ent_b,
                EndpointTuple::Ip {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: assigned_port,
                    protocol: "tcp".into(),
                    v6only: false,
                },
                false,
                LoopbackScope::Isolated,
            )
            .expect("Isolated scope bind should succeed");
        assert_eq!(iso_cnt, 1);

        // 4. Dual-stack [::] (v6only=false vs v6only=true) and IPv6 loopback binds.
        let dual_ep = EndpointTuple::Ip {
            ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port: 18080,
            protocol: "tcp".into(),
            v6only: false,
        };
        let (_, dual_cnt) = ctrl
            .bind_and_listen_tcp(4, ent_a, dual_ep.clone(), false, LoopbackScope::MeshShared)
            .expect("dual-stack v6only=false bind");
        assert_eq!(dual_cnt, 1);

        let dual_conflict = ctrl
            .bind_and_listen_tcp(
                5,
                ent_b,
                EndpointTuple::Ip {
                    ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    port: 18080,
                    protocol: "tcp".into(),
                    v6only: true,
                },
                false,
                LoopbackScope::MeshShared,
            )
            .expect_err("v6only=true overlap with dual-stack must reject");
        assert!(
            matches!(dual_conflict, FabricError::AddrInUse(_)),
            "{dual_conflict:?}"
        );

        // 5. SO_REUSEPORT refcount 1 -> 2 -> 1 -> 0; accept_connection must NOT bump listen count.
        let rp_ep = EndpointTuple::Ip {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 19090,
            protocol: "tcp".into(),
            v6only: false,
        };
        let (_, c1) = ctrl
            .bind_and_listen_tcp(10, ent_a, rp_ep.clone(), true, LoopbackScope::MeshShared)
            .unwrap();
        let (_, c2) = ctrl
            .bind_and_listen_tcp(11, ent_a, rp_ep.clone(), true, LoopbackScope::MeshShared)
            .unwrap();
        assert_eq!((c1, c2), (1, 2));
        ctrl.accept_connection(100, ent_a).unwrap();
        assert_eq!(ctrl.listen_count(ent_a, &rp_ep), 2);
        assert_eq!(ctrl.established_count(), 1);
        assert_eq!(ctrl.release_socket(10).unwrap(), Some(1));
        assert_eq!(ctrl.release_socket(11).unwrap(), Some(0));
        assert_eq!(ctrl.release_socket(100).unwrap(), None);

        // 6. NETLINK_SOCK_DIAG hydration restores listener & conflict exclusion.
        let diag_ep = EndpointTuple::Ip {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 20020,
            protocol: "tcp".into(),
            v6only: false,
        };
        ctrl.restore_from_sock_diag(&[SockDiagRecord {
            sock_cookie: 77,
            entity_id: ent_a,
            endpoint: diag_ep.clone(),
            is_listening: true,
            established: false,
            ipv6_v6only: false,
            so_reuseport: false,
            loopback_scope: LoopbackScope::MeshShared,
        }])
        .expect("sock_diag restore");
        assert_eq!(ctrl.listen_count(ent_a, &diag_ep), 1);
        let post_restore_conflict = ctrl
            .bind_and_listen_tcp(78, ent_b, diag_ep, false, LoopbackScope::MeshShared)
            .expect_err("restored listener must reject foreign bind");
        assert!(matches!(
            post_restore_conflict,
            FabricError::AddrInUse(_)
        ));
    }

    // 7. Real OS socket -EADDRINUSE verification.
    let real_listener = TcpListener::bind("127.0.0.1:0").expect("bind real TCP listener");
    let real_addr = real_listener.local_addr().unwrap();
    let os_err = TcpListener::bind(real_addr).expect_err("duplicate real bind must fail");
    assert_eq!(os_err.kind(), std::io::ErrorKind::AddrInUse);
    drop(real_listener);

    // 8. Real AF_UNIX socket + waypipe redirect plan across Linux guest and macOS/Linux host.
    let tmp = tempfile::tempdir().expect("tempdir");
    let unix_path = tmp.path().join("wp.sock");
    let _unix_listener = UnixListener::bind(&unix_path).expect("bind real AF_UNIX socket");
    let guest_sock = "/run/user/1000/wayland-0";
    let bridge_sock = "/run/fabric/waypipe-0.sock";
    let host_sock = unix_path.to_str().unwrap();
    let host_is_macos = cfg!(target_os = "macos");

    let plan = WaypipePlan::new(WaypipeRole::Client, guest_sock, bridge_sock, false)
        .expect("valid waypipe client plan")
        .with_host_socket(host_sock, host_is_macos)
        .expect("valid host unix socket path")
        .with_disable_gpu(true);
    let args = plan.waypipe_args();
    assert_eq!(args, vec!["--socket", bridge_sock, "--no-gpu", "client"]);

    let ctrl = SockbridgeController::new(
        SESSION,
        host,
        member,
        host_route_table(),
        BindEnforcementMode::BpfLsmSocketBind,
    );
    let unix_cnt = plan
        .bind_and_register(&ctrl, 99, ent_a, LoopbackScope::MeshShared)
        .expect("register waypipe unix rewrite");
    assert_eq!(unix_cnt, 0, "a stream socket that does not listen yet is not ready");
    assert_eq!(ctrl.listen_unix_socket(99).expect("listen"), 1);
    assert_eq!(ctrl.rewrite_unix_connect_path(guest_sock), bridge_sock);
}

/// A listener that a guest on one host opened takes its port in the same session on another host, once the hosts have exchanged their route tables.
#[tokio::test]
async fn gate_m12_1_a_listener_on_one_host_refuses_the_bind_on_another() {
    let tables = [host_route_table(), host_route_table()];
    let [here, there] = [(1, &tables[0]), (2, &tables[1])].map(|(host, table)| {
        let mode = BindEnforcementMode::BpfLsmSocketBind;
        SockbridgeController::new(SESSION, HostId([host; 32]), MemberId([host; 32]), table.clone(), mode)
    });
    let at = |port| EndpointTuple::Ip {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        protocol: "tcp".into(),
        v6only: false,
    };
    let bind = |controller: &SockbridgeController<HostRouteTable>, cookie, entity, port| {
        controller.bind_and_listen_tcp(cookie, EntityId([entity; 32]), at(port), false, LoopbackScope::MeshShared)
    };
    bind(&here, 1, 1, 21021).unwrap();
    bind(&there, 2, 2, 21022).unwrap();
    assert_eq!(here.replicate().await.unwrap(), []);

    let of_here = |listeners| ListenerUpdate { version: ListenerContractVersion::V1, session_id: SESSION, listeners };
    let known = tables[0].replicate_listeners(of_here(Vec::new())).await.unwrap();
    assert_eq!(known.listeners.len(), 1);
    tables[1].replicate_listeners(known).await.unwrap();
    assert_eq!(there.replicate().await.unwrap(), []);

    let refused = bind(&there, 3, 2, 21021);
    assert!(matches!(refused, Err(FabricError::AddrInUse(_))), "{refused:?}");
    bind(&there, 4, 2, 21023).unwrap();
}

#[derive(Debug)]
struct FabricDaemonRemoteRunner {
    source_daemon: Arc<FabricDaemon>,
    target_peer_id: String,
    target_host_id: HostId,
    spawn_calls: Arc<AtomicUsize>,
    exit_codes: Arc<Mutex<BTreeMap<[u8; 16], i32>>>,
    next_id: Arc<AtomicUsize>,
}

#[async_trait]
impl RemoteRunner for FabricDaemonRemoteRunner {
    async fn spawn(
        &self,
        _session_id: [u8; 16],
        spec: ExecSpec,
    ) -> FabricResult<ExecProcessHandle> {
        self.spawn_calls.fetch_add(1, Ordering::SeqCst);
        let outcome = self
            .source_daemon
            .exec_remote(Some(self.target_peer_id.clone()), spec.argv, 30)
            .await?;
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        let mut exec_id = [0u8; 16];
        exec_id[..8].copy_from_slice(&seq.to_be_bytes());
        self.exit_codes
            .lock()
            .unwrap()
            .insert(exec_id, outcome.exit_code);
        Ok(ExecProcessHandle {
            exec_id,
            remote_host_id: self.target_host_id,
            cutthrough_upgraded: false,
        })
    }

    async fn signal_pgroup(&self, _exec_id: [u8; 16], _sig: i32) -> FabricResult<()> {
        Ok(())
    }

    async fn resize_pty(&self, _exec_id: [u8; 16], _rows: u16, _cols: u16) -> FabricResult<()> {
        Ok(())
    }

    async fn wait(&self, exec_id: [u8; 16]) -> FabricResult<i32> {
        self.exit_codes
            .lock()
            .unwrap()
            .get(&exec_id)
            .copied()
            .ok_or_else(|| FabricError::NotFound("exec_id missing".into()))
    }

    async fn upgrade_pipefs_cutthrough(&self, _exec_id: [u8; 16], _pid: u32) -> FabricResult<bool> {
        Ok(true)
    }

    async fn lookup_hermetic_memoize(&self, _key: &HermeticMemoizeKey) -> FabricResult<Vec<MemoizeEntry>> {
        Ok(Vec::new())
    }
}

fn guest_profile() -> GuestProfile {
    GuestProfile {
        arch: std::env::consts::ARCH.into(),
        cpu_isa: "baseline-v1".into(),
        cpu_abi_profile: "sysv".into(),
        runtime_id: RuntimeId::new(RuntimeId::CORE_KVM).unwrap(),
        artifact_root: Digest32([0x44; 32]),
    }
}

async fn send_stub_handoff(
    sock_path: &std::path::Path,
    req: &StubHandoffRequest,
) -> remexec::StubHandoffReply {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .expect("connect stub agent");
    let encoded = remexec::encode_handoff(req).expect("encode handoff");
    let len = u32::try_from(encoded.len()).unwrap();
    let mut framed = Vec::with_capacity(4 + encoded.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&encoded);
    stream.write_all(&framed).await.unwrap();
    stream.flush().await.unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.unwrap();
    minicbor::decode(&buf).expect("decode StubHandoffReply")
}

#[tokio::test]
async fn gate_m12_2_depth1_remexec_pipefs_cutthrough_mac_vm_to_linux_server() {
    let mac_state = tempfile::tempdir().unwrap();
    let linux_state = tempfile::tempdir().unwrap();
    conformance_tests::found_one_fabric([&mac_state, &linux_state]);
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let linux_srv = FabricDaemon::start(DaemonConfig {
        state_dir: linux_state.path().to_path_buf(),
        node_name: "linux-server-b".into(),
        listen_addr: loopback,
        socket_path: linux_state.path().join("fabricd.sock"),
        bootstrap_peers: Vec::new(),
    })
    .await
    .expect("start linux-server-b");

    let mac_vm = Arc::new(
        FabricDaemon::start(DaemonConfig {
            state_dir: mac_state.path().to_path_buf(),
            node_name: "mac-vm-a".into(),
            listen_addr: loopback,
            socket_path: mac_state.path().join("fabricd.sock"),
            bootstrap_peers: Vec::new(),
        })
        .await
        .expect("start mac-vm-a"),
    );

    linux_srv
        .enroll_peer(mac_vm.identity().host_id)
        .await
        .unwrap();
    mac_vm
        .enroll_peer(linux_srv.identity().host_id)
        .await
        .unwrap();
    let peer_meta = mac_vm
        .join_peer(&linux_srv.listen_addr().to_string())
        .await
        .expect("mac-vm-a joins linux-server-b");
    let spawn_calls = Arc::new(AtomicUsize::new(0));
    let runner = FabricDaemonRemoteRunner {
        source_daemon: Arc::clone(&mac_vm),
        target_peer_id: peer_meta.node_name.clone(),
        target_host_id: peer_meta.host_id,
        spawn_calls: Arc::clone(&spawn_calls),
        exit_codes: Arc::new(Mutex::new(BTreeMap::new())),
        next_id: Arc::new(AtomicUsize::new(0)),
    };

    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let vk = signer.verifying_key();
    let agent = StubAgent::new(
        runner,
        StubAgentConfig {
            guest: guest_profile(),
            verifying_key: vk,
            memoize_hermetic: false,
            input_tree_root: Digest32([0x33; 32]),
            session_id: [0x55; 16],
            session_pid: std::process::id(),
            // The kernel of a test host has no exec hook.
            require_in_stub: false,
        },
    );

    let agent_sock = mac_state.path().join("stub-agent.sock");
    let listener = UnixListener::bind(&agent_sock).expect("bind stub agent sock");
    let serve_task = tokio::spawn(Arc::clone(&agent).serve(listener));

    // Read real peer credentials via a probe connection so SO_PEERCRED matches on both Linux/macOS.
    let probe = UnixStream::connect(&agent_sock).await.unwrap();
    let cred = probe.peer_cred().expect("SO_PEERCRED");
    drop(probe);

    let trace = W3cTraceContext {
        trace_id: [0x11; 16],
        span_id: [0x22; 8],
        trace_flags: 1,
        tracestate: Some("fabric=m12".into()),
        baggage: Vec::new(),
    };
    // The agent opens this descriptor of the process that sends the handoff, to read what it is.
    let executable = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let req = StubHandoffRequest {
        peer_cred: PeerCred {
            pid: cred.pid().unwrap() as u32,
            uid: cred.uid(),
            gid: cred.gid(),
        },
        execfd: executable.as_raw_fd(),
        fd_cloexec_verified: true,
        argv: vec!["/bin/echo".into(), "m12-depth1-ok".into()],
        env: vec![("LANG".into(), "C".into())],
        cwd: "/".into(),
        umask: 0o022,
        sigprocmask: 0,
        dropped_caps: DroppedCaps::default(),
        tcgetpgrp: -1,
        groups: vec![cred.gid()],
        std_fds: (0..3)
            .map(|fd| StdFdStat {
                fd,
                mode: 0o020666,
                kind: StdFdKind::DevNull,
                o_append: false,
            })
            .collect(),
        traceparent: Some(trace.to_traceparent()),
        tracestate: trace.tracestate.clone(),
        baggage: Vec::new(),
        binary_blake3: vec![0x99; 32],
        ignored_signals: 0,
        rlimits: Vec::new(),
        page_size: 4096,
        securebits: 0,
    };

    let reply = send_stub_handoff(&agent_sock, &req).await;
    if cfg!(target_os = "linux") {
        // Under Rust's multi-threaded test runner, /proc/<pid>/status reports Threads > 1,
        // so StubAgent must fail closed before dispatching.
        assert!(!reply.accepted_remote, "unexpected accept: {reply:?}");
        assert_eq!(
            reply.reason.as_deref(),
            Some("process is multi-threaded during exec")
        );
    } else {
        assert!(reply.accepted_remote, "unexpected reject: {reply:?}");
        assert_eq!(reply.exit_code, 0);
        assert_eq!(spawn_calls.load(Ordering::SeqCst), 1);
    }

    // Forged SO_PEERCRED pid must always be rejected on both Linux and macOS.
    let mut forged = req.clone();
    forged.peer_cred.pid = forged.peer_cred.pid.wrapping_add(1);
    let forged_reply = send_stub_handoff(&agent_sock, &forged).await;
    assert!(!forged_reply.accepted_remote);
    assert!(
        forged_reply
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("SO_PEERCRED pid")),
        "{forged_reply:?}"
    );
    serve_task.abort();

    // Verify real cross-daemon RemexecDispatcher -> FabricDaemon::exec_remote execution.
    let live_runner = FabricDaemonRemoteRunner {
        source_daemon: Arc::clone(&mac_vm),
        target_peer_id: peer_meta.node_name.clone(),
        target_host_id: peer_meta.host_id,
        spawn_calls: Arc::clone(&spawn_calls),
        exit_codes: Arc::new(Mutex::new(BTreeMap::new())),
        next_id: Arc::new(AtomicUsize::new(0)),
    };
    let live_disp = RemexecDispatcher::new(live_runner);
    let before_calls = spawn_calls.load(Ordering::SeqCst);
    let live_out = live_disp
        .dispatch_handoff(
            [0x55; 16],
            &BprmExecContext::default(),
            &req,
            &guest_profile(),
            Digest32([0x33; 32]),
            &vk,
            false,
        )
        .await
        .expect("dispatch over FabricDaemon::exec_remote");
    match live_out {
        DispatchOutcome::DispatchedRemote { handle } => {
            assert_eq!(handle.remote_host_id, peer_meta.host_id);
            assert_eq!(live_disp.wait(handle.exec_id).await.unwrap(), 0);
        }
        other => panic!("expected DispatchedRemote, got {other:?}"),
    }
    assert_eq!(spawn_calls.load(Ordering::SeqCst), before_calls + 1);

    mac_vm.shutdown();
    linux_srv.shutdown();

    // 2. Bypass safety rules & 2-level hermetic memoize cache hit.
    let disp = RemexecDispatcher::new(LocalSimulatedRemoteRunner::new(peer_meta.host_id));
    let bypass_cases = [
        (
            BprmExecContext {
                is_suid_or_sgid: true,
                ..BprmExecContext::default()
            },
            BypassReason::SuidOrSgid,
        ),
        (
            BprmExecContext {
                ptraced: true,
                ..BprmExecContext::default()
            },
            BypassReason::Ptraced,
        ),
        (
            BprmExecContext {
                std_fd_o_append: true,
                ..BprmExecContext::default()
            },
            BypassReason::StdFdOAppend,
        ),
        (
            BprmExecContext {
                securebits: 1,
                ..BprmExecContext::default()
            },
            BypassReason::Securebits,
        ),
        (
            BprmExecContext {
                nsproxy_differs: true,
                ..BprmExecContext::default()
            },
            BypassReason::NamespaceMismatch,
        ),
        (
            BprmExecContext {
                user_ns_differs: true,
                ..BprmExecContext::default()
            },
            BypassReason::NamespaceMismatch,
        ),
        (
            BprmExecContext {
                root_differs: true,
                ..BprmExecContext::default()
            },
            BypassReason::ChrootMismatch,
        ),
        (
            BprmExecContext {
                mm_users: 2,
                ..BprmExecContext::default()
            },
            BypassReason::SharedMm,
        ),
        (
            BprmExecContext {
                secureexec: true,
                ..BprmExecContext::default()
            },
            BypassReason::SecureExec,
        ),
        (
            BprmExecContext {
                executable_unlinked: true,
                ..BprmExecContext::default()
            },
            BypassReason::UnlinkedExecutable,
        ),
        (
            BprmExecContext {
                inherits_descriptor: true,
                ..BprmExecContext::default()
            },
            BypassReason::InheritedDescriptor,
        ),
    ];
    for (ctx, expected_reason) in bypass_cases {
        let out = disp
            .dispatch_handoff(
                [0x55; 16],
                &ctx,
                &req,
                &guest_profile(),
                Digest32([0x33; 32]),
                &vk,
                true,
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DispatchOutcome::ExecutedLocally {
                reason: expected_reason
            }
        );
    }

    let ok_ctx = BprmExecContext::default();
    let cached_root = Digest32([0xee; 32]);
    let stored = disp
        .record_completion(
            &req,
            &guest_profile(),
            Digest32([0x33; 32]),
            cached_root,
            0,
            &signer,
            HostId(vk.to_bytes()),
        )
        .unwrap();
    assert!(stored);
    let hit = disp
        .dispatch_handoff(
            [0x55; 16],
            &ok_ctx,
            &req,
            &guest_profile(),
            Digest32([0x33; 32]),
            &vk,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        hit,
        DispatchOutcome::HermeticCacheHit {
            output_cas_root: cached_root
        }
    );

    // Spawn a tracked handle on `disp` so `upgrade_pipefs_cutthrough` targets a real exec_id.
    let pipe_exec_id = match disp
        .dispatch_handoff(
            [0x56; 16],
            &ok_ctx,
            &req,
            &guest_profile(),
            Digest32([0x33; 32]),
            &vk,
            false,
        )
        .await
        .unwrap()
    {
        DispatchOutcome::DispatchedRemote { handle } => handle.exec_id,
        other => panic!("expected DispatchedRemote for pipefs test, got {other:?}"),
    };

    // 3. Depth-1 pipefs cut-through (Host A relay -> direct Host B -> Host C).
    #[cfg(target_os = "linux")]
    {
        let (rx, tx) = std::io::pipe().expect("std::io::pipe");
        let pid = std::process::id();
        let clean = remexec::procfs::inspect_pipeline(
            (pid, tx.as_raw_fd()),
            (pid, rx.as_raw_fd()),
            remexec::procfs::Coverage::Visible,
            1_500,
            12_000,
        )
        .expect("procfs inspect clean pipe");
        assert_eq!(
            disp.try_upgrade_pipefs(pipe_exec_id, pid, &clean)
                .await
                .unwrap(),
            PipefsCutThroughDecision::UpgradeDirectBToC
        );

        let _dup = rx.try_clone().expect("dup pipe read end");
        let shared = remexec::procfs::inspect_pipeline(
            (pid, tx.as_raw_fd()),
            (pid, rx.as_raw_fd()),
            remexec::procfs::Coverage::Visible,
            1_500,
            12_000,
        )
        .expect("procfs inspect shared pipe");
        assert_eq!(
            disp.try_upgrade_pipefs(pipe_exec_id, pid, &shared)
                .await
                .unwrap(),
            PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::MultiReaderOrWriter {
                readers: 2,
                writers: 1
            })
        );
        println!("LIVE M12 LINUX PIPEFS PASSED: clean={clean:?}, shared={shared:?}");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let clean = remexec::PipeEndpointInspection {
            i_pipe_readers: 1,
            i_pipe_writers: 1,
            file_ref_count: 1,
            kcmp_file_equal: true,
            ns_match: true,
            same_direction: true,
            cost_rtt_b_to_c_us: 1_500,
            cost_rtt_b_a_c_us: 12_000,
        };
        assert_eq!(
            disp.try_upgrade_pipefs(pipe_exec_id, 1, &clean)
                .await
                .unwrap(),
            PipefsCutThroughDecision::UpgradeDirectBToC
        );
        let shared = remexec::PipeEndpointInspection {
            file_ref_count: 2,
            ..clean
        };
        assert_eq!(
            disp.try_upgrade_pipefs(pipe_exec_id, 1, &shared)
                .await
                .unwrap(),
            PipefsCutThroughDecision::KeepHostARelay(PipeRejectReason::SharedFileRefCount {
                f_ref: 2
            })
        );
    }
}

#[tokio::test]
async fn gate_m12_3_heterogeneous_cuda_rocm_metal_mlx_pooling_and_scm_rights() {
    // 1. Live OS accelerator discovery.
    #[cfg(target_os = "linux")]
    {
        let inv = devlease::scan_linux_host_devices().expect("scan linux devices");
        println!(
            "LIVE M12 LINUX DEVLEASE: pci_total={} accels={} nvidia_nodes={:?} render_nodes={:?} vfio_nodes={:?}",
            inv.pci_devices.len(),
            inv.accelerators().len(),
            inv.nvidia_nodes,
            inv.dri_render_nodes,
            inv.vfio_nodes
        );
    }
    #[cfg(target_os = "macos")]
    {
        let metal = devlease::probe_metal_device().expect("macOS Metal GPU");
        let preempt = devlease::probe_apple_owner_preempt();
        assert!(preempt.is_macos);
        #[cfg(target_arch = "aarch64")]
        assert!(metal.unified_memory);
        println!("LIVE M12 MACOS DEVLEASE: metal={metal:?} preempt={preempt:?}");
    }

    // 2. Linux descriptor builders & seccomp_unotify fail-closed pointer-ioctl policy.
    let nv_pci = PciDeviceInfo {
        bdf: "000f:01:00.0".into(),
        vendor_id: "0x10de".into(),
        device_id: "0x2e12".into(),
        class_code: "0x030200".into(),
        driver: Some("nvidia".into()),
        iommu_group: Some(20),
        sys_path: "/sys/bus/pci/devices/000f:01:00.0".into(),
    };
    let amd_pci = PciDeviceInfo {
        bdf: "0000:05:00.0".into(),
        vendor_id: "0x1002".into(),
        device_id: "0x7480".into(),
        class_code: "0x030000".into(),
        driver: Some("amdgpu".into()),
        iommu_group: Some(14),
        sys_path: "/sys/bus/pci/devices/0000:05:00.0".into(),
    };
    let cuda_desc = build_cuda_descriptor("gpu/cuda-0", &nv_pci, 128 << 30, Some("580".into()), vec!["/dev/nvidia0".into()]).unwrap();
    let rocm_desc = build_rocm_descriptor("gpu/rocm-0", &amd_pci, 64 << 30, Some("6.3".into()), vec!["/dev/dri/renderD128".into()]).unwrap();
    let vfio_desc = build_vfio_descriptor(&nv_pci, std::path::Path::new("/dev")).unwrap();
    let vgpu_desc = build_virtio_gpu_descriptor(false, Some("/run/fabric/wp.sock".into()), Some("/dev/dri/renderD128".into()));
    assert!(cuda_desc.pointer_ioctl_fallback_vfio);
    assert!(rocm_desc.pointer_ioctl_fallback_vfio);
    assert!(vfio_desc.node_bound);
    assert!(vgpu_desc.virgl_3d_disabled);

    let mut seccomp = SeccompIoctlPolicy::default();
    seccomp.allow_scalar(0x0000_4601);
    seccomp.deny_pointer_ioctl(0xC020_4620);
    assert_eq!(seccomp.evaluate_ioctl("gpu/cuda-0", 0x0000_4601), IoctlAction::AllowScalar);
    assert!(matches!(
        seccomp.evaluate_ioctl("gpu/cuda-0", 0xC020_4620),
        IoctlAction::FailClosedNodeBound { .. }
    ));

    // 3. Heterogeneous 3-node scheduler pool: CUDA, ROCm, Metal/MLX/ANE.
    let h_cuda = HostId([0xc1; 32]);
    let h_rocm = HostId([0xa1; 32]);
    let h_apple = HostId([0xaa; 32]);
    let rt_cuda = RuntimeId::new("ext.nvidia/cuda-rpc").unwrap();
    let rt_rocm = RuntimeId::new("ext.amd/rocm-rpc").unwrap();
    let rt_metal = RuntimeId::new("ext.apple/metal-objc2").unwrap();
    let rt_mlx = RuntimeId::new("ext.apple/mlx").unwrap();
    let rt_ane = RuntimeId::new("ext.apple/ane").unwrap();

    let mut sched = FabricScheduler::new();
    sched.upsert_host(HostCapacityProfile {
        host_id: h_cuda,
        supported_runtimes: vec![rt_cuda.clone()],
        arch: "aarch64".into(),
        cpu_abi_profile: "linux-arm64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: sample_fault_domain("lon", "node-a-cuda"),
        cpu_total_millis: 20_000,
        cpu_free_millis: 18_000,
        mem_total_bytes: 120 << 30,
        mem_free_bytes: 100 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(500 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::from([(h_apple, PairwiseLinkTier::LanDirect)]),
    });
    sched.upsert_host(HostCapacityProfile {
        host_id: h_rocm,
        supported_runtimes: vec![rt_rocm.clone()],
        arch: "x86_64".into(),
        cpu_abi_profile: "linux-amd64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: sample_fault_domain("lon", "amd-rocm"),
        cpu_total_millis: 16_000,
        cpu_free_millis: 14_000,
        mem_total_bytes: 64 << 30,
        mem_free_bytes: 50 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(300 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::new(),
    });
    sched.upsert_host(HostCapacityProfile {
        host_id: h_apple,
        supported_runtimes: vec![rt_metal.clone(), rt_mlx.clone(), rt_ane],
        arch: "aarch64".into(),
        cpu_abi_profile: "darwin-arm64".into(),
        silicon: None,
        region: "lon".into(),
        fault_domain: sample_fault_domain("lon", "apple-silicon"),
        cpu_total_millis: 16_000,
        cpu_free_millis: 12_000,
        mem_total_bytes: 64 << 30,
        mem_free_bytes: 48 << 30,
        storage_pools: vec![StoragePoolHeadroom::standard(200 << 30)],
        tier_ceiling_pct: 100,
        net_credit_balance: 0,
        max_debit: 100,
        peer_link_tiers: BTreeMap::new(),
    });

    let now = BootTime::from_millis(10_000);
    for (ent_b, rt, arch, abi, expected_host) in [
        (0x01u8, rt_cuda, "aarch64", "linux-arm64", h_cuda),
        (0x02u8, rt_rocm, "x86_64", "linux-amd64", h_rocm),
        (0x03u8, rt_metal, "aarch64", "darwin-arm64", h_apple),
        (0x04u8, rt_mlx, "aarch64", "darwin-arm64", h_apple),
    ] {
        let dec = sched
            .place_workload(
                &WorkloadPlacementRequest {
                    entity_id: EntityId([ent_b; 32]),
                    tenant_id: "m12".into(),
                    runtime_id: rt,
                    synchronicity: SynchronicityClass::SynchronousRpc,
                    required_arch: arch.into(),
                    required_abi: abi.into(),
                    cpu_millis: 1_000,
                    mem_bytes: 1 << 30,
                    storage_bytes: 1 << 30,
                    storage_use: StorageUse::HotStaging,
                    residency_allow: vec!["lon".into()],
                    anti_affinity_sites: Vec::new(),
                    preferred_peer: None,
                    queued_since_boot: now,
                },
                now,
            )
            .expect("place accelerator workload");
        assert_eq!(dec.host_id, expected_host);
    }

    // 4. DevleaseEngine 2-phase topology ack, pointer-ioctl VFIO fallback, 4-step yield C/R,
    //    and ApplePreemptGate owner preemption.
    let engine = DevleaseEngine::new(LocalNodeBoundHandler::default());
    engine
        .register_device(RegisteredDeviceSpec {
            device_id: "gpu/cuda-0".into(),
            pci_bdf: nv_pci.bdf.clone(),
            driver: "nvidia".into(),
            display_mode: DisplayMode::VirtioGpu2dSw,
            vram_bytes: 128 << 30,
            sriov_slices: 1,
            hw_cc_gpu: false,
            checkpointable: true,
            node_bound: false,
            pointer_ioctls: BTreeSet::from([0xC020_4620]),
        })
        .unwrap();
    let sess = [0x99; 16];
    let att = engine.open_stub("gpu/cuda-0", 1).await.unwrap();
    engine.attach_remote(sess, &att).await.unwrap();
    let (epoch, seq) = engine
        .begin_topology_change(sess, "gpu/cuda-0", now, 5_000)
        .unwrap();
    assert!(
        engine
            .detach_at_boot(sess, "gpu/cuda-0", now.saturating_add_ms(100))
            .await
            .is_err(),
        "must block detach before topology_ack"
    );
    engine.ack_topology(sess, "gpu/cuda-0", epoch, seq).unwrap();
    engine
        .detach_at_boot(sess, "gpu/cuda-0", now.saturating_add_ms(200))
        .await
        .unwrap();
    let ptr_err = engine
        .reject_pointer_ioctl_to_node_bound("gpu/cuda-0", 0xC020_4620)
        .await
        .expect_err("pointer ioctl must fail closed");
    assert!(matches!(ptr_err, FabricError::PointerIoctlFallback(_)));
    let _digest = engine
        .run_four_step_yield_cr(sess, "gpu/cuda-0", false)
        .await
        .expect("4-step yield C/R");

    let gate = Arc::new(ApplePreemptGate::default());
    let mlx_rt = AppleAcceleratorRuntime::new(AppleBackendKind::Mlx, h_apple, None, Arc::clone(&gate), 2).unwrap();
    let hot_snap = ApplePreemptSnapshot {
        is_macos: true,
        hid_idle_ns: Some(1_000),
        thermal_state: AppleThermalState::Serious,
        low_power_mode: false,
        on_battery: true,
        battery_percent: Some(35),
        owner_hid_active: true,
        power_or_thermal_pressure: true,
    };
    assert!(mlx_rt.apply_preempt_snapshot(&hot_snap).unwrap().is_some());
    assert!(gate.ensure_admissible(sess).is_err());

    // 5. Real AF_UNIX SCM_RIGHTS cas-direct zero-copy FD handoff.
    let tmp = tempfile::tempdir().unwrap();
    let tensor_path = tmp.path().join("weights.safetensors");
    let payload = b"fabric-m12-cas-direct-tensor-bytes";
    std::fs::File::create(&tensor_path)
        .unwrap()
        .write_all(payload)
        .unwrap();
    let digest = Digest32(*blake3::hash(payload).as_bytes());
    let ro_file = std::fs::File::open(&tensor_path).unwrap();
    let (tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
    let header = CasDirectFdHeader {
        digest,
        byte_len: payload.len() as u64,
        media_type: "application/vnd.apple.mlx.graph+cas".into(),
        read_only: true,
        fd_count: 1,
    };
    use std::os::fd::AsFd;
    send_cas_direct_fds(&tx, &header, &[ro_file.as_fd()]).expect("send SCM_RIGHTS");
    let (recv_hdr, mut recv_fds) = recv_cas_direct_fds(&rx, 1).expect("recv SCM_RIGHTS");
    assert_eq!(recv_hdr.digest, digest);
    let mut recv_file = std::fs::File::from(recv_fds.pop().unwrap());
    use std::io::Read;
    let mut got = Vec::new();
    recv_file.read_to_end(&mut got).unwrap();
    assert_eq!(got, payload);
}
