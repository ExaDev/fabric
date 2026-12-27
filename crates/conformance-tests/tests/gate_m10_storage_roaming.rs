#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate M10 (B4): live host adoption (inotify / FSEvents), owner preemption probes,
//! and cross-OS untether / tether (`Seam 6`) on disk and over a live `fabricd.sock`.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::net::SocketAddr;

use ed25519_dalek::SigningKey;
use fabric_adopt::{ADOPTION_GRANT_AAD, AdoptionGrant, FabricAdoptBridge};
#[cfg(unix)]
use fabric_node::daemon::{
    DaemonConfig, DaemonControlReq, DaemonControlResp, FabricDaemon, send_daemon_request,
};
use fabric_node::roaming::{
    FleetPolicy, JoinPolicy, RoamingPhase, RoamingSessionManager, TetherAdmission, TetherKeys,
    TetherStart,
};
use fabric_schema::clock::BootTime;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::runtime::AttestationProfile;
use fabric_traits::{AdoptionPosture, FabricError, HostAdoptionBridge, PreemptReason};

fn signed_grant(sk: &SigningKey, path: &str) -> (AdoptionGrant, CoseSign1Envelope) {
    let now = BootTime::now();
    let grant = AdoptionGrant {
        path_or_socket: path.to_string(),
        allow_socket: false,
        issued_at_boot: now,
        expires_at_boot: now.saturating_add_ms(600_000),
    };
    let env = CoseSign1Envelope::sign_ed25519(
        sk,
        HostId(sk.verifying_key().to_bytes()),
        None,
        minicbor::to_vec(&grant).unwrap(),
        ADOPTION_GRANT_AAD,
    )
    .unwrap();
    (grant, env)
}

#[tokio::test]
async fn gate_m10_live_adoption_and_preempt_probes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"v1").unwrap();

    let bridge = FabricAdoptBridge::default();
    let sk = SigningKey::from_bytes(&[3u8; 32]);
    let (grant, env) = signed_grant(&sk, &dir.path().to_string_lossy());
    bridge
        .authorize_grant(&env, &sk.verifying_key(), BootTime::now())
        .unwrap();
    let before = bridge
        .adopt_path(&grant.path_or_socket, AdoptionPosture::ReconcileEager)
        .await
        .unwrap();

    std::fs::write(dir.path().join("b.txt"), b"v2").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    let changed = bridge
        .watch_external_mutations(&grant.path_or_socket)
        .await
        .unwrap();
    assert!(changed.iter().any(|p| p == "b.txt"), "changed={changed:?}");
    let after = bridge
        .adopt_path(&grant.path_or_socket, AdoptionPosture::ReconcileEager)
        .await
        .unwrap();
    assert_ne!(before, after);

    bridge
        .push_owner_preempt_signal(PreemptReason::ExplicitYield)
        .unwrap();
    let signals = bridge.poll_live_host_preempt_signals().unwrap();
    assert!(signals.contains(&PreemptReason::ExplicitYield));

    #[cfg(target_os = "linux")]
    assert!(fabric_adopt::linux_watch::probe_linux_sysfs_power_thermal().is_linux);
    #[cfg(target_os = "macos")]
    assert!(fabric_macos_ffi::iokit_preempt::probe_macos_owner_preempt().is_macos);
}

#[test]
fn gate_m10_seam6_roaming_on_disk_ttl_and_cvm_gate() {
    let mgr = RoamingSessionManager::default();
    let f1 = FabricId([1, 2, 3, 4, 5]);
    let f2 = FabricId([6, 7, 8, 9, 10]);
    let (sk_k, fl_k, dek) = ([0x11; 32], [0x22; 32], [0x33; 32]);

    // CVM cannot untether.
    let cvm = [0xC0; 16];
    mgr.register_session(
        cvm,
        b"hw",
        f1,
        JoinPolicy::Manual,
        AttestationProfile::HardwareTeeQuote {
            tee_kind: "sev-snp".into(),
        },
        true,
        true,
        false,
        &sk_k,
        &dek,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(matches!(
        mgr.untether(cvm, BootTime::from_millis(1)),
        Err(FabricError::Denied(_))
    ));

    let fleet_sk = SigningKey::from_bytes(&[9u8; 32]);
    let invite = FleetPolicy::default().invite(f2).sign(&fleet_sk).unwrap();

    // Run once within TTL (3-way) and once past TTL (2-way fallback).
    for (sid, tether_ms, expect_two_way) in [([0x55; 16], 30_000u64, false), ([0x66; 16], 500_000, true)] {
        let mut init = BTreeMap::new();
        init.insert("doc.txt".to_string(), b"base".to_vec());
        init.insert("notes.txt".to_string(), b"n0".to_vec());
        let reg = mgr
            .register_session(
                sid,
                b"hw",
                f1,
                JoinPolicy::Manual,
                AttestationProfile::SignedArtifactOnly,
                true,
                true,
                false,
                &sk_k,
                &dek,
                init,
            )
            .unwrap();
        mgr.set_offline_retention_ttl(sid, 100_000).unwrap();
        mgr.set_vault_secret_refs(sid, vec!["vault_secret_ref/x".into()])
            .unwrap();

        let hyd = tempfile::tempdir().unwrap();
        let unt = mgr
            .untether_to_disk(sid, hyd.path(), BootTime::from_millis(1_000))
            .unwrap();
        assert_eq!(unt.phase, RoamingPhase::UntetheredOffline);
        assert_eq!(unt.stripped_vault_secret_refs, vec!["vault_secret_ref/x"]);
        assert!(mgr.get_session(sid).unwrap().vault_secret_refs.is_empty());
        assert_eq!(std::fs::read(hyd.path().join("doc.txt")).unwrap(), b"base");

        // Offline edit on disk; conflicting fleet edit on doc.txt.
        std::fs::write(hyd.path().join("doc.txt"), b"laptop").unwrap();
        mgr.record_fleet_edit(sid, "doc.txt", b"fleet".to_vec()).unwrap();

        let rec = mgr
            .tether_from_disk(
                hyd.path(),
                &TetherAdmission {
                    session_id: sid,
                    target_fabric_id: f2,
                    explicit_user_approval: true,
                    fleet_invite: &invite,
                    fleet_verifying_key: &fleet_sk.verifying_key(),
                    host: HostId([1; 32]),
                    owned_hosts: &BTreeSet::new(),
                    start: TetherStart::Live,
                    evidence: None,
                    now_boot: BootTime::from_millis(tether_ms),
                },
                &TetherKeys { standalone_kek: &sk_k, fleet_kek: &fl_k },
            )
            .unwrap();
        assert!(rec.secondary_binding.standalone_deprecated);
        assert_eq!(rec.secondary_binding.standalone_ula, reg.standalone_wg_vip);
        assert_eq!(rec.new_key_epoch, 2);
        assert_eq!(rec.sync_report.used_two_way_post_ttl_fallback, expect_two_way);
        assert_eq!(rec.sync_report.conflict_paths, vec!["doc.txt".to_string()]);
        assert_eq!(std::fs::read(hyd.path().join("doc.txt")).unwrap(), b"laptop");
        assert_eq!(
            std::fs::read(hyd.path().join("doc.txt.offline-conflict")).unwrap(),
            b"fleet"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn gate_m10_roaming_and_adoption_over_fabricd_socket() {
    let state = tempfile::tempdir().unwrap();
    let sock = state.path().join("fabricd.sock");
    let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let d = FabricDaemon::start(DaemonConfig {
        state_dir: state.path().to_path_buf(),
        node_name: "m10-node".into(),
        listen_addr: loopback,
        socket_path: sock.clone(),
        bootstrap_peers: Vec::new(),
    })
    .await
    .unwrap();

    // Roaming over the socket.
    let hyd = tempfile::tempdir().unwrap();
    std::fs::write(hyd.path().join("work.txt"), b"base").unwrap();
    let hyd_s = hyd.path().to_string_lossy().to_string();
    let resp = send_daemon_request(
        &sock,
        &DaemonControlReq::RoamingUntether {
            session_id: "sess-m10".into(),
            hydration_dir: Some(hyd_s.clone()),
            offline_retention_ttl_ms: Some(86_400_000),
        },
    )
    .await
    .unwrap();
    match resp {
        DaemonControlResp::Untethered {
            stripped_secrets, ..
        } => assert_eq!(stripped_secrets, vec!["vault_secret_ref/daemon-session"]),
        other => panic!("unexpected untether resp: {other:?}"),
    }
    std::fs::write(hyd.path().join("work.txt"), b"edited-offline").unwrap();
    let resp = send_daemon_request(
        &sock,
        &DaemonControlReq::RoamingTether {
            session_id: "sess-m10".into(),
            target_fabric_id_hex: FabricId([9, 9, 9, 9, 9]).to_hex(),
            hydration_dir: Some(hyd_s),
            explicit_approval: true,
        },
    )
    .await
    .unwrap();
    match resp {
        DaemonControlResp::Tethered {
            standalone_deprecated,
            new_key_epoch,
            used_two_way_fallback,
            ..
        } => {
            assert!(standalone_deprecated);
            assert_eq!(new_key_epoch, 2);
            assert!(!used_two_way_fallback);
        }
        other => panic!("unexpected tether resp: {other:?}"),
    }
    assert_eq!(std::fs::read(hyd.path().join("work.txt")).unwrap(), b"edited-offline");
    assert!(state.path().join("roaming").read_dir().unwrap().count() >= 1);

    // Adoption over the socket, signed by the daemon's own identity.
    let adopt_dir = tempfile::tempdir().unwrap();
    std::fs::write(adopt_dir.path().join("x.txt"), b"1").unwrap();
    let path_s = adopt_dir.path().to_string_lossy().to_string();
    let (_, env) = signed_grant(&d.identity().signing_key(), &path_s);
    let resp = send_daemon_request(
        &sock,
        &DaemonControlReq::AdoptPath {
            host_path: path_s.clone(),
            grant_cbor: minicbor::to_vec(&env).unwrap(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(resp, DaemonControlResp::Adopted { .. }), "{resp:?}");
    std::fs::write(adopt_dir.path().join("y.txt"), b"2").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(150));
    let resp = send_daemon_request(&sock, &DaemonControlReq::AdoptWatch { host_path: path_s })
        .await
        .unwrap();
    match resp {
        DaemonControlResp::Mutations(m) => assert!(m.iter().any(|p| p == "y.txt"), "{m:?}"),
        other => panic!("unexpected watch resp: {other:?}"),
    }
    let resp = send_daemon_request(&sock, &DaemonControlReq::HostPreemptPoll)
        .await
        .unwrap();
    assert!(matches!(resp, DaemonControlResp::PreemptSignals(_)), "{resp:?}");

    d.shutdown();
}
