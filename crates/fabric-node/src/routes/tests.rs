//! Two daemons that share the keys of the secrets of their routes, with real TLS on both sides of the fabric.

use super::*;

use std::sync::Arc;

use fabric_proxy::egress::Injection;
use fabric_schema::guest_rpc::{GuestFleetReq, GuestFleetResp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio_rustls::TlsAcceptor;

use crate::daemon::tests::{enrolled_pair, track_fake_vm};
use crate::daemon::{
    read_framed_bytes, send_daemon_request, write_framed_bytes, DaemonControlReq, DaemonControlResp,
};

#[path = "../../../fabric-proxy/tests/support/server.rs"]
pub(crate) mod server;
#[path = "../../../fabric-proxy/tests/support/mod.rs"]
pub(crate) mod support;

pub(crate) const CREDENTIAL: &str = "made-up-credential";
const VM: &str = "builder";

/// Start a server that answers every connection with 204 and hands over the request it got. Returns its port too.
async fn serve(authority: &support::Authority) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = (*server::server_config(authority, "localhost")).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(config));
    let (sender, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let mut stream = tls.accept(listener.accept().await.unwrap().0).await.unwrap();
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                request.push(char::from(stream.read_u8().await.unwrap()));
            }
            sender.send(request).unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    (port, received)
}

fn route(port: u16, gateway: &FabricDaemon) -> Route {
    Route::Egress(EgressRoute {
        name: "forge".into(),
        server: format!("localhost:{port}"),
        base_path: String::new(),
        injection: Injection::Bearer,
        vms: BTreeSet::from([VM.to_owned()]),
        gateways: BTreeSet::from([gateway.identity().host_id]),
        agent: None,
    })
}

fn forge() -> RouteKey {
    RouteKey { direction: Direction::Egress, name: "forge".into() }
}

/// `value`, which `threshold` of `holders` have to open.
fn secret(value: &[u8], threshold: u16, holders: &[FabricDaemon]) -> Option<RouteSecret> {
    let holders = holders.iter().map(|daemon| daemon.identity().host_id).collect();
    Some(RouteSecret { value: Secret(value.into()), threshold, holders })
}

/// A route on `gateway`, with a credential that both hosts of `pair` have to open.
fn put(route: Route, pair: &[FabricDaemon; 2]) -> DaemonControlReq {
    DaemonControlReq::ProxyRoutePut { route, secret: secret(CREDENTIAL.as_bytes(), 2, pair) }
}

async fn control(daemon: &FabricDaemon, request: &DaemonControlReq) -> DaemonControlResp {
    send_daemon_request(daemon.socket_path(), request).await.unwrap()
}

fn reached_all() -> DaemonControlResp {
    DaemonControlResp::ProxyRouteChanged { unreached: Vec::new() }
}

/// What the VM `vm_id_hex` of `daemon` gets when it asks its gateway for `/forge/a`.
pub(crate) async fn ask_as(daemon: &FabricDaemon, vm_id_hex: &str) -> String {
    let (mut guest, host) = UnixStream::pair().unwrap();
    let request = minicbor::to_vec(GuestFleetReq::EgressStream).unwrap();
    let serving = daemon.serve_guest_fleet_unix_stream(Some(vm_id_hex), host);
    let asking = async {
        write_framed_bytes(&mut guest, &request).await.unwrap();
        let answer = read_framed_bytes(&mut guest).await.unwrap();
        let answer: GuestFleetResp = minicbor::decode(&answer).unwrap();
        assert_eq!(answer, GuestFleetResp::StreamReady);
        guest
            .write_all(b"GET /forge/a HTTP/1.1\r\nhost: gateway\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        guest.read_to_string(&mut answer).await.unwrap();
        answer
    };
    let (served, answer) = tokio::join!(serving, asking);
    served.unwrap();
    answer
}

pub(crate) fn files_below(dir: &Path) -> Vec<Vec<u8>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_below(&path));
        } else if path.is_file() {
            files.push(fs::read(path).unwrap());
        }
    }
    files
}

#[tokio::test]
async fn a_request_of_a_microvm_gets_a_credential_that_no_host_has_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let pair = &enrolled_pair(tmp.path()).await;
    let [gateway, holder] = pair;
    let authority = support::Authority::new();
    let (port, mut requests) = serve(&authority).await;
    gateway.egress_roots.set(authority.roots()).unwrap();
    // Any host can take the request, not only the gateway.
    assert_eq!(control(holder, &put(route(port, gateway), pair)).await, reached_all());

    let unused = tmp.path().join("no-agent.sock");
    let vm = track_fake_vm(gateway, [1; 16], Some(VM), unused.clone()).await;
    let answer = ask_as(gateway, &vm).await;
    assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
    assert!(!answer.contains(CREDENTIAL));
    let sent = requests.recv().await.unwrap();
    assert!(sent.contains(&format!("authorization: Bearer {CREDENTIAL}\r\n")), "{sent}");

    let files = files_below(tmp.path());
    assert!(!files.is_empty());
    let has_credential = |file: &Vec<u8>| file.windows(CREDENTIAL.len()).any(|part| part == CREDENTIAL.as_bytes());
    assert!(!files.iter().any(has_credential), "a host has the credential on its disk");

    // The holder is no gateway, and another VM has no grant.
    holder.egress_roots.set(authority.roots()).unwrap();
    let on_holder = track_fake_vm(holder, [2; 16], Some(VM), unused.clone()).await;
    let fork = track_fake_vm(gateway, [3; 16], Some("builder-fork"), unused).await;
    for (daemon, vm) in [(holder, on_holder), (gateway, fork)] {
        let answer = ask_as(daemon, &vm).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    }

    // Without the other holder there are too few shares.
    gateway.revoke_peer(holder.identity().host_id).await.unwrap();
    let answer = ask_as(gateway, &vm).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(requests.try_recv().is_err(), "a request was sent without the credential");
}

/// An agent at `socket` that has the credential for one server, and hands over the requests that it gets.
fn serve_agent(socket: &Path) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let listener = UnixListener::bind(socket).unwrap();
    let (sender, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).await.unwrap();
            sender.send(request).unwrap();
            let answer = format!("username=git\npassword={CREDENTIAL}\n");
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    received
}

#[tokio::test]
async fn a_request_of_a_microvm_gets_the_credential_that_an_agent_of_the_host_has() {
    let tmp = tempfile::tempdir().unwrap();
    let pair = &enrolled_pair(tmp.path()).await;
    let [gateway, peer] = pair;
    let authority = support::Authority::new();
    let (port, mut requests) = serve(&authority).await;
    gateway.egress_roots.set(authority.roots()).unwrap();
    let with_agent = |on: &FabricDaemon| {
        let Route::Egress(route) = route(port, on) else { unreachable!() };
        Route::Egress(EgressRoute { agent: Some("work-git".into()), ..route })
    };
    let put = |route| DaemonControlReq::ProxyRoutePut { route, secret: None };
    let refused = |answer: DaemonControlResp| matches!(answer, DaemonControlResp::Error { .. });

    assert!(refused(control(gateway, &put(with_agent(gateway))).await), "the host adopted no agent yet");
    let socket = tmp.path().join("agent.sock");
    let mut asked = serve_agent(&socket);
    let adopt = |socket| DaemonControlReq::AdoptAgent { name: "work-git".into(), socket };
    let path = socket.to_str().unwrap().to_owned();
    assert_eq!(control(gateway, &adopt(Some(path.clone()))).await, DaemonControlResp::Ack);
    assert_eq!(control(gateway, &put(with_agent(gateway))).await, reached_all());

    let vm = track_fake_vm(gateway, [1; 16], Some(VM), tmp.path().join("no-guest.sock")).await;
    let answer = ask_as(gateway, &vm).await;
    assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
    let sent = requests.recv().await.unwrap();
    assert!(sent.contains(&format!("authorization: Bearer {CREDENTIAL}\r\n")), "{sent}");
    let request = asked.recv().await.unwrap();
    assert!(request.contains(&format!("protocol=https\nhost=localhost:{port}\n")), "{request}");
    let has_credential = |file: &Vec<u8>| file.windows(CREDENTIAL.len()).any(|part| part == CREDENTIAL.as_bytes());
    assert!(!files_below(tmp.path()).iter().any(has_credential), "a host has the credential on its disk");

    // A secret beside the agent, and a peer that wants the agent of another host, are refused.
    let both = DaemonControlReq::ProxyRoutePut {
        route: with_agent(gateway),
        secret: secret(CREDENTIAL.as_bytes(), 1, &pair[..1]),
    };
    assert!(refused(control(gateway, &both).await));
    assert_eq!(control(peer, &adopt(Some(path))).await, DaemonControlResp::Ack);
    let answer = control(peer, &put(with_agent(gateway))).await;
    // The gateway refuses the route as well, but only this refusal comes before any host is told of it.
    let DaemonControlResp::Error { message } = &answer else { panic!("{answer:?}") };
    assert!(message.contains("is made on the host that has the agent"), "{message}");
    assert!(peer.routes.load(&forge()).unwrap().is_none(), "the peer kept a route that it could not make");
    let record = RouteRecord { route: with_agent(gateway), secret: None };
    let stored = StoredRoute { record, shares: Vec::new(), keeper: peer.identity.host_id };
    let change = VaultChange::Store(Box::new(stored));
    let stored = peer.change_route_of(&peer.resolve_target_peer("a").await.unwrap(), &change).await;
    let Err(FabricError::Denied(why)) = &stored else { panic!("{stored:?}") };
    assert!(why.contains("a peer cannot use an agent of this host"), "{why}");

    assert_eq!(control(gateway, &adopt(None)).await, DaemonControlResp::Ack);
    let answer = ask_as(gateway, &vm).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(requests.try_recv().is_err(), "a request was sent without the credential");
}

#[tokio::test]
async fn a_share_is_given_only_to_a_gateway_of_the_route_as_it_is_now() {
    let tmp = tempfile::tempdir().unwrap();
    let pair = &enrolled_pair(tmp.path()).await;
    let [gateway, holder] = pair;
    assert_eq!(control(gateway, &put(route(1, gateway), pair)).await, reached_all());

    let ask = |daemon: &FabricDaemon, from: &FabricDaemon, vault_id, epoch| {
        let request = ShareRequest {
            key: forge(),
            vault_id,
            epoch,
            public_key: MessageKey::new().unwrap().public_key().to_vec(),
        };
        daemon.give_share(from.identity().host_id, &encode(&request).unwrap())
    };
    let VaultSharing { vault_id, epoch, .. } =
        holder.routes.load(&forge()).unwrap().unwrap().record.secret.unwrap().sharing;
    assert!(ask(holder, gateway, vault_id, epoch).is_ok());
    assert!(ask(gateway, holder, vault_id, epoch).is_err(), "the holder is no gateway");
    assert!(ask(holder, gateway, VaultId([0; 16]), epoch).is_err(), "another version of the route");
    assert!(ask(holder, gateway, vault_id, epoch + 1).is_err(), "another sharing");
}

#[tokio::test]
async fn a_wrong_share_of_a_holder_is_made_up_for_by_the_next() {
    let tmp = tempfile::tempdir().unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let [gateway, near] = &enrolled_pair(tmp.path()).await;
    let [far, _] = &enrolled_pair(&elsewhere).await;
    gateway.enroll_peer(far.identity().host_id).await.unwrap();
    far.enroll_peer(gateway.identity().host_id).await.unwrap();
    far.join_peer(&gateway.listen_addr().to_string()).await.unwrap();

    let hosts: BTreeSet<_> = [gateway, near, far].map(|daemon| daemon.identity().host_id).into();
    let route = route(1, gateway);
    let put = DaemonControlReq::ProxyRoutePut {
        route: route.clone(),
        secret: Some(RouteSecret { value: Secret(CREDENTIAL.into()), threshold: 2, holders: hosts.clone() }),
    };
    assert_eq!(control(gateway, &put).await, reached_all());

    // The gateway has a share of its own and asks the others in the order of their ids.
    let mut asked = [near, far];
    asked.sort_by_key(|daemon| daemon.identity().host_id);
    let vault_id = gateway.routes.load(&forge()).unwrap().unwrap().record.secret.unwrap().sharing.vault_id;
    let (_, _, foreign) = create_vault(vault_id, 2, &hosts).unwrap();
    let store = |daemon: &FabricDaemon, share: &VaultShare| {
        let mut stored = daemon.routes.load(&forge()).unwrap().unwrap();
        stored.shares = vec![VaultShare::from_cbor(&share.to_cbor().unwrap()).unwrap()];
        daemon.routes.apply(&VaultChange::Store(Box::new(stored)), daemon.identity().host_id).unwrap();
    };
    let foreign = foreign.iter().find(|share| share.holder() == asked[0].identity().host_id).unwrap();
    let of_gateway = gateway.routes.load(&forge()).unwrap().unwrap().shares.remove(0);
    for wrong in [foreign, &of_gateway] {
        store(asked[0], wrong);
        assert_eq!(gateway.open_route_secret(&route).await.unwrap().as_slice(), CREDENTIAL.as_bytes());
    }

    store(asked[0], foreign);
    store(asked[1], &of_gateway);
    let refusal = gateway.open_route_secret(&route).await.unwrap_err().to_string();
    assert!(refusal.contains("does not match the commitments") && refusal.contains("share of another"), "{refusal}");
}

#[tokio::test]
async fn a_route_that_is_removed_or_moved_leaves_nothing_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let pair = &enrolled_pair(tmp.path()).await;
    let [a, b] = pair;
    let both = route(1, a);
    assert_eq!(control(a, &put(both.clone(), pair)).await, reached_all());
    for daemon in pair {
        assert_eq!(control(daemon, &DaemonControlReq::ProxyRoutes).await, DaemonControlResp::ProxyRoutes(vec![both.clone()]));
    }

    let alone = DaemonControlReq::ProxyRoutePut {
        route: both.clone(),
        secret: secret(CREDENTIAL.as_bytes(), 1, &pair[..1]),
    };
    assert_eq!(control(a, &alone).await, reached_all());
    assert!(b.routes.load(&forge()).unwrap().is_none());

    assert_eq!(control(a, &put(both, pair)).await, reached_all());
    let remove = DaemonControlReq::ProxyRouteRemove { key: forge() };
    assert_eq!(control(b, &remove).await, reached_all());
    for daemon in pair {
        assert_eq!(daemon.routes.routes().unwrap(), []);
    }
}

#[tokio::test]
async fn a_change_that_is_sent_again_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(tmp.path()).await;
    let between = Between { from: a.identity().host_id, to: b.identity().host_id };
    let change = encode(&VaultChange::Remove(forge())).unwrap();
    let key = b.offer_vault_key(between.from).unwrap();
    let message = encode(&EncryptedMessage::new(&key, between, &change).unwrap()).unwrap();
    b.take_vault_change(between.from, &message).await.unwrap();
    assert!(b.take_vault_change(between.from, &message).await.is_err());
    b.offer_vault_key(between.from).unwrap();
    assert!(b.take_vault_change(between.from, &message).await.is_err(), "it was for another key");
}

#[tokio::test]
async fn a_session_that_joins_and_a_change_of_a_route_do_not_use_the_key_of_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(tmp.path()).await;
    let peer = a.peers.lock().await[&b.identity().host_id].clone();
    // A new share of a route goes the same way as this change.
    let change = VaultChange::Remove(forge());
    // Both start on this one thread, so without the lock both have asked for a key before either sends, and the second key takes the place of the first.
    let (joined, changed) = tokio::join!(a.create_session_vault([0xab; 16]), a.change_route_of(&peer, &change));
    joined.unwrap();
    changed.unwrap();
}

#[tokio::test]
async fn an_older_peer_is_not_given_a_share() {
    let tmp = tempfile::tempdir().unwrap();
    let pair = &enrolled_pair(tmp.path()).await;
    let [a, b] = pair;
    for peer in a.peers.lock().await.values_mut() {
        peer.meta.capabilities = None;
    }
    let answer = control(a, &put(route(1, a), pair)).await;
    assert!(
        matches!(&answer, DaemonControlResp::Error { message } if message.contains("proxy_routes")),
        "{answer:?}"
    );
    assert!(b.routes.load(&forge()).unwrap().is_none());
}

#[test]
fn a_secret_is_not_in_the_debug_form_of_a_request() {
    let shown = format!("{:?}", Secret(CREDENTIAL.into()));
    assert_eq!(shown, "Secret(18 bytes)");
}
