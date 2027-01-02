//! Four daemons that hold shares of the secret of a route, one of which is revoked.

use super::*;

use fabric_proxy::egress::Injection;

use crate::daemon::tests::enrolled_pair;
use crate::enrolment::tests::{enrol_for, revoke_for};

const SECRET: &[u8] = b"made-up-credential";
const OWNER: &str = "alice";

/// Two pairs of daemons, each of them a peer of all others. The first two have the route in the tests below.
async fn four(dir: &Path) -> [FabricDaemon; 4] {
    let elsewhere = dir.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let [a, b] = enrolled_pair(dir).await;
    let [c, d] = enrolled_pair(&elsewhere).await;
    for far in [&c, &d] {
        for near in [&a, &b] {
            near.enroll_peer(far.identity().host_id).await.unwrap();
            far.enroll_peer(near.identity().host_id).await.unwrap();
            far.join_peer(&near.listen_addr().to_string()).await.unwrap();
        }
    }
    [a, b, c, d]
}

fn id(daemon: &FabricDaemon) -> HostId {
    daemon.identity().host_id
}

fn ids(daemons: &[&FabricDaemon]) -> BTreeSet<HostId> {
    daemons.iter().map(|daemon| id(daemon)).collect()
}

fn route(gateway: &FabricDaemon) -> Route {
    Route::Egress(EgressRoute {
        name: "forge".into(),
        server: "forge.example".into(),
        base_path: String::new(),
        injection: Injection::Bearer,
        vms: BTreeSet::from(["builder".to_owned()]),
        gateways: ids(&[gateway]),
        agent: None,
    })
}

/// Put [`route`] on `keeper`, with a secret that `threshold` of `holders` have to open.
async fn put(keeper: &FabricDaemon, gateway: &FabricDaemon, threshold: u16, holders: &[&FabricDaemon]) {
    let secret = RouteSecret { value: Secret(SECRET.into()), threshold, holders: ids(holders) };
    assert_eq!(keeper.put_route(route(gateway), Some(secret)).await.unwrap(), Vec::<String>::new());
}

async fn enrol_all(control: &FabricDaemon, machines: &[&FabricDaemon]) {
    for machine in machines {
        enrol_for(control, machine, OWNER).await;
    }
}

fn state(keeper: &FabricDaemon) -> VaultState {
    let mut states = keeper.routes.vault_states().unwrap();
    assert_eq!(states.len(), 1);
    states.remove(0)
}

fn stored(daemon: &FabricDaemon) -> StoredRoute {
    daemon.routes.load(&route(daemon).key()).unwrap().unwrap()
}

/// The epochs of the shares that `daemon` has.
fn epochs(daemon: &FabricDaemon) -> Vec<u64> {
    stored(daemon).shares.iter().map(VaultShare::epoch).collect()
}

#[tokio::test]
async fn a_revoked_holder_has_a_share_of_a_sharing_that_nobody_else_has() {
    let tmp = tempfile::tempdir().unwrap();
    let [keeper, gateway, holder, stolen] = &four(tmp.path()).await;
    enrol_all(keeper, &[keeper, gateway, holder, stolen]).await;
    // The gateway is no holder.
    put(keeper, gateway, 2, &[keeper, holder, stolen]).await;
    // A revocation right after this has to find it. The watch has not run yet, as this thread is the only one.
    let vault_id = stored(keeper).record.secret.unwrap().sharing.vault_id;
    assert!(locked(&keeper.routes.resharing.kept).registry.sharing(&vault_id).is_some());
    keeper.settle_vaults().await.unwrap();
    let first = VaultState {
        key: route(gateway).key(),
        epoch: 1,
        threshold: 2,
        holders: ids(&[keeper, holder, stolen]),
        without_share: BTreeSet::new(),
        problem: None,
    };
    assert_eq!(state(keeper), first);

    revoke_for(keeper, id(stolen), OWNER).await;
    assert!(!keeper.settle_vaults().await.unwrap(), "{:?}", state(keeper));
    assert_eq!(state(keeper), VaultState { epoch: 2, holders: ids(&[keeper, holder]), ..first });
    for daemon in [keeper, holder] {
        assert_eq!(epochs(daemon), [2], "the old share is deleted");
    }
    assert_eq!(epochs(stolen), [1]);
    assert_eq!(gateway.open_route_secret(&route(gateway)).await.unwrap().as_slice(), SECRET);

    let reopened = RouteStore::open(&keeper.config.state_dir).unwrap();
    assert_eq!(reopened.vault_states().unwrap(), [state(keeper)], "a restart goes on from here");
}

#[tokio::test]
async fn no_holder_keeps_an_old_share_even_if_it_opens_nothing_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let all = &four(tmp.path()).await;
    let [keeper, holder, other, stolen] = all;
    enrol_all(keeper, &all.each_ref()).await;
    put(keeper, keeper, 3, &all.each_ref()).await;
    revoke_for(keeper, id(stolen), OWNER).await;
    assert!(!keeper.settle_vaults().await.unwrap(), "{:?}", state(keeper));
    // Once two of them have deleted theirs, the two that are left do not open the secret.
    for daemon in [keeper, holder, other] {
        assert_eq!(epochs(daemon), [2]);
    }

    // A share that is left of an attempt which was given up goes when the keeper asks for it.
    let mut with_another = stored(holder);
    with_another.shares.extend(stored(stolen).shares);
    holder.routes.write(&with_another).unwrap();
    assert_eq!(epochs(holder), [2, 1]);
    let vault_id = with_another.record.secret.unwrap().sharing.vault_id;
    let purge = ReshareStep::Purge { key: route(keeper).key(), vault_id, epoch: 1 };
    holder.answer_reshare_step(id(keeper), &encode(&purge).unwrap()).await.unwrap();
    assert_eq!(epochs(holder), [2]);
}

#[tokio::test]
async fn a_holder_that_was_not_reached_gets_its_share_later() {
    let tmp = tempfile::tempdir().unwrap();
    let [keeper, holder, away, stolen] = &four(tmp.path()).await;
    enrol_all(keeper, &[keeper, holder, away, stolen]).await;
    put(keeper, keeper, 2, &[keeper, holder, away, stolen]).await;
    // It refuses every frame of the keeper from now on.
    away.authorized_peers.change(|known| known.remove(&id(keeper))).await.unwrap();

    revoke_for(keeper, id(stolen), OWNER).await;
    for _ in 0..2 {
        assert!(keeper.settle_vaults().await.unwrap(), "it is tried again");
        let state = state(keeper);
        assert_eq!((state.epoch, state.without_share), (2, ids(&[away])), "the others do not wait");
        assert!(state.problem.is_some());
        assert_eq!((epochs(holder), epochs(away)), (vec![2], vec![1]));
        assert_eq!(keeper.open_route_secret(&route(keeper)).await.unwrap().as_slice(), SECRET);
    }

    away.authorized_peers.change(|known| known.insert(id(keeper))).await.unwrap();
    assert!(!keeper.settle_vaults().await.unwrap(), "{:?}", state(keeper));
    let state = state(keeper);
    assert_eq!((state.epoch, state.without_share, state.problem), (3, BTreeSet::new(), None));
    for daemon in [keeper, holder, away] {
        assert_eq!(epochs(daemon), [3]);
    }
    assert_eq!(keeper.open_route_secret(&route(keeper)).await.unwrap().as_slice(), SECRET);
}

#[tokio::test]
async fn a_holder_deals_only_for_the_keeper_and_only_to_holders() {
    let tmp = tempfile::tempdir().unwrap();
    let [keeper, holder, other, outsider] = &four(tmp.path()).await;
    enrol_all(keeper, &[keeper, holder, other, outsider]).await;
    put(keeper, keeper, 2, &[keeper, holder, other]).await;
    keeper.settle_vaults().await.unwrap();
    let vault_id = stored(keeper).record.secret.unwrap().sharing.vault_id;
    let owners = keeper.machine_owners.lock().await.clone();
    // On a copy of the record, so the keeper itself does nothing.
    let begin = |joining: &[&FabricDaemon]| {
        let mut registry = locked(&keeper.routes.resharing.kept).registry.clone();
        let change = VaultReshareChange { joining: ids(joining), ..Default::default() };
        keeper.control.begin_reshare(&mut registry, &owners, vault_id, &change).unwrap()
    };
    let deal = |joining: &[&FabricDaemon]| {
        encode(&ReshareStep::Deal { key: route(keeper).key(), reshare: begin(joining) }).unwrap()
    };

    let refused = holder.answer_reshare_step(id(keeper), &deal(&[outsider])).await;
    assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("recipient")), "{refused:?}");
    let refused = holder.answer_reshare_step(id(other), &deal(&[])).await;
    assert!(matches!(&refused, Err(FabricError::Denied(why)) if why.contains("keep")), "{refused:?}");
    holder.answer_reshare_step(id(keeper), &deal(&[])).await.unwrap();

    let (_, dealt) = stored(other).shares[0].deal(&begin(&[]), &other.identity().signing_key()).unwrap();
    for sub_share in dealt {
        let copy = VaultSubShare::from_cbor(&sub_share.to_cbor().unwrap()).unwrap();
        let key = route(keeper).key();
        assert!(holder.take_sub_share(id(keeper), &key, copy).is_err(), "from another host than its dealer");
        let is_for_it = sub_share.recipient() == id(holder);
        assert_eq!(holder.take_sub_share(id(other), &key, sub_share).is_ok(), is_for_it);
    }
}

#[tokio::test]
async fn what_no_new_sharing_can_mend_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let [keeper, holder, stolen, unowned] = &four(tmp.path()).await;
    enrol_all(keeper, &[keeper, holder, stolen]).await;

    put(keeper, keeper, 1, &[keeper, unowned]).await;
    keeper.settle_vaults().await.unwrap();
    let problem = state(keeper).problem.unwrap();
    assert!(problem.contains("nobody owns"), "{problem}");

    put(keeper, keeper, 1, &[holder, stolen]).await;
    keeper.settle_vaults().await.unwrap();
    assert_eq!(state(keeper).problem, None);
    revoke_for(keeper, id(stolen), OWNER).await;
    assert!(!keeper.settle_vaults().await.unwrap(), "trying again does not help");
    let problem = state(keeper).problem.unwrap();
    assert!(problem.contains("new secret"), "{problem}");
}

#[tokio::test]
async fn the_vault_of_a_route_is_kept_where_the_route_was_put_last() {
    let tmp = tempfile::tempdir().unwrap();
    let [a, b] = &enrolled_pair(tmp.path()).await;
    put(a, a, 2, &[a, b]).await;
    assert_eq!((state(a).epoch, b.routes.vault_states().unwrap()), (1, Vec::new()));
    put(b, a, 2, &[a, b]).await;
    assert_eq!((state(b).epoch, a.routes.vault_states().unwrap()), (1, Vec::new()));
    assert_eq!(a.remove_route(&route(a).key()).await.unwrap(), Vec::<String>::new());
    assert_eq!(b.routes.vault_states().unwrap(), []);
}
