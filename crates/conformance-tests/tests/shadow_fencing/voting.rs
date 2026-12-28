use std::time::Duration;

use fabric_schema::clock::BootTime;
use fabric_schema::shadow_timing::ShadowTiming;
use tempfile::tempdir;

use crate::wire::{Host, Renewal, Vote, Voter, start};

/// How often a shadow asks again.
const PAUSE: Duration = Duration::from_millis(20);
/// How often it asks before the test gives up, which is many times the silence that it has to wait for.
const TRIES: u32 = 500;

/// The thresholds that every host of a fabric uses.
fn timing() -> ShadowTiming {
    ShadowTiming::derive(800, 100).unwrap()
}

/// Longer than the silence after which a shadow may take over.
fn long_silence() -> Duration {
    Duration::from_millis(timing().t_shadow_promote_ms + 100)
}

/// The session `mig_id` of the VM `vm_name`, of which `shadow` has the last epoch.
pub fn session(vm_name: &str, mig_id: &str, shadow: &Host) -> Renewal {
    Renewal {
        vm_name: vm_name.into(),
        mig_id: mig_id.into(),
        shadow: shadow.id(),
        committed_epoch: 2,
        fencing_token: 1,
        sent_boot_ms: 0,
        writable_layer2: false,
    }
}

/// Ask until the voter lets `shadow` take over.
async fn taken_over(shadow: &Host, voter: &Voter, session: &Renewal) -> Vote {
    for _ in 0..TRIES {
        let vote = shadow.take_over(voter, session);
        if vote.granted {
            return vote;
        }
        tokio::time::sleep(PAUSE).await;
    }
    panic!("the shadow never takes over");
}

/// A primary stops its VM some time after the last renewal that was granted. A voter that lets the shadow go on before then has two of them write.
#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_takes_over_only_after_the_silence_that_stops_its_primary() {
    let dir = tempdir().unwrap();
    let (primary, shadow) = (Host::new(1), Host::new(2));
    let daemon = start(dir.path(), &[&primary, &shadow]).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", &shadow);
    let mut renewals = primary.renewals(&voter);

    let begun = BootTime::now();
    let mut renewed_at = begun;
    let mut is_over = false;
    // The session lasts longer than the silence would, so a voter that counts from its beginning is found out.
    while !is_over && BootTime::now().saturating_sub_ms(begun) < 2 * timing().t_shadow_promote_ms {
        let sent = BootTime::now();
        assert!(renewals.renew(&session).unwrap().granted);
        renewed_at = sent;
        is_over = shadow.take_over(&voter, &session).granted;
        if !is_over {
            tokio::time::sleep(Duration::from_millis(timing().renewal_interval_ms)).await;
        }
    }
    if !is_over {
        taken_over(&shadow, &voter, &session).await;
    }
    // Both ends are read outside the time that the voter saw, so a slow machine only adds to it.
    let silence_ms = BootTime::now().saturating_sub_ms(renewed_at);
    assert!(silence_ms >= timing().t_shadow_promote_ms, "after a silence of {silence_ms} ms");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_primary_that_was_replaced_never_gets_its_lease_back() {
    let dir = tempdir().unwrap();
    let (primary, shadow, other) = (Host::new(1), Host::new(2), Host::new(3));
    let hosts = [&primary, &shadow, &other];
    let daemon = start(dir.path(), &hosts).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", &shadow);
    assert!(primary.renewals(&voter).renew(&session).unwrap().granted);
    let promoted = taken_over(&shadow, &voter, &session).await;
    assert!(promoted.fencing_token > session.fencing_token, "{promoted:?}");

    let check = |voter: Voter| {
        let late = primary.renewals(&voter).renew(&session).unwrap();
        assert!(!late.granted, "{late:?}");
        // A witness knows only that it voted for the shadow, and not that the shadow runs.
        assert!(!late.superseded, "{late:?}");
        let ended = primary.end(&voter, &session, primary.id());
        assert!(!ended.granted, "{ended:?}");
        let third = other.take_over(&voter, &session);
        assert!(!third.granted, "{third:?}");
        // The answer may be lost on its way, so the shadow gets the same one again.
        let again = shadow.take_over(&voter, &session);
        assert!(again.granted, "{again:?}");
        assert_eq!(again.fencing_token, promoted.fencing_token);
    };
    check(voter);
    // A voter that forgot its vote could give the next one to the other side.
    daemon.shutdown();
    drop(daemon);
    let daemon = start(dir.path(), &hosts).await;
    check(Voter::of(&daemon));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_its_primary_ended_has_no_shadow_to_take_over() {
    let dir = tempdir().unwrap();
    let hosts = [&Host::new(1), &Host::new(2)];
    let [primary, shadow] = hosts;
    let daemon = start(dir.path(), &hosts).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", shadow);
    let mut renewals = primary.renewals(&voter);
    assert!(renewals.renew(&session).unwrap().granted);
    assert!(primary.end(&voter, &session, primary.id()).granted);

    let late = renewals.renew(&session).unwrap();
    assert!(!late.granted, "a renewal that arrives late begins the session again: {late:?}");
    tokio::time::sleep(long_silence()).await;
    let vote = shadow.take_over(&voter, &session);
    assert!(!vote.granted, "{}", vote.reason);

    daemon.shutdown();
    drop(daemon);
    let daemon = start(dir.path(), &hosts).await;
    tokio::time::sleep(long_silence()).await;
    let vote = shadow.take_over(&Voter::of(&daemon), &session);
    assert!(!vote.granted, "{}", vote.reason);
}

/// Without an epoch there is nothing to go on from, so the VM would begin again beside the one that runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_without_an_epoch_does_not_take_over() {
    let dir = tempdir().unwrap();
    let (primary, shadow) = (Host::new(1), Host::new(2));
    let daemon = start(dir.path(), &[&primary, &shadow]).await;
    let voter = Voter::of(&daemon);
    let with_epoch = session("app", "first", &shadow);
    let without = Renewal { committed_epoch: 0, ..with_epoch.clone() };
    let mut renewals = primary.renewals(&voter);
    assert!(renewals.renew(&without).unwrap().granted);
    tokio::time::sleep(long_silence()).await;
    let vote = shadow.take_over(&voter, &without);
    assert!(!vote.granted, "{}", vote.reason);

    assert!(renewals.renew(&with_epoch).unwrap().granted);
    taken_over(&shadow, &voter, &with_epoch).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_host_decides_for_another() {
    let dir = tempdir().unwrap();
    let (primary, shadow, other) = (Host::new(1), Host::new(2), Host::new(3));
    let daemon = start(dir.path(), &[&primary, &shadow, &other]).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", &shadow);
    assert!(primary.renewals(&voter).renew(&session).unwrap().granted);
    tokio::time::sleep(long_silence()).await;

    let patience = Duration::from_secs(30);
    for (what, vote) in [
        ("a promotion in the name of the shadow", other.ask_to_take_over(&voter, &session, shadow.id(), patience).unwrap()),
        ("a promotion of a host that is not the shadow", other.take_over(&voter, &session)),
        ("an end in the name of the primary", other.end(&voter, &session, primary.id())),
        ("an end by a host that is not the primary", other.end(&voter, &session, other.id())),
    ] {
        assert!(!vote.granted, "{what}: {vote:?}");
    }
    let renewal = other.renewals(&voter).renew(&session).unwrap();
    assert!(!renewal.granted, "{renewal:?}");
    // The silence was long enough for the one host that may.
    let vote = shadow.take_over(&voter, &session);
    assert!(vote.granted, "{}", vote.reason);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_primary_renews_no_lease_from_its_next_request_on() {
    let dir = tempdir().unwrap();
    let (primary, shadow, stranger) = (Host::new(1), Host::new(2), Host::new(3));
    let daemon = start(dir.path(), &[&primary, &shadow]).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", &shadow);
    let mut renewals = primary.renewals(&voter);
    assert!(renewals.renew(&session).unwrap().granted);

    daemon.revoke_peer(primary.id()).await.unwrap();
    assert!(renewals.renew(&session).is_err(), "its open connection still counts");
    assert!(primary.renewals(&voter).renew(&session).is_err());
    assert!(stranger.renewals(&voter).renew(&session).is_err());
    // Its lease runs out like that of a primary that is gone.
    taken_over(&shadow, &voter, &session).await;
}
