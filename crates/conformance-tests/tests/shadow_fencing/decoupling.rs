use std::io::ErrorKind;
use std::time::Duration;

use tempfile::tempdir;

use crate::voting::session;
use crate::wire::{Host, Voter, start};

/// More renewals than a primary sends before it stops its VM for want of an answer.
const RENEWALS: usize = 20;

/// A voter that is busy with anything else must still answer, or a busy witness would cost a healthy primary its lease. Here the only thread of the daemon does nothing at all for its peers, because the test never lets go of it.
#[tokio::test(flavor = "current_thread")]
async fn a_voter_renews_leases_while_nothing_else_of_it_gets_a_processor() {
    let dir = tempdir().unwrap();
    let (primary, shadow) = (Host::new(1), Host::new(2));
    let daemon = start(dir.path(), &[&primary, &shadow]).await;
    let voter = Voter::of(&daemon);
    let session = session("app", "first", &shadow);

    std::thread::scope(|scope| {
        let outside = scope.spawn(|| {
            // Without an answer to this, the daemon is as busy as the test means it to be.
            let other = shadow.ask_to_take_over(&voter, &session, shadow.id(), Duration::from_millis(100));
            let no_answer = other.expect_err("the daemon has no thread for this");
            assert!(matches!(no_answer.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{no_answer}");
            let mut renewals = primary.renewals(&voter);
            for _ in 0..RENEWALS {
                let vote = renewals.renew(&session).unwrap();
                assert!(vote.granted, "{}", vote.reason);
            }
        });
        // Joined on the thread of the daemon.
        outside.join().unwrap();
    });
    daemon.shutdown();
}
