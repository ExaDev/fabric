//! Bounds the steps of a test that waits for other processes.

use std::fmt::Debug;
use std::future::Future;
use std::time::Duration;

use tokio::time::timeout;

/// How long one request to a daemon may take in a test that boots microVMs. No test gives a step of its own longer.
pub const STEP_LIMIT: Duration = Duration::from_secs(300);

/// What `fabricd` gets as `--guest-agent-limit` on an emulated host. It ends before the request that waits for the guest does, so that the test says what the guest printed.
pub const EMULATED_GUEST_LIMIT: &str = "240";

/// Wait for `step` for at most `limit`. A test that waits without a limit stops its whole job, and what it had printed is lost with it.
///
/// # Panics
///
/// When `step` does not end in time. The message has `name`.
pub async fn ends_within<T>(limit: Duration, name: &impl Debug, step: impl Future<Output = T>) -> T {
    timeout(limit, step).await.unwrap_or_else(|_| panic!("this step did not end within {limit:?}: {name:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_step_that_does_not_end_fails_with_its_name() {
        assert_eq!(ends_within(STEP_LIMIT, &"short", async { 7 }).await, 7);

        let endless = ends_within(Duration::from_millis(1), &"wait for ever", std::future::pending::<()>());
        let failed = tokio::spawn(endless).await.unwrap_err().into_panic();
        let message = failed.downcast_ref::<String>().unwrap();
        assert!(message.contains("wait for ever"), "{message}");
    }
}
