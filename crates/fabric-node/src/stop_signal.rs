//! Tells tasks to end.

use std::sync::Arc;

use tokio::sync::watch;

/// A stop that lasts. Whoever waits for it after [`Self::stop`] sees it at once, which is not so for `tokio::sync::Notify`: its `notify_waiters` wakes only those that wait at that moment, so a loop that was busy with a connection never ended.
#[derive(Debug, Default)]
pub struct StopSignal(watch::Sender<bool>);

impl StopSignal {
    /// End the tasks that wait for this, now or later.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    /// Whether [`Self::stop`] was called.
    pub fn is_stopped(&self) -> bool {
        *self.0.borrow()
    }

    /// Return once [`Self::stop`] was called.
    pub async fn notified(&self) {
        let mut stopped = self.0.subscribe();
        // The wait fails only without a sender, which `self` holds.
        drop(stopped.wait_for(|stopped| *stopped).await);
    }

    /// [`Self::notified`] for a task that outlives the borrow.
    pub async fn notified_owned(self: Arc<Self>) {
        self.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_stop_reaches_those_that_wait_and_those_that_wait_later() {
        let signal = Arc::new(StopSignal::default());
        let waits = tokio::spawn(Arc::clone(&signal).notified_owned());
        tokio::task::yield_now().await;
        assert!(!waits.is_finished());
        signal.stop();
        let later = async {
            waits.await.unwrap();
            signal.notified().await;
            Arc::clone(&signal).notified_owned().await;
        };
        tokio::time::timeout(Duration::from_secs(10), later).await.expect("a stop lasts");
    }
}
