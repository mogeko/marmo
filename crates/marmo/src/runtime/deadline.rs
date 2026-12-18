//! Absolute deadlines for connection handshakes.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, timeout_at};

use crate::metrics::{MetricEvent, Metrics};

/// A fixed point in time, shared by every phase of one handshake.
#[derive(Clone)]
pub(crate) struct Deadline {
    at: Instant,
    metrics: Arc<Metrics>,
}

/// The deadline passed before the wrapped future finished.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Elapsed;

impl Deadline {
    /// Starts a deadline `timeout` from now.
    pub(crate) fn after(timeout: Duration, metrics: Arc<Metrics>) -> Self {
        Self {
            at: Instant::now() + timeout,
            metrics,
        }
    }

    /// Runs `future` until it completes or this deadline expires.
    pub(crate) async fn run<F>(&self, future: F) -> Result<F::Output, Elapsed>
    where
        F: Future,
    {
        match timeout_at(self.at, future).await {
            Ok(value) => Ok(value),
            Err(_) => {
                self.metrics.record(MetricEvent::HandshakeTimeout {
                    inbound: None,
                    network: None,
                    protocol: None,
                });
                Err(Elapsed)
            }
        }
    }
}

/// Waits for `limit` without activity, or forever when the limit is disabled.
///
/// Each successful payload in either direction calls `notify_one`, which
/// restarts the wait. This is the shared UDP association idle rule of
/// ADR-0015.
/// Returns `true` when the limit expired, or `false` when activity arrived.
pub(crate) async fn wait_for_activity(limit: Option<Duration>, activity: &Notify) -> bool {
    match limit {
        Some(limit) => {
            tokio::select! {
                _ = tokio::time::sleep(limit) => true,
                _ = activity.notified() => false,
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Metrics;

    #[tokio::test(start_paused = true)]
    async fn deadline_expires_and_records_a_timeout() {
        let metrics = Arc::new(Metrics::new(None));
        let deadline = Deadline::after(Duration::from_millis(10), Arc::clone(&metrics));

        let result = deadline.run(std::future::pending::<()>()).await;

        assert_eq!(result, Err(Elapsed));
        assert_eq!(metrics.snapshot().timeouts_handshake, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_returns_the_value_before_expiry() {
        let metrics = Arc::new(Metrics::new(None));
        let deadline = Deadline::after(Duration::from_millis(10), metrics);

        assert_eq!(deadline.run(async { 7 }).await, Ok(7));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_activity_times_out_or_wakes() {
        let notify = Arc::new(Notify::new());
        assert!(wait_for_activity(Some(Duration::from_millis(10)), &notify).await);

        let notify = Arc::new(Notify::new());
        notify.notify_one();
        assert!(!wait_for_activity(Some(Duration::from_millis(10)), &notify).await);
    }
}
