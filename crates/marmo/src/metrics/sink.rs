//! Optional metrics sink boundary.

use super::event::MetricEvent;

/// Receives metrics events from every connection.
pub trait MetricsSink: Send + Sync {
    /// Records one event. Implementations must not block the connection path.
    fn record(&self, event: &MetricEvent<'_>);
}
