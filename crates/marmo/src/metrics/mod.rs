//! Connection, byte, timeout, and health counters.
//!
//! `Instance` always keeps atomics so embedders can read a cheap snapshot.
//! An optional [`MetricsSink`] receives the same events without coupling the
//! library to a metrics backend.

mod event;
mod registry;
mod sink;
mod snapshot;

pub use self::event::MetricEvent;
pub use self::sink::MetricsSink;
pub use self::snapshot::MetricsSnapshot;

pub(crate) use self::registry::Metrics;

#[cfg(test)]
mod tests;
