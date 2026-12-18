//! Connection, session, byte, timeout, and health metrics.
//!
//! `Instance` always keeps atomics so embedders can read a cheap snapshot.
//! An optional [`MetricsSink`] receives structured events without coupling the
//! library to a metrics backend. Metrics are scenario-based and are not a
//! one-for-one mirror of tracing events.

mod event;
mod observer;
mod registry;
mod sink;
mod snapshot;

pub use self::event::{
    BudgetKind, Carrier, CloseOutcome, DnsFailureReason, DnsTier, DropReason, MetricEvent,
    MigrationOutcome, OutboundFailureReason, ProtocolKind, RejectReason, RetireReason,
    RouteDecision, SessionKind, TaskScope,
};
pub use self::sink::MetricsSink;
pub use self::snapshot::MetricsSnapshot;

pub(crate) use self::observer::TransportObserverAdapter;
pub(crate) use self::registry::Metrics;

#[cfg(test)]
mod tests;
