//! Adapter from the transport aggregate observation port to `MetricEvent`.

use std::sync::Arc;
use std::time::Duration;

use marmo_transport::observe as transport;

use super::event::{
    BudgetKind, Carrier, CloseOutcome, DropReason, MetricEvent, MigrationOutcome, ProtocolKind,
    RejectReason, RetireReason, SessionKind,
};
use super::registry::Metrics;

pub(crate) struct TransportObserverAdapter {
    inbound: Arc<str>,
    metrics: Arc<Metrics>,
}

impl TransportObserverAdapter {
    pub(crate) fn new(inbound: Arc<str>, metrics: Arc<Metrics>) -> Self {
        Self { inbound, metrics }
    }
}

fn carrier(value: transport::Carrier) -> Carrier {
    match value {
        transport::Carrier::Tcp => Carrier::Tcp,
        transport::Carrier::Udp => Carrier::Udp,
        transport::Carrier::Http2 => Carrier::Http2,
        transport::Carrier::Http3 => Carrier::Http3,
        transport::Carrier::Quic => Carrier::Quic,
        transport::Carrier::Mux => Carrier::Mux,
        transport::Carrier::Xhttp => Carrier::Xhttp,
        transport::Carrier::WebSocket => Carrier::WebSocket,
        transport::Carrier::Tls => Carrier::Tls,
        transport::Carrier::Direct => Carrier::Direct,
        _ => Carrier::Xhttp,
    }
}

fn kind(value: transport::SessionKind) -> SessionKind {
    match value {
        transport::SessionKind::Stream => SessionKind::Stream,
        transport::SessionKind::Datagram => SessionKind::Datagram,
        transport::SessionKind::Association => SessionKind::Association,
        transport::SessionKind::PooledConnection => SessionKind::PooledConnection,
        transport::SessionKind::UdpSession => SessionKind::UdpSession,
        _ => SessionKind::Stream,
    }
}

fn reason(value: transport::RejectReason) -> RejectReason {
    match value {
        transport::RejectReason::SessionBudget => RejectReason::SessionBudget,
        transport::RejectReason::SessionMemoryBudget => RejectReason::SessionMemoryBudget,
        transport::RejectReason::SessionCap => RejectReason::SessionBudget,
        transport::RejectReason::Malformed => RejectReason::MalformedRequest,
        _ => RejectReason::Other,
    }
}

fn drop_reason(value: transport::DropReason) -> DropReason {
    match value {
        transport::DropReason::Oversize => DropReason::Oversize,
        transport::DropReason::BufferBudget => DropReason::BufferBudget,
        transport::DropReason::SessionCap => DropReason::SessionCap,
        transport::DropReason::NoSession => DropReason::NoSession,
        transport::DropReason::SendFailed => DropReason::SendFailed,
        transport::DropReason::DecodeError => DropReason::DecodeError,
        _ => DropReason::Other,
    }
}

fn outcome(value: transport::CloseOutcome) -> CloseOutcome {
    match value {
        transport::CloseOutcome::Normal => CloseOutcome::Normal,
        transport::CloseOutcome::Eof => CloseOutcome::Eof,
        transport::CloseOutcome::Cancelled => CloseOutcome::Cancelled,
        transport::CloseOutcome::Timeout => CloseOutcome::Timeout,
        transport::CloseOutcome::ProtocolError => CloseOutcome::ProtocolError,
        transport::CloseOutcome::IoError => CloseOutcome::IoError,
        transport::CloseOutcome::InternalFailure => CloseOutcome::InternalFailure,
        _ => CloseOutcome::Other,
    }
}

fn retire(value: transport::RetireReason) -> RetireReason {
    match value {
        transport::RetireReason::Idle => RetireReason::Idle,
        transport::RetireReason::Exhausted => RetireReason::Exhausted,
        transport::RetireReason::Reused => RetireReason::Reused,
        transport::RetireReason::Failed => RetireReason::Failed,
        transport::RetireReason::Shutdown => RetireReason::Shutdown,
        _ => RetireReason::Other,
    }
}

fn migration(value: transport::MigrationOutcome) -> MigrationOutcome {
    match value {
        transport::MigrationOutcome::Migrated => MigrationOutcome::Migrated,
        transport::MigrationOutcome::Fallback => MigrationOutcome::Fallback,
        transport::MigrationOutcome::Rejected => MigrationOutcome::Rejected,
        _ => MigrationOutcome::Rejected,
    }
}

fn budget(value: transport::BudgetKind) -> BudgetKind {
    match value {
        transport::BudgetKind::SessionMemory => BudgetKind::SessionMemory,
        transport::BudgetKind::OutboundConnection => BudgetKind::OutboundConnection,
        transport::BudgetKind::OutboundSession => BudgetKind::OutboundSession,
        transport::BudgetKind::TransportBuffer => BudgetKind::TransportBuffer,
        _ => BudgetKind::TransportBuffer,
    }
}

impl transport::TransportObserver for TransportObserverAdapter {
    fn record(&self, event: &transport::TransportEvent<'_>) {
        let inbound = Some(self.inbound.as_ref());
        let event = match *event {
            transport::TransportEvent::PoolConnectionOpened { carrier: c } => {
                MetricEvent::PoolConnectionOpened {
                    outbound: None,
                    protocol: Some(ProtocolKind::Xhttp),
                    carrier: carrier(c),
                }
            }
            transport::TransportEvent::PoolConnectionClosed {
                carrier: c,
                outcome: o,
            } => MetricEvent::PoolConnectionClosed {
                outbound: None,
                protocol: Some(ProtocolKind::Xhttp),
                carrier: carrier(c),
                outcome: outcome(o),
            },
            transport::TransportEvent::PoolConnectionRetired {
                carrier: c,
                reason: r,
            } => MetricEvent::PoolConnectionRetired {
                outbound: None,
                carrier: carrier(c),
                reason: retire(r),
            },
            transport::TransportEvent::SessionCreated {
                carrier: c,
                kind: k,
            } => MetricEvent::SessionAccepted {
                inbound,
                outbound: None,
                protocol: Some(ProtocolKind::Xhttp),
                carrier: carrier(c),
                kind: kind(k),
            },
            transport::TransportEvent::SessionReused {
                carrier: c,
                kind: k,
            } => MetricEvent::SessionReused {
                inbound,
                outbound: None,
                carrier: carrier(c),
                kind: kind(k),
            },
            transport::TransportEvent::SessionRejected {
                carrier: c,
                kind: k,
                reason: r,
            } => MetricEvent::SessionRejected {
                inbound,
                outbound: None,
                protocol: Some(ProtocolKind::Xhttp),
                carrier: carrier(c),
                kind: kind(k),
                reason: reason(r),
            },
            transport::TransportEvent::XhttpDrop { reason: r } => MetricEvent::XhttpDrop {
                inbound,
                outbound: None,
                reason: drop_reason(r),
            },
            transport::TransportEvent::XhttpExpired { kind: k } => MetricEvent::SessionClosed {
                inbound,
                outbound: None,
                protocol: Some(ProtocolKind::Xhttp),
                carrier: Carrier::Xhttp,
                kind: kind(k),
                outcome: CloseOutcome::Timeout,
                duration: Duration::ZERO,
            },
            transport::TransportEvent::XhttpMigration { outcome: o } => {
                MetricEvent::XhttpMigration {
                    inbound,
                    outbound: None,
                    outcome: migration(o),
                }
            }
            transport::TransportEvent::RelayFinished {
                client_to_remote,
                remote_to_client,
                ..
            } => MetricEvent::BytesRelayed {
                inbound,
                outbound: None,
                client_to_remote,
                remote_to_client,
            },
            transport::TransportEvent::BudgetDenied { kind: k } => MetricEvent::BudgetDenied {
                inbound,
                outbound: None,
                kind: budget(k),
            },
            transport::TransportEvent::Other { .. } => return,
            _ => return,
        };
        self.metrics.record(event);
    }
}
