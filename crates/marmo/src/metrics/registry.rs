//! Atomic metric registry.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::event::{Carrier, MetricEvent, ProtocolKind, RouteDecision, SessionKind};
use super::sink::MetricsSink;
use super::snapshot::MetricsSnapshot;

#[derive(Clone)]
pub(crate) struct Metrics {
    inner: Arc<Inner>,
}

struct Inner {
    sink: Option<Arc<dyn MetricsSink>>,
    accepted: AtomicU64,
    rejected: AtomicU64,
    task_panics: AtomicU64,
    closed: AtomicU64,
    h2_accepted: AtomicU64,
    h2_rejected: AtomicU64,
    h2_closed: AtomicU64,
    h3_accepted: AtomicU64,
    h3_rejected: AtomicU64,
    h3_closed: AtomicU64,
    tuic_accepted: AtomicU64,
    tuic_rejected: AtomicU64,
    tuic_closed: AtomicU64,
    tuic_associations: AtomicU64,
    tuic_connections_opened: AtomicU64,
    tuic_connections_closed: AtomicU64,
    hysteria2_accepted: AtomicU64,
    hysteria2_rejected: AtomicU64,
    hysteria2_closed: AtomicU64,
    hysteria2_associations: AtomicU64,
    hysteria2_connections_opened: AtomicU64,
    hysteria2_connections_closed: AtomicU64,
    xhttp_connections_opened: AtomicU64,
    xhttp_connections_closed: AtomicU64,
    client_to_remote: AtomicU64,
    remote_to_client: AtomicU64,
    timeouts_handshake: AtomicU64,
    timeouts_idle: AtomicU64,
    udp_sessions: AtomicU64,
    health_probes: AtomicU64,
    health_failures: AtomicU64,
    dns_queries: AtomicU64,
    dns_cache_hits: AtomicU64,
    dns_fallbacks: AtomicU64,
    dns_failures: AtomicU64,
    route_decisions: AtomicU64,
    route_fallbacks: AtomicU64,
    dropped_datagrams: AtomicU64,
    outbound_dial_failures: AtomicU64,
    health_state_changes: AtomicU64,
    pool_connections_opened: AtomicU64,
    pool_connections_closed: AtomicU64,
    pool_connections_retired: AtomicU64,
    xhttp_migrations: AtomicU64,
    budget_denials: AtomicU64,
}

impl Metrics {
    pub(crate) fn new(sink: Option<Arc<dyn MetricsSink>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                sink,
                accepted: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
                task_panics: AtomicU64::new(0),
                closed: AtomicU64::new(0),
                h2_accepted: AtomicU64::new(0),
                h2_rejected: AtomicU64::new(0),
                h2_closed: AtomicU64::new(0),
                h3_accepted: AtomicU64::new(0),
                h3_rejected: AtomicU64::new(0),
                h3_closed: AtomicU64::new(0),
                tuic_accepted: AtomicU64::new(0),
                tuic_rejected: AtomicU64::new(0),
                tuic_closed: AtomicU64::new(0),
                tuic_associations: AtomicU64::new(0),
                tuic_connections_opened: AtomicU64::new(0),
                tuic_connections_closed: AtomicU64::new(0),
                hysteria2_accepted: AtomicU64::new(0),
                hysteria2_rejected: AtomicU64::new(0),
                hysteria2_closed: AtomicU64::new(0),
                hysteria2_associations: AtomicU64::new(0),
                hysteria2_connections_opened: AtomicU64::new(0),
                hysteria2_connections_closed: AtomicU64::new(0),
                xhttp_connections_opened: AtomicU64::new(0),
                xhttp_connections_closed: AtomicU64::new(0),
                client_to_remote: AtomicU64::new(0),
                remote_to_client: AtomicU64::new(0),
                timeouts_handshake: AtomicU64::new(0),
                timeouts_idle: AtomicU64::new(0),
                udp_sessions: AtomicU64::new(0),
                health_probes: AtomicU64::new(0),
                health_failures: AtomicU64::new(0),
                dns_queries: AtomicU64::new(0),
                dns_cache_hits: AtomicU64::new(0),
                dns_fallbacks: AtomicU64::new(0),
                dns_failures: AtomicU64::new(0),
                route_decisions: AtomicU64::new(0),
                route_fallbacks: AtomicU64::new(0),
                dropped_datagrams: AtomicU64::new(0),
                outbound_dial_failures: AtomicU64::new(0),
                health_state_changes: AtomicU64::new(0),
                pool_connections_opened: AtomicU64::new(0),
                pool_connections_closed: AtomicU64::new(0),
                pool_connections_retired: AtomicU64::new(0),
                xhttp_migrations: AtomicU64::new(0),
                budget_denials: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn record(&self, event: MetricEvent<'_>) {
        self.update_counters(&event);
        if let Some(sink) = self.inner.sink.as_ref() {
            sink.record(&event);
        }
    }

    fn update_counters(&self, event: &MetricEvent<'_>) {
        match event {
            MetricEvent::ConnectionAccepted { .. } => {
                self.inner.accepted.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::ConnectionRejected { .. } => {
                self.inner.rejected.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::ConnectionClosed { .. } => {
                self.inner.closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TaskPanicked { .. } => {
                self.inner.task_panics.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::SessionAccepted {
                protocol,
                carrier,
                kind,
                ..
            } => self.on_session_accepted(*protocol, *carrier, *kind),
            MetricEvent::SessionClosed {
                protocol,
                carrier,
                kind,
                ..
            } => self.on_session_closed(*protocol, *carrier, *kind),
            MetricEvent::SessionRejected {
                protocol,
                carrier,
                kind,
                ..
            } => self.on_session_rejected(*protocol, *carrier, *kind),
            MetricEvent::SessionReused { .. } => {}
            MetricEvent::PoolConnectionOpened { protocol, .. } => {
                self.inner
                    .pool_connections_opened
                    .fetch_add(1, Ordering::Relaxed);
                match protocol {
                    Some(ProtocolKind::Tuic) => {
                        self.inner
                            .tuic_connections_opened
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Some(ProtocolKind::Hysteria2) => {
                        self.inner
                            .hysteria2_connections_opened
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Some(ProtocolKind::Xhttp) => {
                        self.inner
                            .xhttp_connections_opened
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            MetricEvent::PoolConnectionClosed { protocol, .. } => {
                self.inner
                    .pool_connections_closed
                    .fetch_add(1, Ordering::Relaxed);
                match protocol {
                    Some(ProtocolKind::Tuic) => {
                        self.inner
                            .tuic_connections_closed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Some(ProtocolKind::Hysteria2) => {
                        self.inner
                            .hysteria2_connections_closed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Some(ProtocolKind::Xhttp) => {
                        self.inner
                            .xhttp_connections_closed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            MetricEvent::PoolConnectionRetired { .. } => {
                self.inner
                    .pool_connections_retired
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::XhttpDrop { .. } => {}
            MetricEvent::XhttpMigration { .. } => {
                self.inner.xhttp_migrations.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::BudgetDenied { .. } => {
                self.inner.budget_denials.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::BytesRelayed {
                client_to_remote,
                remote_to_client,
                ..
            } => {
                self.inner
                    .client_to_remote
                    .fetch_add(*client_to_remote, Ordering::Relaxed);
                self.inner
                    .remote_to_client
                    .fetch_add(*remote_to_client, Ordering::Relaxed);
            }
            MetricEvent::RouteDecision { decision, .. } => {
                self.inner.route_decisions.fetch_add(1, Ordering::Relaxed);
                if matches!(decision, RouteDecision::Fallback) {
                    self.inner.route_fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
            MetricEvent::DroppedDatagram { .. } => {
                self.inner.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::OutboundDialFailed { .. } => {
                self.inner
                    .outbound_dial_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::OutboundSelected { .. } => {}
            MetricEvent::HealthProbe { ok, .. } => {
                self.inner.health_probes.fetch_add(1, Ordering::Relaxed);
                if !ok {
                    self.inner.health_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            MetricEvent::HealthStateChanged { .. } => {
                self.inner
                    .health_state_changes
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::HandshakeTimeout { .. } => {
                self.inner
                    .timeouts_handshake
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::RelayTimeout { .. } => {
                self.inner.timeouts_idle.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::UdpSessionOpened { .. } => {
                self.inner.udp_sessions.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::DnsFallback { .. } => {
                self.inner.dns_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::DnsFailure { .. } => {
                self.inner.dns_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn on_session_accepted(
        &self, protocol: Option<ProtocolKind>, carrier: Carrier, kind: SessionKind,
    ) {
        match (carrier, kind) {
            (Carrier::Http2, SessionKind::Stream) => {
                self.inner.h2_accepted.fetch_add(1, Ordering::Relaxed);
            }
            (Carrier::Http3, SessionKind::Stream) => {
                self.inner.h3_accepted.fetch_add(1, Ordering::Relaxed);
            }
            (_, SessionKind::UdpSession) => {
                self.inner.udp_sessions.fetch_add(1, Ordering::Relaxed);
            }
            (_, SessionKind::Association) => match protocol {
                Some(ProtocolKind::Tuic) => {
                    self.inner.tuic_associations.fetch_add(1, Ordering::Relaxed);
                }
                Some(ProtocolKind::Hysteria2) => {
                    self.inner
                        .hysteria2_associations
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            },
            (_, SessionKind::Stream) => match protocol {
                Some(ProtocolKind::Tuic) => {
                    self.inner.tuic_accepted.fetch_add(1, Ordering::Relaxed);
                }
                Some(ProtocolKind::Hysteria2) => {
                    self.inner
                        .hysteria2_accepted
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn on_session_closed(
        &self, protocol: Option<ProtocolKind>, carrier: Carrier, kind: SessionKind,
    ) {
        match (carrier, kind) {
            (Carrier::Http2, SessionKind::Stream) => {
                self.inner.h2_closed.fetch_add(1, Ordering::Relaxed);
            }
            (Carrier::Http3, SessionKind::Stream) => {
                self.inner.h3_closed.fetch_add(1, Ordering::Relaxed);
            }
            (_, SessionKind::Stream) => match protocol {
                Some(ProtocolKind::Tuic) => {
                    self.inner.tuic_closed.fetch_add(1, Ordering::Relaxed);
                }
                Some(ProtocolKind::Hysteria2) => {
                    self.inner.hysteria2_closed.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn on_session_rejected(
        &self, protocol: Option<ProtocolKind>, carrier: Carrier, kind: SessionKind,
    ) {
        match (carrier, kind) {
            (Carrier::Http2, SessionKind::Stream) => {
                self.inner.h2_rejected.fetch_add(1, Ordering::Relaxed);
            }
            (Carrier::Http3, SessionKind::Stream) => {
                self.inner.h3_rejected.fetch_add(1, Ordering::Relaxed);
            }
            (_, SessionKind::Stream) => match protocol {
                Some(ProtocolKind::Tuic) => {
                    self.inner.tuic_rejected.fetch_add(1, Ordering::Relaxed);
                }
                Some(ProtocolKind::Hysteria2) => {
                    self.inner
                        .hysteria2_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Counts an upstream DNS query without emitting a sink event.
    #[cfg(feature = "dns")]
    pub(crate) fn dns_query(&self) {
        self.inner.dns_queries.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a DNS cache hit without emitting a sink event.
    #[cfg(feature = "dns")]
    pub(crate) fn dns_cache_hit(&self) {
        self.inner.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> MetricsSnapshot {
        let accepted = self.inner.accepted.load(Ordering::Relaxed);
        let closed = self.inner.closed.load(Ordering::Relaxed);
        let h2_accepted = self.inner.h2_accepted.load(Ordering::Relaxed);
        let h2_closed = self.inner.h2_closed.load(Ordering::Relaxed);
        let h3_accepted = self.inner.h3_accepted.load(Ordering::Relaxed);
        let h3_closed = self.inner.h3_closed.load(Ordering::Relaxed);
        let tuic_accepted = self.inner.tuic_accepted.load(Ordering::Relaxed);
        let tuic_closed = self.inner.tuic_closed.load(Ordering::Relaxed);
        let hysteria2_accepted = self.inner.hysteria2_accepted.load(Ordering::Relaxed);
        let hysteria2_closed = self.inner.hysteria2_closed.load(Ordering::Relaxed);
        let tuic_connections_opened = self.inner.tuic_connections_opened.load(Ordering::Relaxed);
        let tuic_connections_closed = self.inner.tuic_connections_closed.load(Ordering::Relaxed);
        let hysteria2_connections_opened = self
            .inner
            .hysteria2_connections_opened
            .load(Ordering::Relaxed);
        let hysteria2_connections_closed = self
            .inner
            .hysteria2_connections_closed
            .load(Ordering::Relaxed);
        let xhttp_connections_opened = self.inner.xhttp_connections_opened.load(Ordering::Relaxed);
        let xhttp_connections_closed = self.inner.xhttp_connections_closed.load(Ordering::Relaxed);
        MetricsSnapshot {
            connections_accepted: accepted,
            connections_active: accepted.saturating_sub(closed),
            connections_rejected: self.inner.rejected.load(Ordering::Relaxed),
            task_panics: self.inner.task_panics.load(Ordering::Relaxed),
            connections_closed: closed,
            h2_streams_accepted: h2_accepted,
            h2_streams_active: h2_accepted.saturating_sub(h2_closed),
            h2_streams_rejected: self.inner.h2_rejected.load(Ordering::Relaxed),
            h2_streams_closed: h2_closed,
            h3_streams_accepted: h3_accepted,
            h3_streams_active: h3_accepted.saturating_sub(h3_closed),
            h3_streams_rejected: self.inner.h3_rejected.load(Ordering::Relaxed),
            h3_streams_closed: h3_closed,
            tuic_streams_accepted: tuic_accepted,
            tuic_streams_active: tuic_accepted.saturating_sub(tuic_closed),
            tuic_streams_rejected: self.inner.tuic_rejected.load(Ordering::Relaxed),
            tuic_streams_closed: tuic_closed,
            tuic_associations_opened: self.inner.tuic_associations.load(Ordering::Relaxed),
            tuic_connections_opened,
            tuic_connections_active: tuic_connections_opened
                .saturating_sub(tuic_connections_closed),
            tuic_connections_closed,
            hysteria2_streams_accepted: hysteria2_accepted,
            hysteria2_streams_active: hysteria2_accepted.saturating_sub(hysteria2_closed),
            hysteria2_streams_rejected: self.inner.hysteria2_rejected.load(Ordering::Relaxed),
            hysteria2_streams_closed: hysteria2_closed,
            hysteria2_associations_opened: self
                .inner
                .hysteria2_associations
                .load(Ordering::Relaxed),
            hysteria2_connections_opened,
            hysteria2_connections_active: hysteria2_connections_opened
                .saturating_sub(hysteria2_connections_closed),
            hysteria2_connections_closed,
            xhttp_connections_opened,
            xhttp_connections_active: xhttp_connections_opened
                .saturating_sub(xhttp_connections_closed),
            xhttp_connections_closed,
            bytes_client_to_remote: self.inner.client_to_remote.load(Ordering::Relaxed),
            bytes_remote_to_client: self.inner.remote_to_client.load(Ordering::Relaxed),
            timeouts_handshake: self.inner.timeouts_handshake.load(Ordering::Relaxed),
            timeouts_idle: self.inner.timeouts_idle.load(Ordering::Relaxed),
            udp_sessions_opened: self.inner.udp_sessions.load(Ordering::Relaxed),
            health_probes: self.inner.health_probes.load(Ordering::Relaxed),
            health_failures: self.inner.health_failures.load(Ordering::Relaxed),
            dns_queries: self.inner.dns_queries.load(Ordering::Relaxed),
            dns_cache_hits: self.inner.dns_cache_hits.load(Ordering::Relaxed),
            dns_fallbacks: self.inner.dns_fallbacks.load(Ordering::Relaxed),
            dns_failures: self.inner.dns_failures.load(Ordering::Relaxed),
            session_memory_rejections: 0,
            outbound_connection_rejections: 0,
            outbound_session_rejections: 0,
            route_decisions: self.inner.route_decisions.load(Ordering::Relaxed),
            route_fallbacks: self.inner.route_fallbacks.load(Ordering::Relaxed),
            dropped_datagrams: self.inner.dropped_datagrams.load(Ordering::Relaxed),
            outbound_dial_failures: self.inner.outbound_dial_failures.load(Ordering::Relaxed),
            health_state_changes: self.inner.health_state_changes.load(Ordering::Relaxed),
            pool_connections_opened: self.inner.pool_connections_opened.load(Ordering::Relaxed),
            pool_connections_closed: self.inner.pool_connections_closed.load(Ordering::Relaxed),
            pool_connections_retired: self.inner.pool_connections_retired.load(Ordering::Relaxed),
            xhttp_migrations: self.inner.xhttp_migrations.load(Ordering::Relaxed),
            budget_denials: self.inner.budget_denials.load(Ordering::Relaxed),
        }
    }
}
