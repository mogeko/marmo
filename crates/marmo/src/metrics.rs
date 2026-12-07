//! Connection, byte, timeout, and health counters.
//!
//! `Instance` always keeps atomics so embedders can read a cheap snapshot.
//! An optional [`MetricsSink`] receives the same events without coupling the
//! library to a metrics backend.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// A point-in-time view of the instance counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct MetricsSnapshot {
    /// TCP streams accepted after admission control.
    pub connections_accepted: u64,
    /// TCP streams currently owned by the instance.
    pub connections_active: u64,
    /// TCP streams rejected by `max_connections`.
    pub connections_rejected: u64,
    /// Connection or shared-listener tasks that panicked.
    pub task_panics: u64,
    /// TCP streams whose handler finished.
    pub connections_closed: u64,
    /// HTTP/2 streams accepted after stream admission.
    pub h2_streams_accepted: u64,
    /// HTTP/2 streams currently active.
    pub h2_streams_active: u64,
    /// HTTP/2 streams rejected by the stream budget.
    pub h2_streams_rejected: u64,
    /// HTTP/2 streams whose handler finished.
    pub h2_streams_closed: u64,
    /// HTTP/3 streams accepted after stream admission.
    pub h3_streams_accepted: u64,
    /// HTTP/3 streams currently active.
    pub h3_streams_active: u64,
    /// HTTP/3 streams rejected by the stream budget.
    pub h3_streams_rejected: u64,
    /// HTTP/3 streams whose handler finished.
    pub h3_streams_closed: u64,
    /// TUIC streams accepted after stream admission.
    pub tuic_streams_accepted: u64,
    /// TUIC streams currently active.
    pub tuic_streams_active: u64,
    /// TUIC streams rejected by the stream budget.
    pub tuic_streams_rejected: u64,
    /// TUIC streams whose handler finished.
    pub tuic_streams_closed: u64,
    /// TUIC UDP associations opened.
    pub tuic_associations_opened: u64,
    /// TUIC QUIC connections authenticated and added to the pool.
    pub tuic_connections_opened: u64,
    /// TUIC QUIC connections currently in the pool.
    pub tuic_connections_active: u64,
    /// TUIC QUIC connections closed.
    pub tuic_connections_closed: u64,
    /// Hysteria2 streams accepted after stream admission.
    pub hysteria2_streams_accepted: u64,
    /// Hysteria2 streams currently active.
    pub hysteria2_streams_active: u64,
    /// Hysteria2 streams rejected by the stream budget.
    pub hysteria2_streams_rejected: u64,
    /// Hysteria2 streams whose handler finished.
    pub hysteria2_streams_closed: u64,
    /// Hysteria2 UDP sessions opened.
    pub hysteria2_associations_opened: u64,
    /// Hysteria2 QUIC connections authenticated and added to the pool.
    pub hysteria2_connections_opened: u64,
    /// Hysteria2 QUIC connections currently in the pool.
    pub hysteria2_connections_active: u64,
    /// Hysteria2 QUIC connections closed.
    pub hysteria2_connections_closed: u64,
    /// XHTTP physical connections opened.
    pub xhttp_connections_opened: u64,
    /// XHTTP physical connections currently open.
    pub xhttp_connections_active: u64,
    /// XHTTP physical connections closed.
    pub xhttp_connections_closed: u64,
    /// Bytes relayed from clients to outbounds.
    pub bytes_client_to_remote: u64,
    /// Bytes relayed from outbounds to clients.
    pub bytes_remote_to_client: u64,
    /// Handshakes that hit the absolute deadline.
    pub timeouts_handshake: u64,
    /// Relays that hit the idle or half-close deadline.
    pub timeouts_idle: u64,
    /// UDP sessions opened.
    pub udp_sessions_opened: u64,
    /// Health probes attempted.
    pub health_probes: u64,
    /// Health probes that failed or timed out.
    pub health_failures: u64,
    /// DNS upstream queries started.
    pub dns_queries: u64,
    /// DNS lookups served from the library cache.
    pub dns_cache_hits: u64,
    /// DNS lookups that used the fallback tier.
    pub dns_fallbacks: u64,
    /// DNS lookups that failed.
    pub dns_failures: u64,
}

/// One observable event.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum MetricEvent<'a> {
    /// A TCP stream passed admission control.
    ConnectionAccepted,
    /// A TCP stream handler finished.
    ConnectionClosed,
    /// Admission control rejected a TCP stream.
    ConnectionRejected,
    /// A connection or shared listener task panicked.
    TaskPanicked,
    /// An HTTP/2 stream passed stream admission.
    H2StreamAccepted,
    /// An HTTP/2 stream handler finished.
    H2StreamClosed,
    /// The HTTP/2 stream budget rejected a stream.
    H2StreamRejected,
    /// An HTTP/3 stream passed stream admission.
    H3StreamAccepted,
    /// An HTTP/3 stream handler finished.
    H3StreamClosed,
    /// The HTTP/3 stream budget rejected a stream.
    H3StreamRejected,
    /// A TUIC stream passed stream admission.
    TuicStreamAccepted,
    /// A TUIC stream handler finished.
    TuicStreamClosed,
    /// The TUIC stream budget rejected a stream.
    TuicStreamRejected,
    /// A TUIC UDP association was created.
    TuicAssociationOpened,
    /// A TUIC QUIC connection was authenticated and added to the pool.
    TuicConnectionOpened,
    /// A TUIC QUIC connection closed.
    TuicConnectionClosed,
    /// A Hysteria2 stream passed stream admission.
    Hysteria2StreamAccepted,
    /// A Hysteria2 stream handler finished.
    Hysteria2StreamClosed,
    /// The Hysteria2 stream budget rejected a stream.
    Hysteria2StreamRejected,
    /// A Hysteria2 UDP session was created.
    Hysteria2AssociationOpened,
    /// A Hysteria2 QUIC connection was authenticated and added to the pool.
    Hysteria2ConnectionOpened,
    /// A Hysteria2 QUIC connection closed.
    Hysteria2ConnectionClosed,
    /// An XHTTP physical connection was opened.
    XhttpConnectionOpened,
    /// An XHTTP physical connection closed.
    XhttpConnectionClosed,
    /// Bytes copied in both relay directions.
    BytesRelayed {
        /// Client to outbound.
        client_to_remote: u64,
        /// Outbound to client.
        remote_to_client: u64,
    },
    /// A handshake exceeded its absolute deadline.
    HandshakeTimeout,
    /// A relay exceeded its idle or half-close deadline.
    RelayTimeout,
    /// A UDP session was created.
    UdpSessionOpened,
    /// A selector health probe finished.
    HealthProbe {
        /// Selector tag.
        outbound: &'a str,
        /// Probe latency.
        latency: Duration,
        /// Whether the probe connected.
        ok: bool,
    },
    /// A DNS lookup moved to the fallback tier.
    DnsFallback,
    /// A DNS lookup failed.
    DnsFailure,
}

/// Receives metrics events from every connection.
pub trait MetricsSink: Send + Sync {
    /// Records one event. Implementations must not block the connection path.
    fn record(&self, event: &MetricEvent<'_>);
}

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
            }),
        }
    }

    pub(crate) fn record(&self, event: MetricEvent<'_>) {
        match event {
            MetricEvent::ConnectionAccepted => {
                self.inner.accepted.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::ConnectionClosed => {
                self.inner.closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::ConnectionRejected => {
                self.inner.rejected.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TaskPanicked => {
                self.inner.task_panics.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H2StreamAccepted => {
                self.inner.h2_accepted.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H2StreamClosed => {
                self.inner.h2_closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H2StreamRejected => {
                self.inner.h2_rejected.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H3StreamAccepted => {
                self.inner.h3_accepted.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H3StreamClosed => {
                self.inner.h3_closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::H3StreamRejected => {
                self.inner.h3_rejected.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicStreamAccepted => {
                self.inner.tuic_accepted.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicStreamClosed => {
                self.inner.tuic_closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicStreamRejected => {
                self.inner.tuic_rejected.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicAssociationOpened => {
                self.inner.tuic_associations.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicConnectionOpened => {
                self.inner
                    .tuic_connections_opened
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::TuicConnectionClosed => {
                self.inner
                    .tuic_connections_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2StreamAccepted => {
                self.inner
                    .hysteria2_accepted
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2StreamClosed => {
                self.inner.hysteria2_closed.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2StreamRejected => {
                self.inner
                    .hysteria2_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2AssociationOpened => {
                self.inner
                    .hysteria2_associations
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2ConnectionOpened => {
                self.inner
                    .hysteria2_connections_opened
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::Hysteria2ConnectionClosed => {
                self.inner
                    .hysteria2_connections_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::XhttpConnectionOpened => {
                self.inner
                    .xhttp_connections_opened
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::XhttpConnectionClosed => {
                self.inner
                    .xhttp_connections_closed
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::BytesRelayed {
                client_to_remote,
                remote_to_client,
            } => {
                self.inner
                    .client_to_remote
                    .fetch_add(client_to_remote, Ordering::Relaxed);
                self.inner
                    .remote_to_client
                    .fetch_add(remote_to_client, Ordering::Relaxed);
            }
            MetricEvent::HandshakeTimeout => {
                self.inner
                    .timeouts_handshake
                    .fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::RelayTimeout => {
                self.inner.timeouts_idle.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::UdpSessionOpened => {
                self.inner.udp_sessions.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::HealthProbe { ok, .. } => {
                self.inner.health_probes.fetch_add(1, Ordering::Relaxed);
                if !ok {
                    self.inner.health_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            MetricEvent::DnsFallback => {
                self.inner.dns_fallbacks.fetch_add(1, Ordering::Relaxed);
            }
            MetricEvent::DnsFailure => {
                self.inner.dns_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(sink) = self.inner.sink.as_ref() {
            sink.record(&event);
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct Counter(AtomicU64);

    impl MetricsSink for Counter {
        fn record(&self, _event: &MetricEvent<'_>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(feature = "dns")]
    #[test]
    fn dns_queries_and_hits_do_not_reach_the_sink() {
        let sink = Arc::new(Counter(AtomicU64::new(0)));
        let metrics = Metrics::new(Some(sink.clone()));
        metrics.dns_query();
        metrics.dns_query();
        metrics.dns_cache_hit();
        metrics.record(MetricEvent::DnsFallback);
        metrics.record(MetricEvent::DnsFailure);

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.dns_queries, 2);
        assert_eq!(snapshot.dns_cache_hits, 1);
        assert_eq!(snapshot.dns_fallbacks, 1);
        assert_eq!(snapshot.dns_failures, 1);
        assert_eq!(sink.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn snapshot_tracks_events_and_calls_the_sink() {
        let sink = Arc::new(Counter(AtomicU64::new(0)));
        let metrics = Metrics::new(Some(sink.clone()));
        metrics.record(MetricEvent::ConnectionAccepted);
        metrics.record(MetricEvent::ConnectionAccepted);
        metrics.record(MetricEvent::ConnectionClosed);
        metrics.record(MetricEvent::ConnectionRejected);
        metrics.record(MetricEvent::TaskPanicked);
        metrics.record(MetricEvent::H2StreamAccepted);
        metrics.record(MetricEvent::H2StreamAccepted);
        metrics.record(MetricEvent::H2StreamClosed);
        metrics.record(MetricEvent::H2StreamRejected);
        metrics.record(MetricEvent::TuicStreamAccepted);
        metrics.record(MetricEvent::TuicStreamAccepted);
        metrics.record(MetricEvent::TuicStreamClosed);
        metrics.record(MetricEvent::TuicStreamRejected);
        metrics.record(MetricEvent::TuicAssociationOpened);
        metrics.record(MetricEvent::TuicConnectionOpened);
        metrics.record(MetricEvent::TuicConnectionOpened);
        metrics.record(MetricEvent::TuicConnectionClosed);
        metrics.record(MetricEvent::Hysteria2StreamAccepted);
        metrics.record(MetricEvent::Hysteria2StreamAccepted);
        metrics.record(MetricEvent::Hysteria2StreamClosed);
        metrics.record(MetricEvent::Hysteria2StreamRejected);
        metrics.record(MetricEvent::Hysteria2AssociationOpened);
        metrics.record(MetricEvent::Hysteria2ConnectionOpened);
        metrics.record(MetricEvent::Hysteria2ConnectionOpened);
        metrics.record(MetricEvent::Hysteria2ConnectionClosed);
        metrics.record(MetricEvent::BytesRelayed {
            client_to_remote: 10,
            remote_to_client: 20,
        });
        metrics.record(MetricEvent::HandshakeTimeout);
        metrics.record(MetricEvent::RelayTimeout);
        metrics.record(MetricEvent::UdpSessionOpened);
        metrics.record(MetricEvent::HealthProbe {
            outbound: "selector",
            latency: Duration::from_millis(3),
            ok: false,
        });
        metrics.record(MetricEvent::DnsFallback);
        metrics.record(MetricEvent::DnsFailure);

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.connections_accepted, 2);
        assert_eq!(snapshot.connections_active, 1);
        assert_eq!(snapshot.connections_rejected, 1);
        assert_eq!(snapshot.task_panics, 1);
        assert_eq!(snapshot.h2_streams_accepted, 2);
        assert_eq!(snapshot.h2_streams_active, 1);
        assert_eq!(snapshot.h2_streams_rejected, 1);
        assert_eq!(snapshot.h2_streams_closed, 1);
        assert_eq!(snapshot.tuic_streams_accepted, 2);
        assert_eq!(snapshot.tuic_streams_active, 1);
        assert_eq!(snapshot.tuic_streams_rejected, 1);
        assert_eq!(snapshot.tuic_streams_closed, 1);
        assert_eq!(snapshot.tuic_associations_opened, 1);
        assert_eq!(snapshot.tuic_connections_opened, 2);
        assert_eq!(snapshot.tuic_connections_active, 1);
        assert_eq!(snapshot.tuic_connections_closed, 1);
        assert_eq!(snapshot.hysteria2_streams_accepted, 2);
        assert_eq!(snapshot.hysteria2_streams_active, 1);
        assert_eq!(snapshot.hysteria2_streams_rejected, 1);
        assert_eq!(snapshot.hysteria2_streams_closed, 1);
        assert_eq!(snapshot.hysteria2_associations_opened, 1);
        assert_eq!(snapshot.hysteria2_connections_opened, 2);
        assert_eq!(snapshot.hysteria2_connections_active, 1);
        assert_eq!(snapshot.hysteria2_connections_closed, 1);
        assert_eq!(snapshot.bytes_client_to_remote, 10);
        assert_eq!(snapshot.bytes_remote_to_client, 20);
        assert_eq!(snapshot.timeouts_handshake, 1);
        assert_eq!(snapshot.timeouts_idle, 1);
        assert_eq!(snapshot.udp_sessions_opened, 1);
        assert_eq!(snapshot.health_probes, 1);
        assert_eq!(snapshot.health_failures, 1);
        assert_eq!(snapshot.dns_fallbacks, 1);
        assert_eq!(snapshot.dns_failures, 1);
        assert_eq!(sink.0.load(Ordering::Relaxed), 32);
    }
}
