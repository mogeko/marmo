use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::*;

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
