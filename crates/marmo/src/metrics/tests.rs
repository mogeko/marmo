use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use marmo_net::Network;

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
    metrics.record(MetricEvent::DnsFallback {
        tier: DnsTier::Fallback,
    });
    metrics.record(MetricEvent::DnsFailure {
        tier: DnsTier::Primary,
        reason: DnsFailureReason::Timeout,
    });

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
    metrics.record(MetricEvent::ConnectionAccepted {
        inbound: "socks",
        network: Network::Tcp,
        protocol: ProtocolKind::Socks5,
    });
    metrics.record(MetricEvent::ConnectionAccepted {
        inbound: "socks",
        network: Network::Tcp,
        protocol: ProtocolKind::Socks5,
    });
    metrics.record(MetricEvent::ConnectionClosed {
        inbound: "socks",
        outbound: None,
        network: Network::Tcp,
        protocol: ProtocolKind::Socks5,
        outcome: CloseOutcome::Normal,
        duration: Duration::from_millis(1),
    });
    metrics.record(MetricEvent::ConnectionRejected {
        inbound: "socks",
        network: Network::Tcp,
        protocol: ProtocolKind::Socks5,
        reason: RejectReason::MaxConnections,
    });
    metrics.record(MetricEvent::TaskPanicked {
        scope: TaskScope::Inbound,
        inbound: Some("socks"),
    });
    for _ in 0..2 {
        metrics.record(MetricEvent::SessionAccepted {
            inbound: Some("vless"),
            outbound: None,
            protocol: None,
            carrier: Carrier::Http2,
            kind: SessionKind::Stream,
        });
    }
    metrics.record(MetricEvent::SessionClosed {
        inbound: Some("vless"),
        outbound: None,
        protocol: None,
        carrier: Carrier::Http2,
        kind: SessionKind::Stream,
        outcome: CloseOutcome::Normal,
        duration: Duration::from_millis(1),
    });
    metrics.record(MetricEvent::SessionRejected {
        inbound: Some("vless"),
        outbound: None,
        protocol: None,
        carrier: Carrier::Http2,
        kind: SessionKind::Stream,
        reason: RejectReason::SessionBudget,
    });
    for _ in 0..2 {
        metrics.record(MetricEvent::SessionAccepted {
            inbound: Some("tuic"),
            outbound: None,
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
            kind: SessionKind::Stream,
        });
    }
    metrics.record(MetricEvent::SessionClosed {
        inbound: Some("tuic"),
        outbound: None,
        protocol: Some(ProtocolKind::Tuic),
        carrier: Carrier::Quic,
        kind: SessionKind::Stream,
        outcome: CloseOutcome::Normal,
        duration: Duration::from_millis(1),
    });
    metrics.record(MetricEvent::SessionRejected {
        inbound: Some("tuic"),
        outbound: None,
        protocol: Some(ProtocolKind::Tuic),
        carrier: Carrier::Quic,
        kind: SessionKind::Stream,
        reason: RejectReason::SessionBudget,
    });
    metrics.record(MetricEvent::SessionAccepted {
        inbound: Some("tuic"),
        outbound: None,
        protocol: Some(ProtocolKind::Tuic),
        carrier: Carrier::Quic,
        kind: SessionKind::Association,
    });
    for _ in 0..2 {
        metrics.record(MetricEvent::PoolConnectionOpened {
            outbound: Some("tuic"),
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
        });
    }
    metrics.record(MetricEvent::PoolConnectionClosed {
        outbound: Some("tuic"),
        protocol: Some(ProtocolKind::Tuic),
        carrier: Carrier::Quic,
        outcome: CloseOutcome::Normal,
    });
    for _ in 0..2 {
        metrics.record(MetricEvent::SessionAccepted {
            inbound: Some("hysteria2"),
            outbound: None,
            protocol: Some(ProtocolKind::Hysteria2),
            carrier: Carrier::Quic,
            kind: SessionKind::Stream,
        });
    }
    metrics.record(MetricEvent::SessionClosed {
        inbound: Some("hysteria2"),
        outbound: None,
        protocol: Some(ProtocolKind::Hysteria2),
        carrier: Carrier::Quic,
        kind: SessionKind::Stream,
        outcome: CloseOutcome::Normal,
        duration: Duration::from_millis(1),
    });
    metrics.record(MetricEvent::SessionRejected {
        inbound: Some("hysteria2"),
        outbound: None,
        protocol: Some(ProtocolKind::Hysteria2),
        carrier: Carrier::Quic,
        kind: SessionKind::Stream,
        reason: RejectReason::SessionBudget,
    });
    metrics.record(MetricEvent::SessionAccepted {
        inbound: Some("hysteria2"),
        outbound: None,
        protocol: Some(ProtocolKind::Hysteria2),
        carrier: Carrier::Quic,
        kind: SessionKind::Association,
    });
    for _ in 0..2 {
        metrics.record(MetricEvent::PoolConnectionOpened {
            outbound: Some("hysteria2"),
            protocol: Some(ProtocolKind::Hysteria2),
            carrier: Carrier::Quic,
        });
    }
    metrics.record(MetricEvent::PoolConnectionClosed {
        outbound: Some("hysteria2"),
        protocol: Some(ProtocolKind::Hysteria2),
        carrier: Carrier::Quic,
        outcome: CloseOutcome::Normal,
    });
    metrics.record(MetricEvent::BytesRelayed {
        inbound: Some("socks"),
        outbound: Some("direct"),
        client_to_remote: 10,
        remote_to_client: 20,
    });
    metrics.record(MetricEvent::RouteDecision {
        rule: None,
        outbound: Some("direct"),
        decision: RouteDecision::Fallback,
    });
    metrics.record(MetricEvent::DroppedDatagram {
        inbound: Some("socks"),
        reason: DropReason::BufferBudget,
    });
    metrics.record(MetricEvent::OutboundDialFailed {
        outbound: "direct",
        protocol: ProtocolKind::Direct,
        reason: OutboundFailureReason::ConnectFailed,
    });
    metrics.record(MetricEvent::HandshakeTimeout {
        inbound: Some("socks"),
        network: Some(Network::Tcp),
        protocol: Some(ProtocolKind::Socks5),
    });
    metrics.record(MetricEvent::RelayTimeout {
        inbound: Some("socks"),
        outbound: None,
        network: Network::Tcp,
    });
    metrics.record(MetricEvent::UdpSessionOpened {
        inbound: Some("shadowsocks"),
    });
    metrics.record(MetricEvent::HealthProbe {
        selector: Some("selector"),
        outbound: "node",
        latency: Duration::from_millis(3),
        ok: false,
    });
    metrics.record(MetricEvent::HealthStateChanged {
        selector: "selector",
        outbound: "node",
        healthy: false,
    });
    metrics.record(MetricEvent::DnsFallback {
        tier: DnsTier::Fallback,
    });
    metrics.record(MetricEvent::DnsFailure {
        tier: DnsTier::Primary,
        reason: DnsFailureReason::Timeout,
    });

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
    assert_eq!(snapshot.health_state_changes, 1);
    assert_eq!(snapshot.route_decisions, 1);
    assert_eq!(snapshot.route_fallbacks, 1);
    assert_eq!(snapshot.dropped_datagrams, 1);
    assert_eq!(snapshot.outbound_dial_failures, 1);
    assert_eq!(snapshot.dns_fallbacks, 1);
    assert_eq!(snapshot.dns_failures, 1);
    assert_eq!(sink.0.load(Ordering::Relaxed), 36);
}

#[test]
fn transport_observer_events_map_to_tagged_metric_events() {
    use marmo_transport::observe::{TransportEvent, TransportObserver};

    let sink = Arc::new(Counter(AtomicU64::new(0)));
    let metrics = Arc::new(Metrics::new(Some(sink.clone())));
    let observer = TransportObserverAdapter::new(Arc::from("xhttp-in"), Arc::clone(&metrics));

    observer.record(&TransportEvent::XhttpDrop {
        reason: marmo_transport::observe::DropReason::SessionCap,
    });
    observer.record(&TransportEvent::XhttpMigration {
        outcome: marmo_transport::observe::MigrationOutcome::Fallback,
    });
    observer.record(&TransportEvent::XhttpExpired {
        kind: marmo_transport::observe::SessionKind::Stream,
    });
    observer.record(&TransportEvent::BudgetDenied {
        kind: marmo_transport::observe::BudgetKind::SessionMemory,
    });

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.xhttp_migrations, 1);
    assert_eq!(snapshot.budget_denials, 1);
    assert_eq!(sink.0.load(Ordering::Relaxed), 4);
}
