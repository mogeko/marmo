//! Point-in-time metric snapshots.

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
    /// Dynamic session-memory reservations rejected by the byte budget.
    pub session_memory_rejections: u64,
    /// Outbound physical connection attempts rejected by the instance budget.
    pub outbound_connection_rejections: u64,
    /// Outbound logical session attempts rejected by the instance budget.
    pub outbound_session_rejections: u64,
    /// Routing decisions observed.
    pub route_decisions: u64,
    /// Routing decisions that used a fallback path.
    pub route_fallbacks: u64,
    /// Datagrams dropped after admission.
    pub dropped_datagrams: u64,
    /// Outbound dial attempts that failed.
    pub outbound_dial_failures: u64,
    /// Selector health state transitions.
    pub health_state_changes: u64,
    /// Pooled connections opened.
    pub pool_connections_opened: u64,
    /// Pooled connections closed.
    pub pool_connections_closed: u64,
    /// Pooled connections retired.
    pub pool_connections_retired: u64,
    /// XHTTP migration attempts.
    pub xhttp_migrations: u64,
    /// Bounded resource denials reported through the transport observer.
    pub budget_denials: u64,
}
