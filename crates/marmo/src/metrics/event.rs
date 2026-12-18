//! Observable metric events and their closed classifications.

use std::time::Duration;

use marmo_net::Network;

/// Protocol family associated with an event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProtocolKind {
    /// SOCKS5.
    Socks5,
    /// HTTP proxy or HTTP CONNECT.
    Http,
    /// Shadowsocks.
    Shadowsocks,
    /// Trojan.
    Trojan,
    /// VLESS.
    Vless,
    /// VMess.
    Vmess,
    /// TUIC.
    Tuic,
    /// Hysteria2.
    Hysteria2,
    /// XHTTP or a transport carrying it.
    Xhttp,
    /// Direct outbound.
    Direct,
    /// Selector outbound.
    Selector,
}

/// Transport or session carrier kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Carrier {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// HTTP/2.
    Http2,
    /// HTTP/3.
    Http3,
    /// QUIC.
    Quic,
    /// Multiplexed connection.
    Mux,
    /// XHTTP.
    Xhttp,
    /// WebSocket.
    WebSocket,
    /// TLS layer.
    Tls,
    /// Direct connection.
    Direct,
}

/// Kind of logical or physical session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SessionKind {
    /// Stream session.
    Stream,
    /// Datagram session.
    Datagram,
    /// UDP association.
    Association,
    /// Pooled physical connection.
    PooledConnection,
    /// UDP session.
    UdpSession,
}

/// Reason a connection, session, or pool request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RejectReason {
    /// Connection limit reached.
    MaxConnections,
    /// Logical session budget reached.
    SessionBudget,
    /// Dynamic session-memory byte budget reached.
    SessionMemoryBudget,
    /// Handshake or authentication deadline expired.
    HandshakeTimeout,
    /// Authentication failed.
    AuthenticationFailed,
    /// Request was malformed.
    MalformedRequest,
    /// Requested capability is unavailable.
    UnsupportedFeature,
    /// Instance is shutting down.
    Shutdown,
    /// Outbound connection or session pool budget reached.
    PoolBudget,
    /// Routing policy rejected the request.
    RouteRejected,
    /// Other classified reason.
    Other,
}

/// Reason a datagram or packet was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DropReason {
    /// Packet exceeded a fixed size bound.
    Oversize,
    /// Dynamic buffer budget was exhausted.
    BufferBudget,
    /// Session or association cap was reached.
    SessionCap,
    /// No matching session was available.
    NoSession,
    /// Sending failed.
    SendFailed,
    /// Decoding failed.
    DecodeError,
    /// Other classified reason.
    Other,
}

/// Reason an outbound dial or operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OutboundFailureReason {
    /// Dial deadline expired.
    DialTimeout,
    /// Connection could not be established.
    ConnectFailed,
    /// TLS setup or handshake failed.
    TlsFailed,
    /// Protocol handshake failed.
    ProtocolError,
    /// Pool or instance budget was exhausted.
    PoolBudget,
    /// Health state made the outbound unavailable.
    HealthUnavailable,
    /// Policy rejected the outbound.
    Rejected,
    /// Other classified reason.
    Other,
}

/// Outcome of a connection or session lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CloseOutcome {
    /// Closed normally.
    Normal,
    /// Peer reached EOF.
    Eof,
    /// Cancelled by shutdown or caller.
    Cancelled,
    /// Deadline expired.
    Timeout,
    /// Protocol framing failed.
    ProtocolError,
    /// I/O failed.
    IoError,
    /// Internal task or invariant failed.
    InternalFailure,
    /// Other classified outcome.
    Other,
}

/// How a route decision was reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RouteDecision {
    /// A configured rule matched.
    Rule,
    /// The final action was used.
    Final,
    /// A fallback path was used.
    Fallback,
    /// The route rejected the connection.
    Rejected,
}

/// DNS lookup tier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsTier {
    /// Primary or configured upstream tier.
    Primary,
    /// Fallback tier.
    Fallback,
    /// Cache or other classified tier.
    Other,
}

/// Reason a DNS lookup failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DnsFailureReason {
    /// Lookup timed out.
    Timeout,
    /// No records were returned.
    NoRecords,
    /// I/O failed.
    Io,
    /// Protocol response was invalid.
    Protocol,
    /// Other classified reason.
    Other,
}

/// Scope of a panicked or failed task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TaskScope {
    /// Inbound accept loop.
    Inbound,
    /// Shared listener task.
    SharedListener,
    /// Per-connection task.
    Connection,
}

/// Reason a pooled connection was retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RetireReason {
    /// Retired after idle or reuse policy.
    Idle,
    /// Retired because its request/stream budget was exhausted.
    Exhausted,
    /// Retired because it was reused or replaced.
    Reused,
    /// Retired after a failure.
    Failed,
    /// Retired during shutdown.
    Shutdown,
    /// Other classified reason.
    Other,
}

/// Outcome of an XHTTP packet migration attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MigrationOutcome {
    /// Migration succeeded.
    Migrated,
    /// No migration slot was available and the current connection was used.
    Fallback,
    /// Migration was rejected.
    Rejected,
}

/// Kind of bounded resource that denied a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BudgetKind {
    /// Dynamic session-memory byte budget.
    SessionMemory,
    /// Instance-wide outbound connection budget.
    OutboundConnection,
    /// Instance-wide outbound session budget.
    OutboundSession,
    /// Transport-local buffer budget.
    TransportBuffer,
}

/// One observable metric event.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum MetricEvent<'a> {
    /// A connection passed admission control.
    ConnectionAccepted {
        /// Inbound tag.
        inbound: &'a str,
        /// Network.
        network: Network,
        /// Inbound protocol.
        protocol: ProtocolKind,
    },
    /// Admission control rejected a connection.
    ConnectionRejected {
        /// Inbound tag.
        inbound: &'a str,
        /// Network.
        network: Network,
        /// Inbound protocol.
        protocol: ProtocolKind,
        /// Rejection classification.
        reason: RejectReason,
    },
    /// A connection handler finished.
    ConnectionClosed {
        /// Inbound tag.
        inbound: &'a str,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Network.
        network: Network,
        /// Inbound protocol.
        protocol: ProtocolKind,
        /// Close classification.
        outcome: CloseOutcome,
        /// Lifetime duration.
        duration: Duration,
    },
    /// A connection or shared listener task panicked.
    TaskPanicked {
        /// Task scope.
        scope: TaskScope,
        /// Inbound tag when known.
        inbound: Option<&'a str>,
    },
    /// A stream, association, or other session passed admission.
    SessionAccepted {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Protocol family when known.
        protocol: Option<ProtocolKind>,
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
    },
    /// A session handler finished.
    SessionClosed {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Protocol family when known.
        protocol: Option<ProtocolKind>,
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
        /// Close classification.
        outcome: CloseOutcome,
        /// Lifetime duration.
        duration: Duration,
    },
    /// Session admission rejected a request.
    SessionRejected {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Protocol family when known.
        protocol: Option<ProtocolKind>,
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
        /// Rejection classification.
        reason: RejectReason,
    },
    /// An existing session was reused.
    SessionReused {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
    },
    /// A pooled physical connection was opened.
    PoolConnectionOpened {
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Protocol family when known.
        protocol: Option<ProtocolKind>,
        /// Carrier.
        carrier: Carrier,
    },
    /// A pooled physical connection closed.
    PoolConnectionClosed {
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Protocol family when known.
        protocol: Option<ProtocolKind>,
        /// Carrier.
        carrier: Carrier,
        /// Close classification.
        outcome: CloseOutcome,
    },
    /// A pooled physical connection was retired.
    PoolConnectionRetired {
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Carrier.
        carrier: Carrier,
        /// Retirement classification.
        reason: RetireReason,
    },
    /// An XHTTP packet or buffer was dropped.
    XhttpDrop {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Drop classification.
        reason: DropReason,
    },
    /// An XHTTP packet migration completed.
    XhttpMigration {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Migration outcome.
        outcome: MigrationOutcome,
    },
    /// A bounded resource denied a request.
    BudgetDenied {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Budget kind.
        kind: BudgetKind,
    },
    /// Bytes copied in both relay directions.
    BytesRelayed {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Client to outbound.
        client_to_remote: u64,
        /// Outbound to client.
        remote_to_client: u64,
    },
    /// A routing decision was made.
    RouteDecision {
        /// Matched rule tag or index when known.
        rule: Option<&'a str>,
        /// Selected outbound tag when known.
        outbound: Option<&'a str>,
        /// Decision classification.
        decision: RouteDecision,
    },
    /// A datagram was dropped after admission.
    DroppedDatagram {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Drop classification.
        reason: DropReason,
    },
    /// An outbound dial attempt failed.
    OutboundDialFailed {
        /// Outbound tag.
        outbound: &'a str,
        /// Outbound protocol.
        protocol: ProtocolKind,
        /// Failure classification.
        reason: OutboundFailureReason,
    },
    /// A selector chose an outbound.
    OutboundSelected {
        /// Selector tag.
        selector: &'a str,
        /// Chosen outbound tag.
        outbound: &'a str,
    },
    /// A selector health probe finished.
    HealthProbe {
        /// Selector tag when known.
        selector: Option<&'a str>,
        /// Outbound tag.
        outbound: &'a str,
        /// Probe latency.
        latency: Duration,
        /// Whether the probe connected.
        ok: bool,
    },
    /// A selector health state changed.
    HealthStateChanged {
        /// Selector tag.
        selector: &'a str,
        /// Outbound tag.
        outbound: &'a str,
        /// Whether the outbound is healthy.
        healthy: bool,
    },
    /// A handshake exceeded its absolute deadline.
    HandshakeTimeout {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Network when known.
        network: Option<Network>,
        /// Protocol when known.
        protocol: Option<ProtocolKind>,
    },
    /// A relay exceeded its idle or half-close deadline.
    RelayTimeout {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
        /// Outbound tag when known.
        outbound: Option<&'a str>,
        /// Network.
        network: Network,
    },
    /// A UDP session was created.
    UdpSessionOpened {
        /// Inbound tag when known.
        inbound: Option<&'a str>,
    },
    /// A DNS lookup moved to the fallback tier.
    DnsFallback {
        /// Lookup tier.
        tier: DnsTier,
    },
    /// A DNS lookup failed.
    DnsFailure {
        /// Lookup tier.
        tier: DnsTier,
        /// Failure classification.
        reason: DnsFailureReason,
    },
}
