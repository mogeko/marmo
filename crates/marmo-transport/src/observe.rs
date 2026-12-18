//! Small aggregate observation port for transport-internal metrics.
//!
//! This is deliberately narrower than tracing and is not a general event bus.
//! Events carry bounded classifications without tags, addresses, payloads, or
//! `marmo` types; `marmo` maps them to its metric events and configured tags.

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

/// Reason a transport or session request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RejectReason {
    /// Session or connection budget reached.
    SessionBudget,
    /// Dynamic session-memory byte budget reached.
    SessionMemoryBudget,
    /// Fixed session or buffer cap reached.
    SessionCap,
    /// Request or framing was malformed.
    Malformed,
    /// Other classified reason.
    Other,
}

/// Reason a packet or buffer was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DropReason {
    /// Packet exceeded a fixed size bound.
    Oversize,
    /// Dynamic buffer budget was exhausted.
    BufferBudget,
    /// Session or buffer cap was reached.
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

/// Outcome of a transport lifecycle.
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

/// One aggregate transport observation.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum TransportEvent<'a> {
    /// A pooled physical connection was opened.
    PoolConnectionOpened {
        /// Carrier.
        carrier: Carrier,
    },
    /// A pooled physical connection closed.
    PoolConnectionClosed {
        /// Carrier.
        carrier: Carrier,
        /// Close classification.
        outcome: CloseOutcome,
    },
    /// A pooled physical connection was retired.
    PoolConnectionRetired {
        /// Carrier.
        carrier: Carrier,
        /// Retirement classification.
        reason: RetireReason,
    },
    /// A session was created.
    SessionCreated {
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
    },
    /// An existing session was reused.
    SessionReused {
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
    },
    /// A session request was rejected.
    SessionRejected {
        /// Carrier.
        carrier: Carrier,
        /// Session kind.
        kind: SessionKind,
        /// Rejection classification.
        reason: RejectReason,
    },
    /// An XHTTP packet or buffer was dropped.
    XhttpDrop {
        /// Drop classification.
        reason: DropReason,
    },
    /// An XHTTP unpaired session expired.
    XhttpExpired {
        /// Session kind.
        kind: SessionKind,
    },
    /// An XHTTP migration completed.
    XhttpMigration {
        /// Migration outcome.
        outcome: MigrationOutcome,
    },
    /// A relay finished.
    RelayFinished {
        /// Close classification.
        outcome: CloseOutcome,
        /// Client to outbound bytes.
        client_to_remote: u64,
        /// Outbound to client bytes.
        remote_to_client: u64,
    },
    /// A bounded resource denied a request.
    BudgetDenied {
        /// Budget kind.
        kind: BudgetKind,
    },
    /// Reserved for future aggregate transport events without breaking matching.
    #[doc(hidden)]
    Other {
        /// Placeholder marker.
        marker: &'a str,
    },
}

/// Receives aggregate transport observations.
///
/// Implementations must not block or panic and must not re-enter the instance.
pub trait TransportObserver: Send + Sync {
    /// Records one aggregate transport event.
    fn record(&self, event: &TransportEvent<'_>);
}
