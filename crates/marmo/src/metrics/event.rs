//! Observable metric events.

use std::time::Duration;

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
