//! HTTP/2 transport on the `h2` crate (ADR-0016, ADR-0022, ADR-0031).
//!
//! A `PUT` request carries a byte stream over the request body; the response
//! body is the other direction. [`H2ClientConnection`] and
//! [`H2ServerConnection`] expose connection-level multiplexing: many logical
//! byte streams share one HTTP/2 connection. [`H2Client::connect`] and
//! [`H2Server::accept`] remain one-shot wrappers for standalone callers and
//! tests.
//!
//! Pooling policy (connection and stream counts, admission, and the
//! per-connection handshake deadline of ADR-0015) lives in `marmo`; the HTTP/2
//! adapter starts no timers of its own. This crate owns framing, HPACK, flow
//! control, per-stream bridging, and the relay's idle/half-close timers.
//! Dropping one stream resets only that stream. Dropping a connection object
//! closes the connection and fails every stream on it.

use std::sync::Arc;
use std::time::Duration;

use crate::grpc::GrpcOptions;
use crate::xhttp::{XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable};

pub(super) const MAX_FRAME: u32 = 16 * 1024;
/// Default concurrent streams advertised by the H2 server.
pub const DEFAULT_MAX_STREAMS: u32 = 256;
/// Largest header list accepted.
pub(super) const MAX_HEADER_LIST: u32 = 8 * 1024;
/// How long a read-idle PING waits for its PONG, matching Go's default.
pub(super) const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// How an HTTP/2 stream is framed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum H2Mode {
    /// An opaque byte tunnel, used by the VLESS/VMess h2 transport.
    #[default]
    Tunnel,
    /// gRPC messages and trailers (ADR-0038).
    Grpc(GrpcOptions),
    /// XHTTP request metadata (ADR-0039, ADR-0041).
    Xhttp(XhttpOptions),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StreamKind {
    Tunnel,
    Grpc,
    Xhttp,
}

/// Parameters for an HTTP/2 client.
#[derive(Clone, Debug)]
pub struct H2ClientOptions {
    /// `:authority`/`Host` value.
    pub host: String,
    /// Request path, starting with `/`; must be `/` in gRPC mode.
    pub path: String,
    /// Whether the stream is carried over TLS.
    pub tls: bool,
    /// Stream framing.
    pub mode: H2Mode,
    /// Keepalive PING interval; `None` disables it.
    pub keep_alive: Option<Duration>,
}

impl H2ClientOptions {
    /// Whether this client opens XHTTP packet-up sessions.
    #[must_use]
    pub fn is_packet_up(&self) -> bool {
        matches!(&self.mode, H2Mode::Xhttp(xhttp) if xhttp.client_mode() == XhttpMode::PacketUp)
    }
}

/// Parameters for an HTTP/2 server.
#[derive(Clone, Debug)]
pub struct H2ServerOptions {
    /// Accepted request path; must be `/` in gRPC mode.
    pub path: String,
    /// Stream framing.
    pub mode: H2Mode,
    /// Concurrent streams advertised to the peer and queued for the caller.
    pub max_streams: u32,
    /// Shared stream-up session table, when XHTTP stream-up is enabled.
    pub sessions: Option<Arc<XhttpSessionTable>>,
    /// Shared packet-up session table, when XHTTP packet-up is enabled.
    pub packets: Option<Arc<XhttpPacketTable>>,
    /// Shared auto session table, when XHTTP auto is enabled.
    pub auto: Option<Arc<XhttpAutoTable>>,
}
