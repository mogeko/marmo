//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use tokio::io::AsyncRead;

use crate::xhttp::{XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable};

pub(super) const H3_BUFFER: usize = 16 * 1024;
/// Largest DATA chunk written to H3.
pub(super) const H3_CHUNK: usize = 16 * 1024;
/// Largest response body collected by [`request_with_body`].
pub(super) const H3_CLIENT_BODY: usize = 1024 * 1024;
/// Request streams queued by one server connection.
pub(super) const H3_STREAMS: usize = 16;

/// A bounded HTTP/3 response.
pub type H3Response = Response<()>;

/// A bounded response body.
pub enum H3Body {
    /// Inline bytes.
    Bytes(Bytes),
    /// A bounded reader delivered in HTTP/3 DATA chunks.
    Reader(Box<dyn AsyncRead + Send + Unpin + 'static>),
}

impl fmt::Debug for H3Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => formatter
                .debug_struct("Bytes")
                .field("len", &bytes.len())
                .finish(),
            Self::Reader(_) => formatter.write_str("Reader(..)"),
        }
    }
}

/// Limits applied while accepting one HTTP/3 request and sending its reply.
#[derive(Clone, Copy, Debug)]
pub struct H3Limits {
    /// Deadline for the request and response head.
    pub handshake_timeout: Duration,
    /// Maximum bytes in the body.
    pub max_body: u64,
    /// Maximum time without progress.
    pub idle_timeout: Duration,
    /// Maximum total body time.
    pub total_timeout: Duration,
}

impl Default for H3Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            max_body: 64 * 1024 * 1024,
            idle_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(10 * 60),
        }
    }
}

/// A response head plus an optional bounded body.
#[derive(Debug)]
pub struct H3Reply {
    /// Response status and headers.
    pub response: H3Response,
    /// Response body.
    pub body: H3Body,
}

impl H3Reply {
    /// Builds an empty-body reply.
    #[must_use]
    pub fn empty(response: H3Response) -> Self {
        Self {
            response,
            body: H3Body::Bytes(Bytes::new()),
        }
    }

    /// Builds an inline body reply.
    #[must_use]
    pub fn from_bytes(response: H3Response, body: impl Into<Bytes>) -> Self {
        Self {
            response,
            body: H3Body::Bytes(body.into()),
        }
    }
}

/// Parameters for an XHTTP H3 client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H3ClientOptions {
    /// `:authority` value.
    pub host: String,
    /// XHTTP path metadata.
    pub xhttp: XhttpOptions,
}

impl H3ClientOptions {
    /// Whether this client opens XHTTP packet-up sessions.
    #[must_use]
    pub fn is_packet_up(&self) -> bool {
        self.xhttp.client_mode() == XhttpMode::PacketUp
    }
}

/// Parameters for an XHTTP H3 server.
#[derive(Clone, Debug)]
pub struct H3ServerOptions {
    /// XHTTP path metadata.
    pub xhttp: XhttpOptions,
    /// Shared stream-up session table, when stream-up is enabled.
    pub sessions: Option<Arc<XhttpSessionTable>>,
    /// Shared packet-up session table, when packet-up is enabled.
    pub packets: Option<Arc<XhttpPacketTable>>,
    /// Shared auto session table, when auto is enabled.
    pub auto: Option<Arc<XhttpAutoTable>>,
}
