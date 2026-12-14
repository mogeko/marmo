//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use thiserror::Error;

use crate::xhttp::XhttpError;

/// Why the HTTP/3 request adapter failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum H3Error {
    /// The HTTP/3 handshake or request failed.
    #[error("HTTP/3 request failed: {0}")]
    Request(String),
    /// The peer closed before the response head arrived.
    #[error("HTTP/3 peer closed")]
    Closed,
    /// The server answered with a status other than 200.
    #[error("HTTP/3 server returned status {0}")]
    Status(u16),
    /// The request head was invalid.
    #[error("invalid HTTP/3 request")]
    Protocol,
    /// XHTTP metadata or header construction failed.
    #[error(transparent)]
    Xhttp(#[from] XhttpError),
    /// The adapter was dropped or cancelled.
    #[error("HTTP/3 operation cancelled")]
    Cancelled,
    /// The response body exceeded its configured limit.
    #[error("HTTP/3 response body is too large")]
    BodyTooLarge,
    /// The response body did not make progress in time.
    #[error("HTTP/3 response body timed out")]
    Timeout,
}
