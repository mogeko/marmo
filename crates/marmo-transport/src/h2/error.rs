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

use std::io;

use thiserror::Error;

use crate::grpc::GrpcError;
use crate::xhttp::XhttpError;

/// Why the HTTP/2 transport failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum H2Error {
    /// The request head could not be built.
    #[error("invalid HTTP/2 request: {0}")]
    Request(String),
    /// The response head could not be built.
    #[error("invalid HTTP/2 response: {0}")]
    Response(String),
    /// The handshake or stream failed.
    #[error("HTTP/2 handshake failed: {0}")]
    Handshake(String),
    /// The server answered with a status other than 200.
    #[error("HTTP/2 server returned status {0}")]
    Status(u16),
    /// The request did not match the configured method, path, or type.
    ///
    /// [`crate::h2::H2ServerConnection::accept_stream`] returns this for one rejected
    /// stream; the connection remains usable.
    #[error("invalid HTTP/2 request")]
    Protocol,
    /// The peer closed the connection before a stream was accepted.
    #[error("HTTP/2 connection is closed")]
    Closed,
    /// gRPC framing or trailer validation failed.
    #[error(transparent)]
    Grpc(#[from] GrpcError),
    /// XHTTP path or padding metadata failed.
    #[error(transparent)]
    Xhttp(#[from] XhttpError),
    /// The byte stream failed.
    #[error("HTTP/2 stream failed: {0}")]
    Io(#[from] io::Error),
}
