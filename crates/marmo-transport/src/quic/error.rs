//! Typed errors for the QUIC adapter (ADR-0035).

use std::io;

use thiserror::Error;

use crate::tls::TlsError;

/// Why a QUIC endpoint, connection, stream, or datagram operation failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum QuicError {
    /// The UDP socket could not be bound.
    #[error("failed to bind the QUIC endpoint: {0}")]
    Bind(#[source] io::Error),
    /// The TLS or QUIC handshake failed.
    #[error("QUIC handshake failed: {0}")]
    Handshake(String),
    /// The connection failed after the handshake or during a stream
    /// operation.
    #[error("QUIC connection failed: {0}")]
    Connection(String),
    /// The endpoint or connection is closed.
    #[error("QUIC connection is closed")]
    Closed,
    /// The handshake exceeded its deadline.
    #[error("QUIC handshake timed out")]
    Timeout,
    /// The endpoint already owns its maximum number of connections.
    #[error("QUIC connection limit reached")]
    ConnectionLimit,
    /// TLS configuration or certificate parsing failed.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The ALPN list was empty, too long, or did not match the peer.
    #[error("invalid or unnegotiated QUIC ALPN protocol")]
    Alpn,
    /// The peer or local configuration does not support QUIC datagrams.
    #[error("QUIC datagrams are not supported")]
    DatagramsUnsupported,
    /// A datagram exceeded the negotiated maximum.
    #[error("QUIC datagram of {len} bytes exceeds the {max}-byte limit")]
    DatagramTooLarge {
        /// Payload length offered by the caller.
        len: usize,
        /// Largest payload the connection currently accepts.
        max: usize,
    },
    /// A fixed or caller-supplied QUIC parameter was invalid.
    #[error("invalid QUIC configuration: {0}")]
    Config(String),
    /// The TLS session could not export keying material.
    #[error("QUIC keying-material export failed: {0}")]
    Exporter(String),
    /// The network operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}
