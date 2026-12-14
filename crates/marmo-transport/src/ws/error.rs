//! WebSocket errors.

use std::io;

use thiserror::Error;

/// Why a WebSocket handshake or stream failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WsError {
    /// The request URI or headers were invalid.
    #[error("invalid WebSocket request: {0}")]
    Request(String),
    /// The server selected a subprotocol the client did not offer.
    #[error("unexpected WebSocket subprotocol '{0}'")]
    Subprotocol(String),
    /// The server rejected the request path.
    #[error("wrong WebSocket path")]
    Path,
    /// The opening handshake failed.
    #[error("WebSocket handshake failed: {0}")]
    Handshake(String),
    /// The byte stream failed.
    #[error("WebSocket stream failed: {0}")]
    Io(#[from] io::Error),
}
