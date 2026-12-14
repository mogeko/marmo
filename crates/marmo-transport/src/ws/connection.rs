//! WebSocket connection result.

use crate::stream::BoxStream;

/// A connected WebSocket stream and its negotiated parameters.
pub struct WsConnection {
    /// The byte stream over WebSocket messages.
    pub stream: BoxStream,
    /// The selected subprotocol, if any.
    pub subprotocol: Option<String>,
    /// Whether permessage-deflate was negotiated.
    pub compression: bool,
}

impl std::fmt::Debug for WsConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsConnection")
            .field("subprotocol", &self.subprotocol)
            .field("compression", &self.compression)
            .finish_non_exhaustive()
    }
}
