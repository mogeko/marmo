//! An established outbound connection.

use std::net::SocketAddr;

use marmo_transport::stream::BoxStream;

/// A TCP connection plus the local address chosen for it, when known.
pub(crate) struct Connected {
    pub(crate) stream: BoxStream,
    pub(crate) bound: Option<SocketAddr>,
}

impl Connected {
    pub(crate) fn with_bound(stream: BoxStream, bound: Option<SocketAddr>) -> Self {
        Self { stream, bound }
    }
}
