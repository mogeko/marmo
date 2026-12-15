//! An established outbound connection.

use std::net::SocketAddr;

use marmo_transport::stream::BoxStream;
use tokio::sync::OwnedSemaphorePermit;

/// A TCP connection plus the local address chosen for it, when known.
pub(crate) struct Connected {
    pub(crate) stream: BoxStream,
    pub(crate) bound: Option<SocketAddr>,
    _outbound_connection: Option<OwnedSemaphorePermit>,
    _outbound_session: Option<OwnedSemaphorePermit>,
}

impl Connected {
    pub(crate) fn with_bound(stream: BoxStream, bound: Option<SocketAddr>) -> Self {
        Self {
            stream,
            bound,
            _outbound_connection: None,
            _outbound_session: None,
        }
    }

    pub(crate) fn with_outbound_permits(
        mut self, connection: OwnedSemaphorePermit, session: OwnedSemaphorePermit,
    ) -> Self {
        self._outbound_connection = Some(connection);
        self._outbound_session = Some(session);
        self
    }
}
