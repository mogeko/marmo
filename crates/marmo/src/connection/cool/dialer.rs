//! Mux.Cool session dialer.

use std::io;
use std::sync::Arc;

use marmo_transport::stream::{BoxFuture, BoxStream, ByteBudget};
use tokio_util::sync::CancellationToken;

use super::super::pool::SessionDialer;
use super::connection::MuxCoolConnection;

/// Opens one protocol-specific mux connection.
pub(crate) trait MuxDialer: Send + Sync + 'static {
    /// Dials the server and sends the protocol mux request.
    fn dial(&self) -> BoxFuture<'_, io::Result<BoxStream>>;

    /// Bytes the server sends before the first Mux.Cool frame.
    fn handshake_len(&self) -> usize {
        0
    }
}

/// Adapts a protocol mux dialer to the session pool.
pub(crate) struct MuxCoolSessionDialer {
    dialer: Arc<dyn MuxDialer>,
    token: CancellationToken,
    memory: ByteBudget,
}

impl MuxCoolSessionDialer {
    pub(crate) fn new(
        dialer: Arc<dyn MuxDialer>, token: CancellationToken, memory: ByteBudget,
    ) -> Self {
        Self {
            dialer,
            token,
            memory,
        }
    }
}

impl SessionDialer<MuxCoolConnection> for MuxCoolSessionDialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<MuxCoolConnection>> {
        Box::pin(async move {
            let stream = self.dialer.dial().await?;
            MuxCoolConnection::start_with_budget(
                stream,
                self.token.clone(),
                self.dialer.handshake_len(),
                self.memory.clone(),
            )
        })
    }
}
