//! XHTTP H3 outbound connection manager (ADR-0040).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::BoxStream;
use marmo_transport::h3::{H3Client, H3ClientConnection, H3ClientOptions};
use marmo_transport::quic::{QuicClientEndpoint, QuicCongestion};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::direct::Dialer;
use crate::instance::OutboundTlsConfig;

/// One H3 connection per outbound, with reconnect on failure.
pub(crate) struct H3Runtime {
    endpoint: QuicClientEndpoint,
    server: Endpoint,
    options: H3ClientOptions,
    dialer: Dialer,
    token: CancellationToken,
    connection: Mutex<Option<Arc<H3ClientConnection>>>,
}

impl H3Runtime {
    /// Builds the runtime and its QUIC endpoint.
    pub(crate) fn new(
        token: CancellationToken, server: Endpoint, options: H3ClientOptions,
        tls: &OutboundTlsConfig, dialer: Dialer,
    ) -> io::Result<Arc<Self>> {
        let quic = tls.quic_options(None, QuicCongestion::Cubic, None);
        let endpoint = QuicClientEndpoint::bind(SocketAddr::from(([0, 0, 0, 0], 0)), quic)
            .or_else(|_| {
                let quic = tls.quic_options(None, QuicCongestion::Cubic, None);
                QuicClientEndpoint::bind(SocketAddr::from(([0_u16; 8], 0)), quic)
            })
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Arc::new(Self {
            endpoint,
            server,
            options,
            dialer,
            token: token.child_token(),
            connection: Mutex::new(None),
        }))
    }

    /// Opens one XHTTP stream on the shared H3 connection.
    pub(crate) async fn open(&self) -> io::Result<BoxStream> {
        let connection = self.connection().await?;
        connection
            .open_stream()
            .await
            .map_err(|error| io::Error::other(error.to_string()))
    }

    /// Closes the QUIC endpoint when the instance shuts down.
    pub(crate) fn supervisor(self: Arc<Self>) -> JoinHandle<()> {
        tokio::spawn(async move {
            self.token.cancelled().await;
            self.endpoint.close();
        })
    }

    async fn connection(&self) -> io::Result<Arc<H3ClientConnection>> {
        let mut guard = self.connection.lock().await;
        if let Some(connection) = guard.as_ref()
            && !connection.is_closed()
        {
            return Ok(Arc::clone(connection));
        }
        let remote = self
            .dialer
            .resolve(&self.server)
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        let quic = self
            .endpoint
            .connect(remote)
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        let connection = H3Client::new(self.options.clone())
            .connect(quic)
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        let connection = Arc::new(connection);
        *guard = Some(Arc::clone(&connection));
        Ok(connection)
    }
}
