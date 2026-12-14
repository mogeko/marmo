//! One multiplexed QUIC connection (ADR-0035).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use quinn::{Connection, SendDatagramError, VarInt};
use tokio::sync::OwnedSemaphorePermit;

use super::QuicError;
use super::stream::{QuicRecvStream, QuicSendStream, QuicStream};

struct ConnectionInner {
    connection: Connection,
    _permit: Option<OwnedSemaphorePermit>,
    brutal: Option<Arc<AtomicU64>>,
}

/// A cloneable QUIC connection.
///
/// Cloning shares the same connection and admission permit. Dropping the last
/// handle closes the connection; active streams fail independently. Dropping
/// one stream resets only that stream.
#[derive(Clone)]
pub struct QuicConnection {
    inner: Arc<ConnectionInner>,
}

impl QuicConnection {
    pub(crate) fn new(
        connection: Connection, permit: Option<OwnedSemaphorePermit>,
        brutal: Option<Arc<AtomicU64>>,
    ) -> Self {
        Self {
            inner: Arc::new(ConnectionInner {
                connection,
                _permit: permit,
                brutal,
            }),
        }
    }

    /// Updates the fixed rate of a Brutal-configured connection.
    ///
    /// A rate of `0` selects the BBR fallback.
    pub fn set_bandwidth(&self, rate_bps: u64) {
        if let Some(rate) = self.inner.brutal.as_ref() {
            rate.store(rate_bps, Ordering::Relaxed);
        }
    }

    /// Opens one bidirectional stream.
    pub async fn open_bi(&self) -> Result<QuicStream, QuicError> {
        let (send, recv) = self
            .inner
            .connection
            .open_bi()
            .await
            .map_err(connection_error)?;
        Ok(QuicStream::new(send, recv))
    }

    /// Accepts the next bidirectional stream opened by the peer.
    pub async fn accept_bi(&self) -> Result<QuicStream, QuicError> {
        let (send, recv) = self
            .inner
            .connection
            .accept_bi()
            .await
            .map_err(connection_error)?;
        Ok(QuicStream::new(send, recv))
    }

    /// Opens one unidirectional send stream.
    pub async fn open_uni(&self) -> Result<QuicSendStream, QuicError> {
        let send = self
            .inner
            .connection
            .open_uni()
            .await
            .map_err(connection_error)?;
        Ok(QuicSendStream::new(send))
    }

    /// Accepts the next unidirectional stream opened by the peer.
    pub async fn accept_uni(&self) -> Result<QuicRecvStream, QuicError> {
        let recv = self
            .inner
            .connection
            .accept_uni()
            .await
            .map_err(connection_error)?;
        Ok(QuicRecvStream::new(recv))
    }

    /// Sends one unreliable, unordered datagram.
    ///
    /// The adapter does not queue or fragment. When the fixed send buffer is
    /// full, `quinn` may discard the oldest queued datagram.
    pub fn send_datagram(&self, payload: Bytes) -> Result<(), QuicError> {
        let length = payload.len();
        let Some(maximum) = self.max_datagram_size() else {
            return Err(QuicError::DatagramsUnsupported);
        };
        if length > maximum {
            return Err(QuicError::DatagramTooLarge {
                len: length,
                max: maximum,
            });
        }
        self.inner
            .connection
            .send_datagram(payload)
            .map_err(|error| match error {
                SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled => {
                    QuicError::DatagramsUnsupported
                }
                SendDatagramError::TooLarge => QuicError::DatagramTooLarge {
                    len: length,
                    max: maximum,
                },
                SendDatagramError::ConnectionLost(error) => {
                    QuicError::Connection(error.to_string())
                }
            })
    }

    /// Receives one datagram.
    pub async fn read_datagram(&self) -> Result<Bytes, QuicError> {
        self.inner
            .connection
            .read_datagram()
            .await
            .map_err(|error| QuicError::Connection(error.to_string()))
    }

    /// Largest datagram the peer currently accepts, or `None` when datagrams
    /// are not negotiated.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.connection.max_datagram_size()
    }

    /// Exports TLS keying material for this connection.
    pub fn export_keying_material(
        &self, output: &mut [u8], label: &[u8], context: &[u8],
    ) -> Result<(), QuicError> {
        self.inner
            .connection
            .export_keying_material(output, label, context)
            .map_err(|error| QuicError::Exporter(format!("{error:?}")))
    }

    #[cfg(feature = "http3")]
    pub(crate) fn raw(&self) -> Connection {
        self.inner.connection.clone()
    }

    /// The peer UDP address.
    #[must_use]
    pub fn remote_address(&self) -> std::net::SocketAddr {
        self.inner.connection.remote_address()
    }

    /// Whether the connection has closed for any reason.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.connection.close_reason().is_some()
    }

    /// Waits until the connection closes for any reason.
    pub async fn wait_closed(&self) {
        let _ = self.inner.connection.closed().await;
    }

    /// Closes the connection immediately.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.inner
            .connection
            .close(VarInt::from_u32(error_code), reason);
    }
}

impl std::fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicConnection")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

fn connection_error(error: quinn::ConnectionError) -> QuicError {
    QuicError::Connection(error.to_string())
}
