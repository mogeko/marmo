//! Erased stream, layer, and future boundaries shared by transports.

use std::future::Future;
use std::pin::Pin;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(feature = "tls")]
use crate::tls::TlsError;
#[cfg(feature = "ws")]
use crate::ws::WsError;

pub use crate::budget::{BufferLease, ByteBudget};

/// Duplex, ordered bytes with half-close support.
///
/// This is a bound, not a bespoke vtable: any `AsyncRead + AsyncWrite` is a
/// stream, and dropping it closes it.
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

/// A boxed stream used at layer boundaries.
pub type BoxStream = Box<dyn AsyncStream>;

/// A boxed future used by the object-safe layer boundary.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An accepted stream plus transport metadata that later layers preserve.
pub struct AcceptedStream {
    /// The wrapped stream.
    pub stream: BoxStream,
    /// ALPN selected by the transport, if any.
    pub alpn: Option<Vec<u8>>,
}

/// Lifecycle contract for a multiplexed transport connection.
///
/// A connection accepts leases while active, stops admitting new operations on
/// [`retire`](Self::retire), drains active leases, completes protocol-level
/// graceful shutdown on [`close`](Self::close), and only uses
/// [`abort`](Self::abort) as a forced path.
pub trait ConnectionLifecycle: Send + Sync {
    /// Stops admitting new operations without disturbing active leases.
    fn retire(&self);

    /// Resolves when every active stream/request lease has been released.
    fn wait_drained(&self) -> BoxFuture<'_, ()>;

    /// Starts the transport's graceful shutdown sequence.
    fn close(&self);

    /// Forced close used when the drain deadline expires.
    fn abort(&self);

    /// Whether the connection has finished closing.
    fn is_closed(&self) -> bool;
}

/// One transport layer wrapped around a stream.
///
/// Layers are built from config at startup and applied in order, so the hot
/// path sees only the resulting [`BoxStream`] (ADR-0004, ADR-0017).
pub trait Layer: Send + Sync {
    /// Wraps an outbound stream.
    fn wrap<'a>(&'a self, inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>>;

    /// Wraps an inbound stream. Client-only layers return
    /// [`LayerError::Unsupported`].
    fn accept<'a>(&'a self, _inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async { Err(LayerError::Unsupported) })
    }

    /// Wraps an inbound stream while preserving transport metadata.
    ///
    /// Layers that do not inspect metadata use this default, which keeps the
    /// ALPN selected by an inner TLS layer.
    fn accept_stream<'a>(
        &'a self, inner: AcceptedStream,
    ) -> BoxFuture<'a, Result<AcceptedStream, LayerError>> {
        let alpn = inner.alpn;
        Box::pin(async move {
            self.accept(inner.stream)
                .await
                .map(|stream| AcceptedStream { stream, alpn })
        })
    }
}

/// Why a transport layer rejected a stream.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LayerError {
    /// The layer does not implement this direction.
    #[error("transport layer does not support this direction")]
    Unsupported,
    /// TLS setup or the handshake failed.
    #[cfg(feature = "tls")]
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// WebSocket setup or the handshake failed.
    #[cfg(feature = "ws")]
    #[error(transparent)]
    Ws(#[from] WsError),
}
