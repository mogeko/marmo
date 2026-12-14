//! Pooled logical stream.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use marmo_transport::stream::BoxStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, watch};

use super::error::notify_capacity;

pub(super) struct PooledStream {
    pub(super) inner: BoxStream,
    pub(super) _pool_permit: Option<OwnedSemaphorePermit>,
    pub(super) _stream_permit: Option<OwnedSemaphorePermit>,
    pub(super) capacity: watch::Sender<u64>,
}

impl Drop for PooledStream {
    fn drop(&mut self) {
        self._pool_permit.take();
        self._stream_permit.take();
        notify_capacity(&self.capacity);
    }
}

impl AsyncRead for PooledStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PooledStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
