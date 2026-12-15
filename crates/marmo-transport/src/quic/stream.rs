//! Stream adapters over `quinn` send and receive halves (ADR-0035).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::lifecycle::ActivityGuard;

/// A bidirectional QUIC stream.
///
/// Shutting down the write half sends a QUIC FIN and leaves the read half
/// usable, matching the half-close contract in `docs/architecture.md` §8.2.
pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    closed: bool,
    _lease: ActivityGuard,
}

impl QuicStream {
    pub(crate) fn new(send: SendStream, recv: RecvStream, lease: ActivityGuard) -> Self {
        Self {
            send,
            recv,
            closed: false,
            _lease: lease,
        }
    }
}

impl std::fmt::Debug for QuicStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicStream").finish_non_exhaustive()
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().recv), cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.closed {
            return Poll::Ready(Ok(()));
        }
        match AsyncWrite::poll_shutdown(Pin::new(&mut me.send), cx) {
            Poll::Ready(Ok(())) => {
                me.closed = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// The send half of a unidirectional QUIC stream.
pub struct QuicSendStream {
    send: SendStream,
    closed: bool,
    _lease: ActivityGuard,
}

impl QuicSendStream {
    pub(crate) fn new(send: SendStream, lease: ActivityGuard) -> Self {
        Self {
            send,
            closed: false,
            _lease: lease,
        }
    }
}

impl std::fmt::Debug for QuicSendStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSendStream").finish_non_exhaustive()
    }
}

impl AsyncWrite for QuicSendStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.get_mut().send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.closed {
            return Poll::Ready(Ok(()));
        }
        match AsyncWrite::poll_shutdown(Pin::new(&mut me.send), cx) {
            Poll::Ready(Ok(())) => {
                me.closed = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// The receive half of a unidirectional QUIC stream.
pub struct QuicRecvStream {
    recv: RecvStream,
    _lease: ActivityGuard,
}

impl QuicRecvStream {
    pub(crate) fn new(recv: RecvStream, lease: ActivityGuard) -> Self {
        Self {
            recv,
            _lease: lease,
        }
    }
}

impl std::fmt::Debug for QuicRecvStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicRecvStream").finish_non_exhaustive()
    }
}

impl AsyncRead for QuicRecvStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().recv), cx, buf)
    }
}
