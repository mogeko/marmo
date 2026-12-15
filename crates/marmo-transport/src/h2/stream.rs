//! HTTP/2 transport on the `h2` crate (ADR-0016, ADR-0022, ADR-0031).
//!
//! A `PUT` request carries a byte stream over the request body; the response
//! body is the other direction. [`H2ClientConnection`] and
//! [`H2ServerConnection`] expose connection-level multiplexing: many logical
//! byte streams share one HTTP/2 connection. [`H2Client::connect`] and
//! [`H2Server::accept`] remain one-shot wrappers for standalone callers and
//! tests.
//!
//! Pooling policy (connection and stream counts, admission, and the
//! per-connection handshake deadline of ADR-0015) lives in `marmo`; the HTTP/2
//! adapter starts no timers of its own. This crate owns framing, HPACK, flow
//! control, per-stream bridging, and the relay's idle/half-close timers.
//! Dropping one stream resets only that stream. Dropping a connection object
//! closes the connection and fails every stream on it.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Response, StatusCode, header};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::grpc::{self, GrpcError};
use crate::stream::BoxStream;

use super::client::KeepAlive;
use super::error::H2Error;
use super::options::H2ClientOptions;
struct H2Stream {
    send: SendStream<Bytes>,
    recv: Option<RecvStream>,
    pending_response: Option<h2::client::ResponseFuture>,
    read: Option<Bytes>,
    closed: bool,
    read_done: bool,
    trailers_pending: bool,
    shutdown_trailers: Option<http::HeaderMap>,
    expect_trailers: bool,
    keepalive: KeepAlive,
    runtime: Option<tokio::runtime::Handle>,
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        let keepalive = std::mem::replace(&mut self.keepalive, KeepAlive::None);
        if self.closed
            && !self.read_done
            && let (Some(recv), Some(runtime)) = (self.recv.take(), self.runtime.take())
        {
            runtime.spawn(async move {
                let mut recv = recv;
                while let Some(result) = recv.data().await {
                    match result {
                        Ok(chunk) => {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                        }
                        Err(_) => break,
                    }
                }
                drop(recv);
                drop(keepalive);
            });
            return;
        }
        match keepalive {
            KeepAlive::None | KeepAlive::Client { .. } | KeepAlive::Tracked { .. } => {}
            KeepAlive::Server { connection, stop } => {
                if let Some(stop) = stop {
                    let _ = stop.send(());
                } else {
                    connection.abort();
                }
            }
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.read_done {
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if me.pending_response.is_some() {
            let result = {
                let response = me.pending_response.as_mut().expect("response");
                Pin::new(response).poll(cx)
            };
            match result {
                Poll::Ready(Ok(response)) => {
                    me.pending_response = None;
                    if let Err(error) = validate_grpc_response(&response) {
                        me.read_done = true;
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    me.recv = Some(response.into_body());
                }
                Poll::Ready(Err(error)) => {
                    me.pending_response = None;
                    me.read_done = true;
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        loop {
            if let Some(chunk) = me.read.take() {
                if chunk.is_empty() {
                    continue;
                }
                let copied = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..copied]);
                if copied < chunk.len() {
                    me.read = Some(chunk.slice(copied..));
                }
                let Some(recv) = me.recv.as_mut() else {
                    return Poll::Ready(Err(closed()));
                };
                recv.flow_control()
                    .release_capacity(copied)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(()));
            }
            let Some(recv) = me.recv.as_mut() else {
                return Poll::Ready(Err(closed()));
            };
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => me.read = Some(chunk),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    if me.expect_trailers {
                        me.trailers_pending = true;
                    }
                    return finish_read(me, cx);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn validate_grpc_response(response: &Response<RecvStream>) -> Result<(), H2Error> {
    if response.status() != StatusCode::OK {
        return Err(H2Error::Status(response.status().as_u16()));
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !grpc::is_content_type(content_type) {
        return Err(H2Error::Grpc(GrpcError::Protocol(
            "response content-type is not application/grpc".into(),
        )));
    }
    Ok(())
}

fn finish_read(me: &mut H2Stream, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    if me.trailers_pending {
        let Some(recv) = me.recv.as_mut() else {
            return Poll::Ready(Err(closed()));
        };
        match recv.poll_trailers(cx) {
            Poll::Ready(Ok(Some(trailers))) => {
                me.read_done = true;
                if let Err(error) = grpc::validate_trailers(&trailers) {
                    return Poll::Ready(Err(error.io()));
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Ok(None)) => {
                me.read_done = true;
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(io::Error::other(error)));
            }
            Poll::Pending => return Poll::Pending,
        }
    }
    me.read_done = true;
    Poll::Ready(Ok(()))
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.closed {
            return Poll::Ready(Err(closed()));
        }
        loop {
            let capacity = me.send.capacity();
            if capacity > 0 {
                let length = buf.len().min(capacity);
                let data = Bytes::copy_from_slice(&buf[..length]);
                me.send.send_data(data, false).map_err(io::Error::other)?;
                return Poll::Ready(Ok(length));
            }
            me.send.reserve_capacity(buf.len());
            match me.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => return Poll::Ready(Err(closed())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.closed {
            return Poll::Ready(Ok(()));
        }
        let result = match me.shutdown_trailers.take() {
            Some(trailers) => me.send.send_trailers(trailers),
            None => me.send.send_data(Bytes::new(), true),
        };
        if let Err(error) = result {
            // The peer may have ended the stream first. Shutdown is
            // idempotent, so a user error with no protocol reason means the
            // stream is already inactive.
            if error.reason().is_some() || error.is_io() {
                return Poll::Ready(Err(io::Error::other(error)));
            }
        }
        me.closed = true;
        Poll::Ready(Ok(()))
    }
}

pub(super) fn validate_options(options: &H2ClientOptions) -> Result<(), H2Error> {
    if options.host.is_empty()
        || options
            .host
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'@' | b'/' | b'?' | b'#'))
        || !options.path.starts_with('/')
        || options
            .path
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f)
    {
        return Err(H2Error::Request("invalid authority or path".into()));
    }
    Ok(())
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "HTTP/2 stream is closed")
}

pub(super) fn bridge(
    send: SendStream<Bytes>, recv: Option<RecvStream>,
    pending_response: Option<h2::client::ResponseFuture>, keepalive: KeepAlive,
    shutdown_trailers: Option<http::HeaderMap>, expect_trailers: bool,
) -> BoxStream {
    Box::new(H2Stream {
        send,
        recv,
        pending_response,
        read: None,
        closed: false,
        read_done: false,
        trailers_pending: false,
        shutdown_trailers,
        expect_trailers,
        keepalive,
        runtime: tokio::runtime::Handle::try_current().ok(),
    })
}
