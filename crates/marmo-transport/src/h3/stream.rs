//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use http::{Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use super::options::{H3_BUFFER, H3_CHUNK};
use crate::lifecycle::ActivityGuard;
use crate::stream::BoxStream;

/// Buffer for each direction of an H3 stream.
pub(super) async fn reject_h3<S>(stream: &mut h3::server::RequestStream<S, Bytes>)
where
    S: h3::quic::SendStream<Bytes>,
{
    let response = Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(())
        .expect("static response");
    let _ = stream.send_response(response).await;
    let _ = stream.finish().await;
}

pub(super) fn client_stream<S, R>(
    mut send: h3::client::RequestStream<S, Bytes>, mut recv: h3::client::RequestStream<R, Bytes>,
    lease: ActivityGuard,
) -> BoxStream
where
    S: h3::quic::SendStream<Bytes> + Send + 'static,
    R: h3::quic::RecvStream + Send + 'static,
{
    let (read, inbound) = tokio::io::duplex(H3_BUFFER);
    let (outbound, write) = tokio::io::duplex(H3_BUFFER);
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let (send_done, send_finished) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _lease = lease;
        let send_loop = async {
            let mut outbound = outbound;
            let mut buffer = vec![0_u8; H3_CHUNK];
            loop {
                match outbound.read(&mut buffer).await {
                    Ok(0) => {
                        let _ = send.finish().await;
                        break;
                    }
                    Ok(length) => {
                        if send
                            .send_data(Bytes::copy_from_slice(&buffer[..length]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send_done.send(());
        };
        let recv_loop = async {
            let mut inbound = inbound;
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut data)) => {
                        let bytes = data.copy_to_bytes(data.remaining());
                        if inbound.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            let _ = inbound.shutdown().await;
        };
        tokio::select! {
            () = async {
                tokio::join!(send_loop, recv_loop);
            } => {}
            _ = cancel_rx => {}
        }
    });
    drop(task);
    Box::new(H3Stream {
        read,
        write,
        cancel: Some(cancel_tx),
        send_finished: Some(send_finished),
    })
}

pub(super) fn server_stream<S, R>(
    mut send: h3::server::RequestStream<S, Bytes>, mut recv: h3::server::RequestStream<R, Bytes>,
    lease: ActivityGuard,
) -> BoxStream
where
    S: h3::quic::SendStream<Bytes> + Send + 'static,
    R: h3::quic::RecvStream + Send + 'static,
{
    let (read, inbound) = tokio::io::duplex(H3_BUFFER);
    let (outbound, write) = tokio::io::duplex(H3_BUFFER);
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let (send_done, send_finished) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _lease = lease;
        let send_loop = async {
            let mut outbound = outbound;
            let mut buffer = vec![0_u8; H3_CHUNK];
            loop {
                match outbound.read(&mut buffer).await {
                    Ok(0) => {
                        let _ = send.finish().await;
                        break;
                    }
                    Ok(length) => {
                        if send
                            .send_data(Bytes::copy_from_slice(&buffer[..length]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = send_done.send(());
        };
        let recv_loop = async {
            let mut inbound = inbound;
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut data)) => {
                        let bytes = data.copy_to_bytes(data.remaining());
                        if inbound.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            let _ = inbound.shutdown().await;
        };
        tokio::select! {
            () = async {
                tokio::join!(send_loop, recv_loop);
            } => {}
            _ = cancel_rx => {}
        }
    });
    drop(task);
    Box::new(H3Stream {
        read,
        write,
        cancel: Some(cancel_tx),
        send_finished: Some(send_finished),
    })
}

struct H3Stream {
    read: DuplexStream,
    write: DuplexStream,
    cancel: Option<oneshot::Sender<()>>,
    send_finished: Option<oneshot::Receiver<()>>,
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
    }
}

impl AsyncRead for H3Stream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        match Pin::new(&mut me.write).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        let Some(receiver) = me.send_finished.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(receiver).poll(cx) {
            Poll::Ready(_) => {
                me.send_finished = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
