//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::future::Future;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use h3_quinn::Connection as H3Connection;
use http::Request;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use super::error::H3Error;
use super::options::{H3_CHUNK, H3_CLIENT_BODY, H3Body, H3Limits, H3Reply, H3Response};

use crate::quic::QuicConnection;

/// Keeps the client HTTP/3 state alive after authentication.
///
/// Dropping this guard closes the HTTP/3 connection state. It must live for as
/// long as the QUIC connection is used for proxy streams and datagrams.
pub struct H3ClientGuard {
    _connection: h3::client::Connection<H3Connection, Bytes>,
    _sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

/// Sends one HTTP/3 request and returns its response head and a guard that
/// keeps the HTTP/3 state alive while the QUIC connection carries proxy data.
pub async fn request(
    connection: QuicConnection, request: Request<()>,
) -> Result<(H3Response, H3ClientGuard), H3Error> {
    let (response, _body, guard) = request_with_body(connection, request).await?;
    Ok((response, guard))
}

/// Sends one HTTP/3 request and returns its response head, body, and guard.
///
/// The returned body is capped at 1 MiB; a larger response is an error.
pub async fn request_with_body(
    connection: QuicConnection, request: Request<()>,
) -> Result<(H3Response, Bytes, H3ClientGuard), H3Error> {
    let (mut client, mut sender) = h3::client::new(H3Connection::new(connection.raw()))
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    let mut request = Box::pin(send_and_receive(&mut sender, request));
    let (response, body) = tokio::select! {
        biased;
        _ = client.wait_idle() => return Err(H3Error::Closed),
        result = &mut request => result?,
    };
    drop(request);
    Ok((
        response,
        body,
        H3ClientGuard {
            _connection: client,
            _sender: sender,
        },
    ))
}

/// The peer may stop our request upload as soon as it has read the request
/// headers and produced a response. That stops only the upload half; the
/// response stream is still authoritative and must be read to completion.
pub(super) fn finish_upload(result: Result<(), h3::error::StreamError>) -> Result<(), H3Error> {
    match result {
        Ok(()) => Ok(()),
        Err(h3::error::StreamError::RemoteTerminate { .. }) => Ok(()),
        Err(error) => Err(H3Error::Request(error.to_string())),
    }
}

async fn send_and_receive(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, request: Request<()>,
) -> Result<(H3Response, Bytes), H3Error> {
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    finish_upload(stream.finish().await)?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    let mut body = BytesMut::new();
    while let Some(mut data) = stream
        .recv_data()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?
    {
        let data = data.copy_to_bytes(data.remaining());
        if data.len() > H3_CLIENT_BODY.saturating_sub(body.len()) {
            return Err(H3Error::BodyTooLarge);
        }
        body.extend_from_slice(&data);
    }
    let _ = stream
        .recv_trailers()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    Ok((response, body.freeze()))
}

/// Keeps the server HTTP/3 state alive after authentication.
///
/// Dropping this guard closes the HTTP/3 connection state. It must live for as
/// long as the QUIC connection is used for proxy streams and datagrams.
pub struct H3ServerGuard {
    _server: h3::server::Connection<H3Connection, Bytes>,
}

fn budget(started: &Instant, limits: &H3Limits) -> Result<Duration, H3Error> {
    let remaining = limits.total_timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(H3Error::Timeout);
    }
    Ok(limits.idle_timeout.min(remaining))
}

/// Accepts one HTTP/3 request, lets `handler` build the response, and returns
/// a guard that keeps the HTTP/3 state alive while the QUIC connection carries
/// proxy data.
pub async fn serve<F>(connection: QuicConnection, handler: F) -> Result<H3ServerGuard, H3Error>
where
    F: FnOnce(&Request<()>) -> H3Reply + Send,
{
    serve_with(
        connection,
        move |request| {
            let reply = handler(&request);
            async move { reply }
        },
        H3Limits::default(),
    )
    .await
}

/// Accepts one HTTP/3 request and applies explicit body limits while sending
/// the reply.
pub async fn serve_with<F, Fut>(
    connection: QuicConnection, handler: F, limits: H3Limits,
) -> Result<H3ServerGuard, H3Error>
where
    F: FnOnce(Request<()>) -> Fut + Send,
    Fut: Future<Output = H3Reply> + Send,
{
    let (server, mut stream, body) = timeout(limits.handshake_timeout, async {
        let mut server: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(H3Connection::new(connection.raw()))
                .await
                .map_err(|error| H3Error::Request(error.to_string()))?;
        let Some(resolver) = server
            .accept()
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?
        else {
            return Err(H3Error::Closed);
        };
        let (request, mut stream) = resolver
            .resolve_request()
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?;
        let reply = handler(request).await;
        stream
            .send_response(reply.response)
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?;
        Ok((server, stream, reply.body))
    })
    .await
    .map_err(|_| H3Error::Timeout)??;
    let server = server;
    let started = Instant::now();
    match body {
        H3Body::Bytes(bytes) => {
            if bytes.len() as u64 > limits.max_body {
                return Err(H3Error::BodyTooLarge);
            }
            if !bytes.is_empty() {
                timeout(limits.idle_timeout, stream.send_data(bytes))
                    .await
                    .map_err(|_| H3Error::Timeout)?
                    .map_err(|error| H3Error::Request(error.to_string()))?;
            }
        }
        H3Body::Reader(mut reader) => {
            let mut buffer = vec![0_u8; H3_CHUNK];
            let mut total = 0_u64;
            loop {
                let read = timeout(budget(&started, &limits)?, reader.read(&mut buffer))
                    .await
                    .map_err(|_| H3Error::Timeout)?
                    .map_err(|error| H3Error::Request(error.to_string()))?;
                if read == 0 {
                    break;
                }
                total = total.saturating_add(read as u64);
                if total > limits.max_body {
                    return Err(H3Error::BodyTooLarge);
                }
                timeout(
                    budget(&started, &limits)?,
                    stream.send_data(Bytes::copy_from_slice(&buffer[..read])),
                )
                .await
                .map_err(|_| H3Error::Timeout)?
                .map_err(|error| H3Error::Request(error.to_string()))?;
            }
        }
    }
    timeout(limits.idle_timeout, stream.finish())
        .await
        .map_err(|_| H3Error::Timeout)?
        .map_err(|error| H3Error::Request(error.to_string()))?;
    Ok(H3ServerGuard { _server: server })
}
