//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use bytes::Bytes;
use h3_quinn::Connection as H3Connection;
use http::{Request, Response};
use thiserror::Error;

use crate::quic::QuicConnection;

/// A bounded HTTP/3 response.
pub type H3Response = Response<()>;

/// A response head plus an optional bounded body.
#[derive(Debug)]
pub struct H3Reply {
    /// Response status and headers.
    pub response: H3Response,
    /// Inline response body.
    pub body: Vec<u8>,
}

impl H3Reply {
    /// Builds an empty-body reply.
    #[must_use]
    pub fn empty(response: H3Response) -> Self {
        Self {
            response,
            body: Vec::new(),
        }
    }
}

/// Why the HTTP/3 request adapter failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum H3Error {
    /// The HTTP/3 handshake or request failed.
    #[error("HTTP/3 request failed: {0}")]
    Request(String),
    /// The peer closed before the response head arrived.
    #[error("HTTP/3 peer closed")]
    Closed,
    /// The request head was invalid.
    #[error("invalid HTTP/3 request")]
    Protocol,
    /// The adapter was dropped or cancelled.
    #[error("HTTP/3 operation cancelled")]
    Cancelled,
}

/// Keeps the client HTTP/3 state alive after authentication.
///
/// Dropping this guard closes the HTTP/3 connection state. It must live for as
/// long as the QUIC connection is used for proxy streams and datagrams.
pub struct H3ClientGuard {
    _connection: std::sync::Arc<tokio::sync::Mutex<h3::client::Connection<H3Connection, Bytes>>>,
    _sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for H3ClientGuard {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Sends one HTTP/3 request and returns its response head and a guard that
/// keeps the HTTP/3 state alive while the QUIC connection carries proxy data.
pub async fn request(
    connection: QuicConnection, request: Request<()>,
) -> Result<(H3Response, H3ClientGuard), H3Error> {
    let (client, mut sender) = h3::client::new(H3Connection::new(connection.raw()))
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    let client = std::sync::Arc::new(tokio::sync::Mutex::new(client));
    let driver_client = std::sync::Arc::clone(&client);
    let driver = tokio::spawn(async move {
        let mut connection = driver_client.lock().await;
        let _ = connection.wait_idle().await;
    });
    let response = send_and_receive(&mut sender, request).await?;
    Ok((
        response,
        H3ClientGuard {
            _connection: client,
            _sender: sender,
            driver,
        },
    ))
}

async fn send_and_receive(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, request: Request<()>,
) -> Result<H3Response, H3Error> {
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    stream
        .finish()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    while let Some(data) = stream
        .recv_data()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?
    {
        let _ = data;
    }
    let _ = stream
        .recv_trailers()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    Ok(response)
}

/// Keeps the server HTTP/3 state alive after authentication.
///
/// Dropping this guard closes the HTTP/3 connection state. It must live for as
/// long as the QUIC connection is used for proxy streams and datagrams.
pub struct H3ServerGuard {
    _server: h3::server::Connection<H3Connection, Bytes>,
}

/// Accepts one HTTP/3 request, lets `handler` build the response, and returns
/// a guard that keeps the HTTP/3 state alive while the QUIC connection carries
/// proxy data.
pub async fn serve<F>(connection: QuicConnection, handler: F) -> Result<H3ServerGuard, H3Error>
where
    F: FnOnce(&Request<()>) -> H3Reply + Send,
{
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
    let reply = handler(&request);
    stream
        .send_response(reply.response)
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    if !reply.body.is_empty() {
        stream
            .send_data(Bytes::from(reply.body))
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?;
    }
    stream
        .finish()
        .await
        .map_err(|error| H3Error::Request(error.to_string()))?;
    Ok(H3ServerGuard { _server: server })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{
        QuicClientEndpoint, QuicClientOptions, QuicServerEndpoint, QuicServerOptions,
    };
    use http::StatusCode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CERT: &str = include_str!("../tests/fixtures/tls/server.pem");
    const KEY: &str = include_str!("../tests/fixtures/tls/server.key");

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hands_the_quic_connection_to_the_proxy() {
        let alpns = vec!["h3".to_owned()];
        let server = QuicServerEndpoint::bind(
            ([127, 0, 0, 1], 0).into(),
            1,
            QuicServerOptions {
                certificate: CERT,
                private_key: KEY,
                alpn: &alpns,
                client_ca: None,
                client_auth: crate::ClientAuth::None,
                idle_timeout: None,
                handshake_timeout: None,
                congestion: None,
                brutal_rate: None,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let proxy = connection.clone();
            let guard = serve(connection, |request| {
                assert_eq!(request.uri().path(), "/auth");
                H3Reply::empty(
                    Response::builder()
                        .status(StatusCode::from_u16(233).expect("status"))
                        .body(())
                        .expect("response"),
                )
            })
            .await
            .expect("http3");
            let mut stream = proxy.accept_bi().await.expect("proxy stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            proxy.wait_closed().await;
            drop(guard);
        });

        let client = QuicClientEndpoint::bind(
            ([127, 0, 0, 1], 0).into(),
            QuicClientOptions {
                server_name: "localhost",
                alpn: &alpns,
                insecure: true,
                client_certificate: None,
                client_private_key: None,
                idle_timeout: None,
                handshake_timeout: None,
                congestion: None,
                brutal_rate: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let request = Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .body(())
            .expect("request");
        let (response, h3_guard) = super::request(connection.clone(), request)
            .await
            .expect("request");
        assert_eq!(response.status().as_u16(), 233);

        let mut stream = connection.open_bi().await.expect("proxy stream");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        drop(stream);
        drop(h3_guard);
        drop(connection);
        server_task.await.expect("server task");
    }
}
