//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use h3_quinn::Connection as H3Connection;
use http::header;
use http::{Request, Response, StatusCode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::BoxStream;
use crate::quic::QuicConnection;
use crate::xhttp::{
    self, XhttpAutoTable, XhttpError, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpRequestKind,
    XhttpSessionRole, XhttpSessionTable,
};

/// Buffer for each direction of an H3 stream.
const H3_BUFFER: usize = 16 * 1024;
/// Largest DATA chunk written to H3.
const H3_CHUNK: usize = 16 * 1024;
/// Largest response body collected by [`request_with_body`].
const H3_CLIENT_BODY: usize = 1024 * 1024;
/// Request streams queued by one server connection.
const H3_STREAMS: usize = 16;

/// A bounded HTTP/3 response.
pub type H3Response = Response<()>;

/// A bounded response body.
pub enum H3Body {
    /// Inline bytes.
    Bytes(Bytes),
    /// A bounded reader delivered in HTTP/3 DATA chunks.
    Reader(Box<dyn AsyncRead + Send + Unpin + 'static>),
}

impl fmt::Debug for H3Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => formatter
                .debug_struct("Bytes")
                .field("len", &bytes.len())
                .finish(),
            Self::Reader(_) => formatter.write_str("Reader(..)"),
        }
    }
}

/// Limits applied while accepting one HTTP/3 request and sending its reply.
#[derive(Clone, Copy, Debug)]
pub struct H3Limits {
    /// Deadline for the request and response head.
    pub handshake_timeout: Duration,
    /// Maximum bytes in the body.
    pub max_body: u64,
    /// Maximum time without progress.
    pub idle_timeout: Duration,
    /// Maximum total body time.
    pub total_timeout: Duration,
}

impl Default for H3Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            max_body: 64 * 1024 * 1024,
            idle_timeout: Duration::from_secs(30),
            total_timeout: Duration::from_secs(10 * 60),
        }
    }
}

/// A response head plus an optional bounded body.
#[derive(Debug)]
pub struct H3Reply {
    /// Response status and headers.
    pub response: H3Response,
    /// Response body.
    pub body: H3Body,
}

impl H3Reply {
    /// Builds an empty-body reply.
    #[must_use]
    pub fn empty(response: H3Response) -> Self {
        Self {
            response,
            body: H3Body::Bytes(Bytes::new()),
        }
    }

    /// Builds an inline body reply.
    #[must_use]
    pub fn from_bytes(response: H3Response, body: impl Into<Bytes>) -> Self {
        Self {
            response,
            body: H3Body::Bytes(body.into()),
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
    /// The server answered with a status other than 200.
    #[error("HTTP/3 server returned status {0}")]
    Status(u16),
    /// The request head was invalid.
    #[error("invalid HTTP/3 request")]
    Protocol,
    /// XHTTP metadata or header construction failed.
    #[error(transparent)]
    Xhttp(#[from] XhttpError),
    /// The adapter was dropped or cancelled.
    #[error("HTTP/3 operation cancelled")]
    Cancelled,
    /// The response body exceeded its configured limit.
    #[error("HTTP/3 response body is too large")]
    BodyTooLarge,
    /// The response body did not make progress in time.
    #[error("HTTP/3 response body timed out")]
    Timeout,
}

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

async fn send_and_receive(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, request: Request<()>,
) -> Result<(H3Response, Bytes), H3Error> {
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

/// Parameters for an XHTTP H3 client.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H3ClientOptions {
    /// `:authority` value.
    pub host: String,
    /// XHTTP path metadata.
    pub xhttp: XhttpOptions,
}

impl H3ClientOptions {
    /// Whether this client opens XHTTP packet-up sessions.
    #[must_use]
    pub fn is_packet_up(&self) -> bool {
        self.xhttp.client_mode() == XhttpMode::PacketUp
    }
}

/// Parameters for an XHTTP H3 server.
#[derive(Clone, Debug)]
pub struct H3ServerOptions {
    /// XHTTP path metadata.
    pub xhttp: XhttpOptions,
    /// Shared stream-up session table, when stream-up is enabled.
    pub sessions: Option<Arc<XhttpSessionTable>>,
    /// Shared packet-up session table, when packet-up is enabled.
    pub packets: Option<Arc<XhttpPacketTable>>,
    /// Shared auto session table, when auto is enabled.
    pub auto: Option<Arc<XhttpAutoTable>>,
}

enum PacketRequest {
    Download(String),
    Upload(String, u64),
}

enum AutoRequest {
    Download(String),
    StreamUp(String),
    Packet(String, u64),
}

/// One H3 client connection.
#[derive(Clone)]
pub struct H3ClientConnection {
    inner: Arc<ClientInner>,
}

struct LocalPacketPoster {
    connection: H3ClientConnection,
}

impl xhttp::PacketPoster for LocalPacketPoster {
    fn post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> crate::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.connection
                .send_packet_post(session_path, sequence, data)
                .await
                .map_err(std::io::Error::other)
        })
    }
}

struct ClientInner {
    options: H3ClientOptions,
    sender: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    task: JoinHandle<()>,
    _connection: QuicConnection,
    requests: AtomicU32,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl H3ClientConnection {
    /// HTTP requests started on this connection.
    #[must_use]
    pub fn requests(&self) -> u32 {
        self.inner.requests.load(Ordering::Relaxed)
    }

    fn count_request(&self) {
        let mut current = self.inner.requests.load(Ordering::Relaxed);
        loop {
            if current == u32::MAX {
                return;
            }
            match self.inner.requests.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(next) => current = next,
            }
        }
    }

    /// Opens one XHTTP request stream and returns the duplex byte stream.
    pub async fn open_stream(&self) -> Result<BoxStream, H3Error> {
        if self.inner.options.xhttp.client_mode() == XhttpMode::StreamUp {
            return self.open_stream_up().await;
        }
        if self.inner.options.xhttp.client_mode() == XhttpMode::PacketUp {
            return self.open_stream_packet().await;
        }
        let options = &self.inner.options;
        let padding = xhttp::padding()?;
        let uri = options.xhttp.request_uri("https", &options.host);
        let referer = options.xhttp.referer_uri("https", &options.host, &padding);
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, xhttp::CONTENT_TYPE)
            .header(header::REFERER, referer)
            .body(())
            .map_err(|error| H3Error::Request(error.to_string()))?;
        self.open_request(request).await
    }

    async fn open_stream_up(&self) -> Result<BoxStream, H3Error> {
        let options = &self.inner.options;
        let session = xhttp::generate_session_id()?;
        let path = options.xhttp.session_path(&session);
        let post_padding = xhttp::padding()?;
        let get_padding = xhttp::padding()?;
        let post = Request::builder()
            .method("POST")
            .uri(options.xhttp.request_uri_for("https", &options.host, &path))
            .header(header::CONTENT_TYPE, xhttp::CONTENT_TYPE)
            .header(
                header::REFERER,
                options
                    .xhttp
                    .referer_uri("https", &options.host, &post_padding),
            )
            .body(())
            .map_err(|error| H3Error::Request(error.to_string()))?;
        let get = Request::builder()
            .method("GET")
            .uri(options.xhttp.request_uri_for("https", &options.host, &path))
            .header(
                header::REFERER,
                options
                    .xhttp
                    .referer_uri("https", &options.host, &get_padding),
            )
            .body(())
            .map_err(|error| H3Error::Request(error.to_string()))?;
        let post = self.open_request(post).await?;
        let get = self.open_request(get).await?;
        Ok(xhttp::pair_client(post, get))
    }

    async fn open_stream_packet(&self) -> Result<BoxStream, H3Error> {
        let poster = Arc::new(LocalPacketPoster {
            connection: self.clone(),
        });
        self.open_packet_with(poster).await
    }

    /// Opens a packet-up GET and sends each POST through `poster`.
    ///
    /// The caller selects the physical connection for every POST. The GET
    /// always stays on this connection.
    pub async fn open_packet(
        &self, poster: Arc<dyn xhttp::PacketPoster>,
    ) -> Result<BoxStream, H3Error> {
        let options = &self.inner.options;
        if options.xhttp.client_mode() != XhttpMode::PacketUp {
            return Err(H3Error::Request(
                "packet uploader requires packet-up XHTTP".into(),
            ));
        }
        self.open_packet_with(poster).await
    }

    async fn open_packet_with(
        &self, poster: Arc<dyn xhttp::PacketPoster>,
    ) -> Result<BoxStream, H3Error> {
        let options = &self.inner.options;
        let session = xhttp::generate_session_id()?;
        let path = options.xhttp.session_path(&session);
        let padding = xhttp::padding()?;
        let request = Request::builder()
            .method("GET")
            .uri(options.xhttp.request_uri_for("https", &options.host, &path))
            .header(
                header::REFERER,
                options.xhttp.referer_uri("https", &options.host, &padding),
            )
            .body(())
            .map_err(|error| H3Error::Request(error.to_string()))?;
        let download = self.open_request(request).await?;
        let (local_read, local_write) = tokio::io::duplex(16 * 1024);
        let task = tokio::spawn(async move {
            let mut local_read = local_read;
            let mut buffer = vec![0_u8; xhttp::MAX_POST_BYTES];
            let mut sequence = 0_u64;
            while let Ok(length) = local_read.read(&mut buffer).await {
                if length == 0 {
                    break;
                }
                if poster
                    .post(&path, sequence, &buffer[..length])
                    .await
                    .is_err()
                {
                    break;
                }
                sequence = sequence.saturating_add(1);
            }
        });
        Ok(xhttp::packet_client(download, local_write, task))
    }

    /// Sends one packet-up POST on this connection.
    pub async fn send_packet_post(
        &self, session_path: &str, sequence: u64, data: &[u8],
    ) -> Result<(), H3Error> {
        let path = format!("{session_path}/{sequence}");
        let padding = xhttp::padding()?;
        let options = &self.inner.options;
        let request = Request::builder()
            .method("POST")
            .uri(options.xhttp.request_uri_for("https", &options.host, &path))
            .header(
                header::REFERER,
                options.xhttp.referer_uri("https", &options.host, &padding),
            )
            .body(())
            .map_err(|error| H3Error::Request(error.to_string()))?;
        self.count_request();
        let mut stream = {
            let mut sender = self.inner.sender.lock().await;
            sender
                .send_request(request)
                .await
                .map_err(|error| H3Error::Request(error.to_string()))?
        };
        stream
            .send_data(Bytes::copy_from_slice(data))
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
        if response.status() != StatusCode::OK {
            return Err(H3Error::Status(response.status().as_u16()));
        }
        while stream
            .recv_data()
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?
            .is_some()
        {}
        Ok(())
    }

    async fn open_request(&self, request: Request<()>) -> Result<BoxStream, H3Error> {
        self.count_request();
        let mut stream = {
            let mut sender = self.inner.sender.lock().await;
            sender
                .send_request(request)
                .await
                .map_err(|error| H3Error::Request(error.to_string()))?
        };
        let response = stream
            .recv_response()
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?;
        if response.status() != StatusCode::OK {
            return Err(H3Error::Status(response.status().as_u16()));
        }
        let (send, recv) = stream.split();
        Ok(client_stream(send, recv))
    }

    /// Whether the H3 driver has finished.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.task.is_finished() || self.inner._connection.is_closed()
    }
}

/// An H3 client that opens XHTTP streams on one QUIC connection.
pub struct H3Client {
    options: H3ClientOptions,
}

impl H3Client {
    /// Builds a client from config values.
    #[must_use]
    pub fn new(options: H3ClientOptions) -> Self {
        Self { options }
    }

    /// Performs the H3 handshake over an established QUIC connection.
    pub async fn connect(&self, connection: QuicConnection) -> Result<H3ClientConnection, H3Error> {
        let raw = connection.raw();
        let (mut driver, sender) = h3::client::new(H3Connection::new(raw))
            .await
            .map_err(|error| H3Error::Request(error.to_string()))?;
        let task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(H3ClientConnection {
            inner: Arc::new(ClientInner {
                options: self.options.clone(),
                sender: Mutex::new(sender),
                task,
                _connection: connection,
                requests: AtomicU32::new(0),
            }),
        })
    }
}

/// One H3 server connection that accepts XHTTP request streams.
pub struct H3ServerConnection {
    streams: mpsc::Receiver<Result<BoxStream, H3Error>>,
    driver: JoinHandle<()>,
    _connection: QuicConnection,
}

impl Drop for H3ServerConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl H3ServerConnection {
    /// Accepts the next request stream.
    ///
    /// An invalid XHTTP request is answered with `400` and reported as
    /// [`H3Error::Protocol`]; the caller may accept again.
    pub async fn accept_stream(&mut self) -> Option<Result<BoxStream, H3Error>> {
        self.streams.recv().await
    }
}

/// An H3 server with fixed XHTTP metadata.
#[derive(Clone, Debug)]
pub struct H3Server {
    options: H3ServerOptions,
}

impl H3Server {
    /// Builds a server from config values.
    #[must_use]
    pub fn new(options: H3ServerOptions) -> Self {
        Self { options }
    }

    /// Performs the H3 handshake and returns a multiplexed server connection.
    pub async fn accept_connection(
        &self, connection: QuicConnection,
    ) -> Result<H3ServerConnection, H3Error> {
        let raw = connection.raw();
        let mut server: h3::server::Connection<_, Bytes> =
            h3::server::Connection::new(H3Connection::new(raw))
                .await
                .map_err(|error| H3Error::Request(error.to_string()))?;
        let options = self.options.clone();
        let sessions = options
            .sessions
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpSessionTable::new()));
        let packets = options
            .packets
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpPacketTable::new()));
        let autos = options
            .auto
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpAutoTable::new()));
        let (sender, streams) = mpsc::channel(H3_STREAMS);
        let driver = tokio::spawn(async move {
            let mut reap = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                let resolver = match tokio::select! {
                    _ = reap.tick() => {
                        sessions.expire();
                        packets.expire();
                        autos.expire();
                        continue;
                    }
                    accepted = server.accept() => accepted,
                } {
                    Ok(Some(resolver)) => resolver,
                    Ok(None) => break,
                    Err(error) => {
                        let _ = sender.send(Err(H3Error::Request(error.to_string()))).await;
                        break;
                    }
                };
                let (request, mut stream) = match resolver.resolve_request().await {
                    Ok(value) => value,
                    Err(error) => {
                        let _ = sender.send(Err(H3Error::Request(error.to_string()))).await;
                        break;
                    }
                };
                let mut packet = None;
                let mut auto = None;
                let mut session = None;
                let kind = match xhttp::classify_request(&request, &options.xhttp) {
                    Ok(kind) => kind,
                    Err(_) => {
                        reject_h3(&mut stream).await;
                        if sender.send(Err(H3Error::Protocol)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                };
                let mode = options.xhttp.mode();
                match kind {
                    XhttpRequestKind::StreamOne => {
                        if !mode.accepts_stream_one() {
                            reject_h3(&mut stream).await;
                            if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                    }
                    XhttpRequestKind::StreamUpUpload { session: id } => {
                        if !mode.accepts_stream_up() {
                            reject_h3(&mut stream).await;
                            if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        if mode == XhttpMode::Auto {
                            auto = Some(AutoRequest::StreamUp(id));
                        } else {
                            session = Some((id, XhttpSessionRole::Upload));
                        }
                    }
                    XhttpRequestKind::Download { session: id } => {
                        if !mode.accepts_download() {
                            reject_h3(&mut stream).await;
                            if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        match mode {
                            XhttpMode::Auto => auto = Some(AutoRequest::Download(id)),
                            XhttpMode::PacketUp => packet = Some(PacketRequest::Download(id)),
                            _ => session = Some((id, XhttpSessionRole::Download)),
                        }
                    }
                    XhttpRequestKind::PacketUpload {
                        session: id,
                        sequence,
                    } => {
                        if !mode.accepts_packet_up() {
                            reject_h3(&mut stream).await;
                            if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        if mode == XhttpMode::Auto {
                            auto = Some(AutoRequest::Packet(id, sequence));
                        } else {
                            packet = Some(PacketRequest::Upload(id, sequence));
                        }
                    }
                }
                let padding = match xhttp::padding() {
                    Ok(padding) => padding,
                    Err(error) => {
                        let _ = sender.send(Err(error.into())).await;
                        break;
                    }
                };
                let headers = match xhttp::response_headers(&padding) {
                    Ok(headers) => headers,
                    Err(error) => {
                        let _ = sender.send(Err(error.into())).await;
                        break;
                    }
                };
                let mut response = Response::builder().status(StatusCode::OK);
                for (name, value) in &headers {
                    response = response.header(name.clone(), value.clone());
                }
                let response = match response.body(()) {
                    Ok(response) => response,
                    Err(error) => {
                        let _ = sender.send(Err(H3Error::Request(error.to_string()))).await;
                        break;
                    }
                };
                if stream.send_response(response).await.is_err() {
                    break;
                }
                if let Some(auto) = auto {
                    match auto {
                        AutoRequest::Download(session) => {
                            let (send, recv) = stream.split();
                            let stream = server_stream(send, recv);
                            match autos.insert_download(&session, stream) {
                                Ok(Some(stream)) => {
                                    if sender.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        AutoRequest::StreamUp(session) => {
                            let (send, recv) = stream.split();
                            let stream = server_stream(send, recv);
                            match autos.insert_stream_up(&session, stream) {
                                Ok(Some(stream)) => {
                                    if sender.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        AutoRequest::Packet(session, sequence) => {
                            let mut data = Vec::new();
                            let mut failed = false;
                            loop {
                                match stream.recv_data().await {
                                    Ok(Some(mut chunk)) => {
                                        let bytes = chunk.copy_to_bytes(chunk.remaining());
                                        if data.len() + bytes.len() > xhttp::MAX_POST_BYTES {
                                            failed = true;
                                            break;
                                        }
                                        data.extend_from_slice(&bytes);
                                    }
                                    Ok(None) => break,
                                    Err(_) => {
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                            if failed {
                                let _ = stream.finish().await;
                                if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                            let result = autos.insert_packet(&session, sequence, data);
                            // End the POST response only after the body is
                            // accepted, so the client cannot outpace the
                            // download writer with another POST.
                            let _ = stream.finish().await;
                            match result {
                                Ok(Some(stream)) => {
                                    if sender.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(packet) = packet {
                    match packet {
                        PacketRequest::Download(session) => {
                            let (send, recv) = stream.split();
                            let stream = server_stream(send, recv);
                            match packets.insert_download(&session, stream) {
                                Ok(Some(stream)) => {
                                    if sender.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        PacketRequest::Upload(session, sequence) => {
                            let mut data = Vec::new();
                            let mut failed = false;
                            loop {
                                match stream.recv_data().await {
                                    Ok(Some(mut chunk)) => {
                                        let bytes = chunk.copy_to_bytes(chunk.remaining());
                                        if data.len() + bytes.len() > xhttp::MAX_POST_BYTES {
                                            failed = true;
                                            break;
                                        }
                                        data.extend_from_slice(&bytes);
                                    }
                                    Ok(None) => break,
                                    Err(_) => {
                                        failed = true;
                                        break;
                                    }
                                }
                            }
                            let result = if failed {
                                Err(())
                            } else {
                                packets
                                    .insert_upload(&session, sequence, data)
                                    .map_err(|_| ())
                            };
                            let _ = stream.finish().await;
                            if result.is_err() && sender.send(Err(H3Error::Protocol)).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                } else if let Some((session, role)) = session {
                    let (send, recv) = stream.split();
                    let stream = server_stream(send, recv);
                    match sessions.insert(&session, role, stream) {
                        Ok(Some(stream)) => {
                            if sender.send(Ok(stream)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            if sender.send(Err(H3Error::Protocol)).await.is_err() {
                                break;
                            }
                        }
                    }
                } else {
                    let (send, recv) = stream.split();
                    if sender.send(Ok(server_stream(send, recv))).await.is_err() {
                        break;
                    }
                }
            }
        });
        Ok(H3ServerConnection {
            streams,
            driver,
            _connection: connection,
        })
    }
}

async fn reject_h3<S>(stream: &mut h3::server::RequestStream<S, Bytes>)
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

fn client_stream<S, R>(
    mut send: h3::client::RequestStream<S, Bytes>, mut recv: h3::client::RequestStream<R, Bytes>,
) -> BoxStream
where
    S: h3::quic::SendStream<Bytes> + Send + 'static,
    R: h3::quic::RecvStream + Send + 'static,
{
    let (read, mut inbound) = tokio::io::duplex(H3_BUFFER);
    let (mut outbound, write) = tokio::io::duplex(H3_BUFFER);
    let (send_done, send_finished) = oneshot::channel();
    let task = tokio::spawn(async move {
        let send_loop = async {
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
        tokio::join!(send_loop, recv_loop);
    });
    Box::new(H3Stream {
        read,
        write,
        task,
        send_finished: Some(send_finished),
    })
}

fn server_stream<S, R>(
    mut send: h3::server::RequestStream<S, Bytes>, mut recv: h3::server::RequestStream<R, Bytes>,
) -> BoxStream
where
    S: h3::quic::SendStream<Bytes> + Send + 'static,
    R: h3::quic::RecvStream + Send + 'static,
{
    let (read, mut inbound) = tokio::io::duplex(H3_BUFFER);
    let (mut outbound, write) = tokio::io::duplex(H3_BUFFER);
    let (send_done, send_finished) = oneshot::channel();
    let task = tokio::spawn(async move {
        let send_loop = async {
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
        tokio::join!(send_loop, recv_loop);
    });
    Box::new(H3Stream {
        read,
        write,
        task,
        send_finished: Some(send_finished),
    })
}

struct H3Stream {
    read: DuplexStream,
    write: DuplexStream,
    task: JoinHandle<()>,
    send_finished: Option<oneshot::Receiver<()>>,
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        self.task.abort();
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
    async fn xhttp_stream_one_echoes() {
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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let mut h3 = H3Server::new(H3ServerOptions {
                xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
                sessions: None,
                packets: None,
                auto: None,
            })
            .accept_connection(connection)
            .await
            .expect("h3");
            let mut stream = h3
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            let mut eof = [0_u8; 1];
            let _ = stream.read(&mut eof).await;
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let h3 = H3Client::new(H3ClientOptions {
            host: "localhost".into(),
            xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
        })
        .connect(connection)
        .await
        .expect("h3");
        assert_eq!(h3.requests(), 0);
        let mut stream = h3.open_stream().await.expect("stream");
        assert_eq!(h3.requests(), 1);
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        server_task.await.expect("server task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_stream_up_echoes() {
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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let mut h3 = H3Server::new(H3ServerOptions {
                xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("xhttp"),
                sessions: Some(Arc::new(XhttpSessionTable::new())),
                packets: None,
                auto: None,
            })
            .accept_connection(connection)
            .await
            .expect("h3");
            let mut stream = h3
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            let mut eof = [0_u8; 1];
            let _ = stream.read(&mut eof).await;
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let h3 = H3Client::new(H3ClientOptions {
            host: "localhost".into(),
            xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("xhttp"),
        })
        .connect(connection)
        .await
        .expect("h3");
        let mut stream = h3.open_stream().await.expect("stream");
        assert_eq!(h3.requests(), 2);
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        server_task.await.expect("server task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_packet_up_echoes() {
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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let (done_tx, done_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let mut h3 = H3Server::new(H3ServerOptions {
                xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("xhttp"),
                sessions: None,
                packets: Some(Arc::new(XhttpPacketTable::new())),
                auto: None,
            })
            .accept_connection(connection)
            .await
            .expect("h3");
            let mut stream = h3
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            let _ = done_rx.await;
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let h3 = H3Client::new(H3ClientOptions {
            host: "localhost".into(),
            xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("xhttp"),
        })
        .connect(connection)
        .await
        .expect("h3");
        let mut stream = h3.open_stream().await.expect("stream");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        let _ = done_tx.send(());
        server_task.await.expect("server task");
    }

    async fn auto_round_trip(client_mode: XhttpMode) {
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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let packet = client_mode.client_mode() == XhttpMode::PacketUp;
        let (done_tx, done_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let mut h3 = H3Server::new(H3ServerOptions {
                xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::Auto).expect("xhttp"),
                sessions: None,
                packets: None,
                auto: Some(Arc::new(XhttpAutoTable::new())),
            })
            .accept_connection(connection)
            .await
            .expect("h3");
            let mut stream = h3
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            if packet {
                let _ = done_rx.await;
            } else {
                let mut eof = [0_u8; 1];
                let _ = stream.read(&mut eof).await;
            }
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let h3 = H3Client::new(H3ClientOptions {
            host: "localhost".into(),
            xhttp: XhttpOptions::with_mode("/xhttp", client_mode).expect("xhttp"),
        })
        .connect(connection)
        .await
        .expect("h3");
        let mut stream = h3.open_stream().await.expect("stream");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        if packet {
            let _ = done_tx.send(());
        } else {
            stream.shutdown().await.expect("shutdown");
        }
        server_task.await.expect("server task");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_auto_accepts_stream_one() {
        auto_round_trip(XhttpMode::StreamOne).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_auto_accepts_stream_up() {
        auto_round_trip(XhttpMode::StreamUp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_auto_accepts_packet_up() {
        auto_round_trip(XhttpMode::PacketUp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_auto_client_uses_packet_up() {
        auto_round_trip(XhttpMode::Auto).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn xhttp_stream_one_preserves_half_close() {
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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let (done_tx, done_rx) = oneshot::channel();
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.expect("accept");
            let mut h3 = H3Server::new(H3ServerOptions {
                xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
                sessions: None,
                packets: None,
                auto: None,
            })
            .accept_connection(connection)
            .await
            .expect("h3");
            let mut stream = h3
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.expect("read");
            assert_eq!(request, b"ping");
            stream.write_all(b"pong").await.expect("write");
            stream.shutdown().await.expect("shutdown");
            // Keep the H3 state and QUIC connection alive until the client
            // has read the response; dropping them here closes the
            // connection before the final DATA frame is observed.
            let _ = done_rx.await;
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
            },
        )
        .expect("client");
        let connection = client.connect(address).await.expect("connect");
        let h3 = H3Client::new(H3ClientOptions {
            host: "localhost".into(),
            xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
        })
        .connect(connection)
        .await
        .expect("h3");
        let mut stream = h3.open_stream().await.expect("stream");
        stream.write_all(b"ping").await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"pong");
        let _ = done_tx.send(());
        server_task.await.expect("server task");
    }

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
                obfs: None,
                max_streams: 64,
            },
        )
        .expect("server");
        let address = server.local_addr().expect("address");
        let (ready_tx, ready_rx) = oneshot::channel();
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
            let _ = ready_tx.send(());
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
                obfs: None,
                max_streams: 64,
                keep_alive: None,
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
        ready_rx.await.expect("server ready");

        let mut stream = connection.open_bi().await.expect("proxy stream");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        drop(stream);
        drop(h3_guard);
        drop(connection);
        server_task.await.expect("server task");
    }
}
