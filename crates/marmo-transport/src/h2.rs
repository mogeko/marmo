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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, header};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::BoxStream;
use crate::grpc::{self, GrpcError, GrpcOptions, GrpcRole, GrpcStream, HunkMode};
use crate::xhttp::{
    self, XhttpAutoTable, XhttpError, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpRequestKind,
    XhttpSessionRole, XhttpSessionTable,
};

/// Largest HTTP/2 frame advertised.
const MAX_FRAME: u32 = 16 * 1024;
/// Default concurrent streams advertised by the H2 server.
pub const DEFAULT_MAX_STREAMS: u32 = 16;
/// Largest header list accepted.
const MAX_HEADER_LIST: u32 = 8 * 1024;
/// How long a read-idle PING waits for its PONG, matching Go's default.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// How an HTTP/2 stream is framed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum H2Mode {
    /// An opaque byte tunnel, used by the VLESS/VMess h2 transport.
    #[default]
    Tunnel,
    /// gRPC messages and trailers (ADR-0038).
    Grpc(GrpcOptions),
    /// XHTTP request metadata (ADR-0039, ADR-0041).
    Xhttp(XhttpOptions),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamKind {
    Tunnel,
    Grpc,
    Xhttp,
}

/// Parameters for an HTTP/2 client.
#[derive(Clone, Debug)]
pub struct H2ClientOptions {
    /// `:authority`/`Host` value.
    pub host: String,
    /// Request path, starting with `/`; must be `/` in gRPC mode.
    pub path: String,
    /// Whether the stream is carried over TLS.
    pub tls: bool,
    /// Stream framing.
    pub mode: H2Mode,
    /// Keepalive PING interval; `None` disables it.
    pub keep_alive: Option<Duration>,
}

impl H2ClientOptions {
    /// Whether this client opens XHTTP packet-up sessions.
    #[must_use]
    pub fn is_packet_up(&self) -> bool {
        matches!(&self.mode, H2Mode::Xhttp(xhttp) if xhttp.client_mode() == XhttpMode::PacketUp)
    }
}

/// Parameters for an HTTP/2 server.
#[derive(Clone, Debug)]
pub struct H2ServerOptions {
    /// Accepted request path; must be `/` in gRPC mode.
    pub path: String,
    /// Stream framing.
    pub mode: H2Mode,
    /// Concurrent streams advertised to the peer and queued for the caller.
    pub max_streams: u32,
    /// Shared stream-up session table, when XHTTP stream-up is enabled.
    pub sessions: Option<Arc<XhttpSessionTable>>,
    /// Shared packet-up session table, when XHTTP packet-up is enabled.
    pub packets: Option<Arc<XhttpPacketTable>>,
    /// Shared auto session table, when XHTTP auto is enabled.
    pub auto: Option<Arc<XhttpAutoTable>>,
}

/// An HTTP/2 client with a fixed authority and path.
#[derive(Clone, Debug)]
pub struct H2Client {
    options: H2ClientOptions,
}

impl H2Client {
    /// Builds a client from config values.
    #[must_use]
    pub fn new(options: H2ClientOptions) -> Self {
        Self { options }
    }

    /// Performs the HTTP/2 handshake and opens one stream over `inner`.
    pub async fn connect(&self, inner: BoxStream) -> Result<BoxStream, H2Error> {
        self.handshake(inner).await?.open_stream().await
    }

    /// Performs the HTTP/2 handshake and returns a multiplexed connection.
    pub async fn handshake(&self, inner: BoxStream) -> Result<H2ClientConnection, H2Error> {
        let mut builder = h2::client::Builder::new();
        builder
            .max_frame_size(MAX_FRAME)
            .max_header_list_size(MAX_HEADER_LIST);
        let activity = self.options.keep_alive.map(|_| ReadActivity::new());
        let inner = match activity.as_ref() {
            Some(activity) => Box::new(ActivityStream {
                inner,
                activity: Arc::clone(activity),
            }) as BoxStream,
            None => inner,
        };
        let (sender, mut connection) = builder
            .handshake(inner)
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let ping = connection.ping_pong();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let abort = task.abort_handle();
        let closed = Arc::new(AtomicBool::new(false));
        let keep_alive_task = match (self.options.keep_alive, ping, activity) {
            (Some(period), Some(mut ping), Some(activity)) if !period.is_zero() => {
                let closed = Arc::clone(&closed);
                Some(tokio::spawn(async move {
                    loop {
                        let idle = activity.idle();
                        if idle < period {
                            tokio::time::sleep(period - idle).await;
                            continue;
                        }
                        match tokio::time::timeout(PING_TIMEOUT, ping.ping(h2::Ping::opaque()))
                            .await
                        {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) | Err(_) => {
                                closed.store(true, Ordering::Release);
                                abort.abort();
                                break;
                            }
                        }
                    }
                }))
            }
            _ => None,
        };
        Ok(H2ClientConnection {
            inner: Arc::new(ClientInner {
                options: self.options.clone(),
                sender,
                task,
                keep_alive_task,
                closed,
                requests: AtomicU32::new(0),
            }),
        })
    }
}

/// Monotonic clock of the last transport read.
struct ReadActivity {
    start: Instant,
    last_millis: AtomicU64,
}

impl ReadActivity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last_millis: AtomicU64::new(0),
        })
    }

    fn touch(&self) {
        let millis = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_millis.store(millis, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.last_millis.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// Counts bytes read from the underlying transport for read-idle detection.
struct ActivityStream {
    inner: BoxStream,
    activity: Arc<ReadActivity>,
}

impl AsyncRead for ActivityStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut *this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.activity.touch();
        }
        result
    }
}

impl AsyncWrite for ActivityStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

struct LocalPacketPoster {
    connection: H2ClientConnection,
    xhttp: XhttpOptions,
    scheme: String,
}

impl xhttp::PacketPoster for LocalPacketPoster {
    fn post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> crate::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.connection
                .send_packet_post(&self.xhttp, &self.scheme, session_path, sequence, data)
                .await
                .map_err(std::io::Error::other)
        })
    }
}

struct ClientInner {
    options: H2ClientOptions,
    sender: h2::client::SendRequest<Bytes>,
    task: JoinHandle<()>,
    keep_alive_task: Option<JoinHandle<()>>,
    closed: Arc<AtomicBool>,
    requests: AtomicU32,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(task) = self.keep_alive_task.take() {
            task.abort();
        }
    }
}

/// One HTTP/2 client connection that can open multiple streams.
///
/// Cloning shares the same connection. A stream holds a reference to the
/// connection, so dropping the last [`H2ClientConnection`] handle does not
/// abort streams that are still active.
#[derive(Clone)]
pub struct H2ClientConnection {
    inner: Arc<ClientInner>,
}

impl H2ClientConnection {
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

    /// Opens one HTTP/2 stream and waits for the `200` response head.
    ///
    /// In [`H2Mode::Grpc`] the returned stream is a [`GrpcStream`] and the
    /// response head is validated on the first read, because gRPC servers
    /// send headers lazily. In [`H2Mode::Tunnel`] and [`H2Mode::Xhttp`] the
    /// response head is validated before this function returns.
    pub async fn open_stream(&self) -> Result<BoxStream, H2Error> {
        let mut sender = self
            .inner
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let options = &self.inner.options;
        validate_options(options)?;
        let scheme = if options.tls { "https" } else { "http" };
        if let H2Mode::Xhttp(xhttp) = &options.mode
            && xhttp.client_mode() == XhttpMode::StreamUp
        {
            return self.open_stream_up(xhttp, scheme).await;
        }
        if let H2Mode::Xhttp(xhttp) = &options.mode
            && xhttp.client_mode() == XhttpMode::PacketUp
        {
            return self.open_stream_packet(xhttp, scheme).await;
        }
        let (request, hunk_mode) = match &options.mode {
            H2Mode::Tunnel => {
                let uri = format!("{scheme}://{}{}", options.host, options.path);
                let request = Request::builder()
                    .method(Method::PUT)
                    .uri(uri)
                    .body(())
                    .map_err(|error| H2Error::Request(error.to_string()))?;
                (request, None)
            }
            H2Mode::Grpc(grpc) => {
                if options.path != "/" {
                    return Err(H2Error::Request(
                        "gRPC uses service_name; path must be '/'".into(),
                    ));
                }
                let uri = format!("{scheme}://{}{}", options.host, grpc.method_path());
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .header(header::TE, "trailers")
                    .body(())
                    .map_err(|error| H2Error::Request(error.to_string()))?;
                (request, Some(grpc.mode()))
            }
            H2Mode::Xhttp(xhttp) => {
                let padding = xhttp::padding()?;
                let uri = xhttp.request_uri(scheme, &options.host);
                let referer = xhttp.referer_uri(scheme, &options.host, &padding);
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, xhttp::CONTENT_TYPE)
                    .header(header::REFERER, referer)
                    .body(())
                    .map_err(|error| H2Error::Request(error.to_string()))?;
                (request, None)
            }
        };
        self.count_request();
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let keepalive = KeepAlive::Client {
            _connection: Arc::clone(&self.inner),
        };
        if let Some(mode) = hunk_mode {
            // gRPC servers send response headers lazily. Return the stream
            // now so the protocol can write its request; the first read
            // resolves and validates the response head.
            let inner = bridge(send, None, Some(response), keepalive, None, true);
            return Ok(Box::new(GrpcStream::new(inner, GrpcRole::Client, mode)));
        }
        let response = response
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        if response.status() != StatusCode::OK {
            return Err(H2Error::Status(response.status().as_u16()));
        }
        Ok(bridge(
            send,
            Some(response.into_body()),
            None,
            keepalive,
            None,
            false,
        ))
    }

    async fn open_stream_up(
        &self, xhttp: &XhttpOptions, scheme: &str,
    ) -> Result<BoxStream, H2Error> {
        let session = xhttp::generate_session_id()?;
        let path = xhttp.session_path(&session);
        let host = &self.inner.options.host;
        let post_padding = xhttp::padding()?;
        let get_padding = xhttp::padding()?;
        let post = Request::builder()
            .method(Method::POST)
            .uri(xhttp.request_uri_for(scheme, host, &path))
            .header(header::CONTENT_TYPE, xhttp::CONTENT_TYPE)
            .header(
                header::REFERER,
                xhttp.referer_uri(scheme, host, &post_padding),
            )
            .body(())
            .map_err(|error| H2Error::Request(error.to_string()))?;
        let get = Request::builder()
            .method(Method::GET)
            .uri(xhttp.request_uri_for(scheme, host, &path))
            .header(
                header::REFERER,
                xhttp.referer_uri(scheme, host, &get_padding),
            )
            .body(())
            .map_err(|error| H2Error::Request(error.to_string()))?;

        let mut sender = self
            .inner
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        self.count_request();
        let (post_response, post_send) = sender
            .send_request(post, false)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        self.count_request();
        let (get_response, get_send) = sender
            .send_request(get, true)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let (post_response, get_response) = tokio::join!(post_response, get_response);
        let post_response = post_response.map_err(|error| H2Error::Handshake(error.to_string()))?;
        let get_response = get_response.map_err(|error| H2Error::Handshake(error.to_string()))?;
        if post_response.status() != StatusCode::OK {
            return Err(H2Error::Status(post_response.status().as_u16()));
        }
        if get_response.status() != StatusCode::OK {
            return Err(H2Error::Status(get_response.status().as_u16()));
        }
        let post = bridge(
            post_send,
            Some(post_response.into_body()),
            None,
            KeepAlive::Client {
                _connection: Arc::clone(&self.inner),
            },
            None,
            false,
        );
        let get = bridge(
            get_send,
            Some(get_response.into_body()),
            None,
            KeepAlive::Client {
                _connection: Arc::clone(&self.inner),
            },
            None,
            false,
        );
        Ok(xhttp::pair_client(post, get))
    }

    async fn open_stream_packet(
        &self, xhttp: &XhttpOptions, scheme: &str,
    ) -> Result<BoxStream, H2Error> {
        let poster = Arc::new(LocalPacketPoster {
            connection: self.clone(),
            xhttp: xhttp.clone(),
            scheme: scheme.to_owned(),
        });
        self.open_packet_with(xhttp, scheme, poster).await
    }

    /// Opens a packet-up GET and sends each POST through `poster`.
    ///
    /// The caller selects the physical connection for every POST. The GET
    /// always stays on this connection.
    pub async fn open_packet(
        &self, poster: Arc<dyn xhttp::PacketPoster>,
    ) -> Result<BoxStream, H2Error> {
        let options = &self.inner.options;
        validate_options(options)?;
        let scheme = if options.tls { "https" } else { "http" };
        let xhttp = match &options.mode {
            H2Mode::Xhttp(xhttp) if xhttp.client_mode() == XhttpMode::PacketUp => xhttp,
            _ => {
                return Err(H2Error::Request(
                    "packet uploader requires packet-up XHTTP".into(),
                ));
            }
        };
        self.open_packet_with(xhttp, scheme, poster).await
    }

    async fn open_packet_with(
        &self, xhttp: &XhttpOptions, scheme: &str, poster: Arc<dyn xhttp::PacketPoster>,
    ) -> Result<BoxStream, H2Error> {
        let session = xhttp::generate_session_id()?;
        let path = xhttp.session_path(&session);
        let padding = xhttp::padding()?;
        let host = &self.inner.options.host;
        let request = Request::builder()
            .method(Method::GET)
            .uri(xhttp.request_uri_for(scheme, host, &path))
            .header(header::REFERER, xhttp.referer_uri(scheme, host, &padding))
            .body(())
            .map_err(|error| H2Error::Request(error.to_string()))?;
        let mut sender = self
            .inner
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        self.count_request();
        let (response, send) = sender
            .send_request(request, true)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let response = response
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        if response.status() != StatusCode::OK {
            return Err(H2Error::Status(response.status().as_u16()));
        }
        let download = bridge(
            send,
            Some(response.into_body()),
            None,
            KeepAlive::Client {
                _connection: Arc::clone(&self.inner),
            },
            None,
            false,
        );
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
        &self, xhttp: &XhttpOptions, scheme: &str, session_path: &str, sequence: u64, data: &[u8],
    ) -> Result<(), H2Error> {
        let path = format!("{session_path}/{sequence}");
        let padding = xhttp::padding()?;
        let host = &self.inner.options.host;
        let request = Request::builder()
            .method(Method::POST)
            .uri(xhttp.request_uri_for(scheme, host, &path))
            .header(header::REFERER, xhttp.referer_uri(scheme, host, &padding))
            .body(())
            .map_err(|error| H2Error::Request(error.to_string()))?;
        let mut sender = self
            .inner
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        self.count_request();
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let mut upload = bridge(
            send,
            None,
            None,
            KeepAlive::Client {
                _connection: Arc::clone(&self.inner),
            },
            None,
            false,
        );
        upload.write_all(data).await.map_err(H2Error::Io)?;
        upload.shutdown().await.map_err(H2Error::Io)?;
        let response = response
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        if response.status() != StatusCode::OK {
            return Err(H2Error::Status(response.status().as_u16()));
        }
        let mut recv = response.into_body();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.map_err(|error| H2Error::Handshake(error.to_string()))?;
            recv.flow_control()
                .release_capacity(chunk.len())
                .map_err(|error| H2Error::Handshake(error.to_string()))?;
        }
        Ok(())
    }

    /// Sends one packet-up POST using this connection's XHTTP options.
    pub async fn send_packet(
        &self, session_path: &str, sequence: u64, data: &[u8],
    ) -> Result<(), H2Error> {
        let options = &self.inner.options;
        validate_options(options)?;
        let scheme = if options.tls { "https" } else { "http" };
        let xhttp = match &options.mode {
            H2Mode::Xhttp(xhttp) if xhttp.client_mode() == XhttpMode::PacketUp => xhttp,
            _ => {
                return Err(H2Error::Request(
                    "packet uploader requires packet-up XHTTP".into(),
                ));
            }
        };
        self.send_packet_post(xhttp, scheme, session_path, sequence, data)
            .await
    }

    /// Whether the connection driver has finished.
    ///
    /// A finished driver means every later [`open_stream`](Self::open_stream)
    /// call fails; active streams fail independently.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.task.is_finished() || self.inner.closed.load(Ordering::Acquire)
    }
}

/// An HTTP/2 server with a fixed path.
#[derive(Clone, Debug)]
pub struct H2Server {
    options: H2ServerOptions,
}

impl H2Server {
    /// Builds a server from config values.
    #[must_use]
    pub fn new(options: H2ServerOptions) -> Self {
        Self { options }
    }

    /// Accepts the first `PUT` or `POST` stream over `inner`.
    ///
    /// The connection stays open until the returned stream is dropped, so a
    /// standalone caller can use the stream as a one-shot tunnel.
    pub async fn accept(&self, inner: BoxStream) -> Result<BoxStream, H2Error> {
        if matches!(&self.options.mode, H2Mode::Xhttp(options) if options.mode() != XhttpMode::StreamOne)
        {
            return Err(H2Error::Request(
                "stream-up and packet-up require accept_connection".into(),
            ));
        }
        let mut builder = h2::server::Builder::new();
        builder
            .max_frame_size(MAX_FRAME)
            .max_header_list_size(MAX_HEADER_LIST)
            .max_concurrent_streams(self.options.max_streams);
        let mut connection = builder
            .handshake(inner)
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let Some(accepted) = connection.accept().await else {
            return Err(H2Error::Closed);
        };
        let (request, mut respond) =
            accepted.map_err(|error| H2Error::Handshake(error.to_string()))?;
        let parts = match accept_request(
            request,
            &mut respond,
            &self.options.path,
            &self.options.mode,
        ) {
            Ok(value) => value,
            Err(error) => {
                connection.graceful_shutdown();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                    while connection.accept().await.is_some() {}
                })
                .await;
                return Err(error);
            }
        };

        let path = self.options.path.clone();
        let mode = self.options.mode.clone();
        let (stop, mut stopped) = oneshot::channel();
        let connection_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => {
                        connection.graceful_shutdown();
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(1),
                            async {
                                while connection.accept().await.is_some() {}
                            },
                        )
                        .await;
                        break;
                    }
                    accepted = connection.accept() => {
                        let Some(accepted) = accepted else {
                            break;
                        };
                        let Ok((request, mut respond)) = accepted else {
                            break;
                        };
                        // Extra streams are drained, matching the one-shot
                        // tunnel contract. A bad request is reset with 400.
                        let _ = accept_request(request, &mut respond, &path, &mode);
                    }
                }
            }
        });
        Ok(finish_stream(
            parts,
            KeepAlive::Server {
                connection: connection_task,
                stop: Some(stop),
            },
        ))
    }

    /// Performs the HTTP/2 handshake and returns a multiplexed server
    /// connection.
    pub async fn accept_connection(&self, inner: BoxStream) -> Result<H2ServerConnection, H2Error> {
        let mut builder = h2::server::Builder::new();
        builder
            .max_frame_size(MAX_FRAME)
            .max_header_list_size(MAX_HEADER_LIST)
            .max_concurrent_streams(self.options.max_streams);
        let connection = builder
            .handshake(inner)
            .await
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let path = self.options.path.clone();
        let mode = self.options.mode.clone();
        let sessions = self
            .options
            .sessions
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpSessionTable::new()));
        let packets = self
            .options
            .packets
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpPacketTable::new()));
        let auto = self
            .options
            .auto
            .clone()
            .unwrap_or_else(|| Arc::new(XhttpAutoTable::new()));
        let (sender, streams) = mpsc::channel(self.options.max_streams as usize);
        let driver = tokio::spawn(async move {
            drive_server(connection, path, mode, sessions, packets, auto, sender).await;
        });
        Ok(H2ServerConnection { streams, driver })
    }
}

/// One HTTP/2 server connection that accepts multiple streams.
pub struct H2ServerConnection {
    streams: mpsc::Receiver<Result<BoxStream, H2Error>>,
    driver: JoinHandle<()>,
}

impl Drop for H2ServerConnection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl H2ServerConnection {
    /// Accepts the next request stream.
    ///
    /// Returns `None` when the peer closed the connection. An invalid method
    /// or path is answered with `400` and reported as [`H2Error::Protocol`];
    /// that error applies to one stream only and the caller may accept again.
    /// Every stream is independent: dropping one does not close the
    /// connection.
    pub async fn accept_stream(&mut self) -> Option<Result<BoxStream, H2Error>> {
        self.streams.recv().await
    }
}

async fn drive_server(
    mut connection: h2::server::Connection<BoxStream, Bytes>, path: String, mode: H2Mode,
    sessions: Arc<XhttpSessionTable>, packets: Arc<XhttpPacketTable>, autos: Arc<XhttpAutoTable>,
    streams: mpsc::Sender<Result<BoxStream, H2Error>>,
) {
    let mut reap = tokio::time::interval(Duration::from_secs(5));
    loop {
        let accepted = tokio::select! {
            _ = reap.tick() => {
                sessions.expire();
                packets.expire();
                autos.expire();
                continue;
            }
            accepted = connection.accept() => accepted,
        };
        let Some(accepted) = accepted else {
            break;
        };
        let (request, mut respond) = match accepted {
            Ok(value) => value,
            Err(error) => {
                let _ = streams
                    .send(Err(H2Error::Handshake(error.to_string())))
                    .await;
                break;
            }
        };
        match accept_request(request, &mut respond, &path, &mode) {
            Ok(mut parts) => {
                let session = parts.session.take();
                let packet = parts.packet.take();
                let auto_request = parts.auto.take();
                let stream = finish_stream(parts, KeepAlive::None);
                if let Some(request) = auto_request {
                    match request {
                        AutoRequest::Download(session) => {
                            match autos.insert_download(&session, stream) {
                                Ok(Some(stream)) => {
                                    if streams.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if streams.send(Err(H2Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        AutoRequest::StreamUp(session) => {
                            match autos.insert_stream_up(&session, stream) {
                                Ok(Some(stream)) => {
                                    if streams.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if streams.send(Err(H2Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        AutoRequest::Packet(session, sequence) => {
                            let autos = Arc::clone(&autos);
                            let streams = streams.clone();
                            tokio::spawn(async move {
                                let (mut stream, data) = read_packet_body(stream).await;
                                let data = match data {
                                    Ok(data) => data,
                                    Err(()) => {
                                        let _ = stream.shutdown().await;
                                        let _ = streams.send(Err(H2Error::Protocol)).await;
                                        return;
                                    }
                                };
                                let result = autos.insert_packet(&session, sequence, data);
                                // End the POST response only after the body is
                                // accepted, so the client cannot outpace the
                                // download writer with another POST.
                                let _ = stream.shutdown().await;
                                match result {
                                    Ok(Some(stream)) => {
                                        let _ = streams.send(Ok(stream)).await;
                                    }
                                    Ok(None) => {}
                                    Err(_) => {
                                        let _ = streams.send(Err(H2Error::Protocol)).await;
                                    }
                                }
                            });
                        }
                    }
                } else if let Some(packet) = packet {
                    match packet {
                        PacketRequest::Download(session) => {
                            match packets.insert_download(&session, stream) {
                                Ok(Some(stream)) => {
                                    if streams.send(Ok(stream)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    if streams.send(Err(H2Error::Protocol)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        PacketRequest::Upload(session, sequence) => {
                            let packets = Arc::clone(&packets);
                            let streams = streams.clone();
                            tokio::spawn(async move {
                                let (mut stream, data) = read_packet_body(stream).await;
                                let result = match data {
                                    Ok(data) => packets.insert_upload(&session, sequence, data),
                                    Err(()) => Err(xhttp::XhttpError::InvalidRequest),
                                };
                                let _ = stream.shutdown().await;
                                if result.is_err() {
                                    let _ = streams.send(Err(H2Error::Protocol)).await;
                                }
                            });
                        }
                    }
                } else if let Some((session, role)) = session {
                    match sessions.insert(&session, role, stream) {
                        Ok(Some(stream)) => {
                            if streams.send(Ok(stream)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            if streams.send(Err(H2Error::Protocol)).await.is_err() {
                                break;
                            }
                        }
                    }
                } else if streams.send(Ok(stream)).await.is_err() {
                    break;
                }
            }
            Err(error) => {
                if streams.send(Err(error)).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn read_packet_body(mut stream: BoxStream) -> (BoxStream, Result<Vec<u8>, ()>) {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => break,
            Ok(length) => {
                if data.len() + length > xhttp::MAX_POST_BYTES {
                    return (stream, Err(()));
                }
                data.extend_from_slice(&buffer[..length]);
            }
            Err(_) => return (stream, Err(())),
        }
    }
    (stream, Ok(data))
}

/// Why the HTTP/2 transport failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum H2Error {
    /// The request head could not be built.
    #[error("invalid HTTP/2 request: {0}")]
    Request(String),
    /// The response head could not be built.
    #[error("invalid HTTP/2 response: {0}")]
    Response(String),
    /// The handshake or stream failed.
    #[error("HTTP/2 handshake failed: {0}")]
    Handshake(String),
    /// The server answered with a status other than 200.
    #[error("HTTP/2 server returned status {0}")]
    Status(u16),
    /// The request did not match the configured method, path, or type.
    ///
    /// [`H2ServerConnection::accept_stream`] returns this for one rejected
    /// stream; the connection remains usable.
    #[error("invalid HTTP/2 request")]
    Protocol,
    /// The peer closed the connection before a stream was accepted.
    #[error("HTTP/2 connection is closed")]
    Closed,
    /// gRPC framing or trailer validation failed.
    #[error(transparent)]
    Grpc(#[from] GrpcError),
    /// XHTTP path or padding metadata failed.
    #[error(transparent)]
    Xhttp(#[from] XhttpError),
    /// The byte stream failed.
    #[error("HTTP/2 stream failed: {0}")]
    Io(#[from] io::Error),
}

enum KeepAlive {
    None,
    Client {
        _connection: Arc<ClientInner>,
    },
    Server {
        connection: JoinHandle<()>,
        stop: Option<oneshot::Sender<()>>,
    },
}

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
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.keepalive, KeepAlive::None) {
            KeepAlive::None | KeepAlive::Client { .. } => {}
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

fn validate_options(options: &H2ClientOptions) -> Result<(), H2Error> {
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

struct RequestParts {
    send: SendStream<Bytes>,
    recv: RecvStream,
    kind: StreamKind,
    grpc: Option<HunkMode>,
    session: Option<(String, XhttpSessionRole)>,
    packet: Option<PacketRequest>,
    auto: Option<AutoRequest>,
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

fn accept_request(
    request: Request<RecvStream>, respond: &mut h2::server::SendResponse<Bytes>, path: &str,
    mode: &H2Mode,
) -> Result<RequestParts, H2Error> {
    let mut session = None;
    let mut packet = None;
    let mut auto = None;
    let mut grpc_mode = None;
    let kind = match mode {
        H2Mode::Tunnel => {
            let valid = matches!(*request.method(), Method::POST | Method::PUT)
                && request.uri().path() == path;
            if !valid {
                return reject(respond);
            }
            StreamKind::Tunnel
        }
        H2Mode::Grpc(options) => {
            if path != "/" {
                return Err(H2Error::Request(
                    "gRPC uses service_name; path must be '/'".into(),
                ));
            }
            let content_type = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(grpc::is_content_type);
            let request_path = request.uri().path();
            let mode = if request_path == options.method_path_for(HunkMode::Gun) {
                HunkMode::Gun
            } else if request_path == options.method_path_for(HunkMode::Multi) {
                HunkMode::Multi
            } else {
                return reject(respond);
            };
            if *request.method() != Method::POST || !content_type {
                return reject(respond);
            }
            grpc_mode = Some(mode);
            StreamKind::Grpc
        }
        H2Mode::Xhttp(options) => {
            let kind = match xhttp::classify_request(&request, options) {
                Ok(kind) => kind,
                Err(_) => return reject(respond),
            };
            let mode = options.mode();
            match kind {
                XhttpRequestKind::StreamOne => {
                    if !mode.accepts_stream_one() {
                        return reject(respond);
                    }
                }
                XhttpRequestKind::StreamUpUpload { session: id } => {
                    if !mode.accepts_stream_up() {
                        return reject(respond);
                    }
                    if mode == XhttpMode::Auto {
                        auto = Some(AutoRequest::StreamUp(id));
                    } else {
                        session = Some((id, XhttpSessionRole::Upload));
                    }
                }
                XhttpRequestKind::Download { session: id } => {
                    if !mode.accepts_download() {
                        return reject(respond);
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
                        return reject(respond);
                    }
                    if mode == XhttpMode::Auto {
                        auto = Some(AutoRequest::Packet(id, sequence));
                    } else {
                        packet = Some(PacketRequest::Upload(id, sequence));
                    }
                }
            }
            StreamKind::Xhttp
        }
    };

    let mut response = Response::builder().status(StatusCode::OK);
    match kind {
        StreamKind::Tunnel => {}
        StreamKind::Grpc => {
            response = response.header(header::CONTENT_TYPE, "application/grpc");
        }
        StreamKind::Xhttp => {
            let padding = xhttp::padding()?;
            let headers = xhttp::response_headers(&padding)?;
            for (name, value) in &headers {
                response = response.header(name.clone(), value.clone());
            }
        }
    }
    let response = response
        .body(())
        .map_err(|error| H2Error::Response(error.to_string()))?;
    let send = respond
        .send_response(response, false)
        .map_err(|error| H2Error::Handshake(error.to_string()))?;
    let recv = request.into_body();
    Ok(RequestParts {
        send,
        recv,
        kind,
        grpc: grpc_mode,
        session,
        packet,
        auto,
    })
}

fn reject(respond: &mut h2::server::SendResponse<Bytes>) -> Result<RequestParts, H2Error> {
    let response = Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .body(())
        .map_err(|error| H2Error::Response(error.to_string()))?;
    let _ = respond.send_response(response, true);
    Err(H2Error::Protocol)
}

fn finish_stream(parts: RequestParts, keepalive: KeepAlive) -> BoxStream {
    let is_grpc = parts.kind == StreamKind::Grpc;
    let grpc_mode = parts.grpc;
    let trailers = is_grpc.then(grpc::server_trailers);
    let stream = bridge(
        parts.send,
        Some(parts.recv),
        None,
        keepalive,
        trailers,
        false,
    );
    if let Some(mode) = grpc_mode {
        Box::new(GrpcStream::new(stream, GrpcRole::Server, mode))
    } else {
        stream
    }
}

fn bridge(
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    fn client(path: &str) -> H2Client {
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: path.into(),
            tls: false,
            mode: H2Mode::Tunnel,
            keep_alive: None,
        })
    }

    fn server(path: &str) -> H2Server {
        H2Server::new(H2ServerOptions {
            path: path.into(),
            mode: H2Mode::Tunnel,
            max_streams: DEFAULT_MAX_STREAMS,
            sessions: None,
            packets: None,
            auto: None,
        })
    }

    fn grpc_client(service: &str) -> H2Client {
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: "/".into(),
            tls: false,
            mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service")),
            keep_alive: None,
        })
    }

    fn grpc_multi_client(service: &str) -> H2Client {
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: "/".into(),
            tls: false,
            mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service").with_multi(true)),
            keep_alive: None,
        })
    }

    fn grpc_server(service: &str) -> H2Server {
        H2Server::new(H2ServerOptions {
            path: "/".into(),
            mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service")),
            max_streams: DEFAULT_MAX_STREAMS,
            sessions: None,
            packets: None,
            auto: None,
        })
    }

    fn xhttp_client(path: &str) -> H2Client {
        let options = XhttpOptions::new(path).expect("xhttp options");
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: options.path().to_owned(),
            tls: false,
            mode: H2Mode::Xhttp(options),
            keep_alive: None,
        })
    }

    fn xhttp_server(path: &str) -> H2Server {
        let options = XhttpOptions::new(path).expect("xhttp options");
        H2Server::new(H2ServerOptions {
            path: options.path().to_owned(),
            mode: H2Mode::Xhttp(options),
            max_streams: 128,
            sessions: None,
            packets: None,
            auto: None,
        })
    }

    fn xhttp_up_client(path: &str) -> H2Client {
        let options = XhttpOptions::with_mode(path, XhttpMode::StreamUp).expect("xhttp options");
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: options.path().to_owned(),
            tls: false,
            mode: H2Mode::Xhttp(options),
            keep_alive: None,
        })
    }

    fn xhttp_up_server(path: &str) -> H2Server {
        let options = XhttpOptions::with_mode(path, XhttpMode::StreamUp).expect("xhttp options");
        H2Server::new(H2ServerOptions {
            path: options.path().to_owned(),
            mode: H2Mode::Xhttp(options),
            max_streams: 128,
            sessions: Some(Arc::new(XhttpSessionTable::new())),
            packets: None,
            auto: None,
        })
    }

    fn xhttp_packet_client(path: &str) -> H2Client {
        let options = XhttpOptions::with_mode(path, XhttpMode::PacketUp).expect("xhttp options");
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: options.path().to_owned(),
            tls: false,
            mode: H2Mode::Xhttp(options),
            keep_alive: None,
        })
    }

    fn xhttp_packet_server(path: &str) -> H2Server {
        let options = XhttpOptions::with_mode(path, XhttpMode::PacketUp).expect("xhttp options");
        H2Server::new(H2ServerOptions {
            path: options.path().to_owned(),
            mode: H2Mode::Xhttp(options),
            max_streams: 128,
            sessions: None,
            packets: Some(Arc::new(XhttpPacketTable::new())),
            auto: None,
        })
    }

    fn xhttp_auto_client(path: &str) -> H2Client {
        let options = XhttpOptions::with_mode(path, XhttpMode::Auto).expect("xhttp options");
        H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: options.path().to_owned(),
            tls: false,
            mode: H2Mode::Xhttp(options),
            keep_alive: None,
        })
    }

    fn xhttp_auto_server(path: &str) -> H2Server {
        let options = XhttpOptions::with_mode(path, XhttpMode::Auto).expect("xhttp options");
        H2Server::new(H2ServerOptions {
            path: options.path().to_owned(),
            mode: H2Mode::Xhttp(options),
            max_streams: 128,
            sessions: None,
            packets: None,
            auto: Some(Arc::new(XhttpAutoTable::new())),
        })
    }

    #[test]
    fn rejects_authority_confusion() {
        let bad_path = H2ClientOptions {
            host: "localhost".into(),
            path: "@evil/".into(),
            tls: true,
            mode: H2Mode::Tunnel,
            keep_alive: None,
        };
        assert!(validate_options(&bad_path).is_err());
        let bad_host = H2ClientOptions {
            host: "user@evil".into(),
            path: "/h2".into(),
            tls: true,
            mode: H2Mode::Tunnel,
            keep_alive: None,
        };
        assert!(validate_options(&bad_host).is_err());
    }

    #[tokio::test]
    async fn echoes_over_http2() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = server("/stream")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = client("/stream")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn echoes_over_grpc() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = grpc_client("svc")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn echoes_over_grpc_multi() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut request = vec![0_u8; 4];
            stream.read_exact(&mut request).await.expect("read");
            stream.write_all(&request).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = grpc_multi_client("svc")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn grpc_preserves_half_close() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.expect("read");
            assert_eq!(request, b"ping");
            stream.write_all(b"pong").await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = grpc_client("svc")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"pong");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn echoes_over_xhttp() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = xhttp_server("/xhttp")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = xhttp_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_counts_stream_one_requests() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = xhttp_server("/xhttp")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let connection = xhttp_client("/xhttp")
            .handshake(Box::new(client_io))
            .await
            .expect("handshake");
        assert_eq!(connection.requests(), 0);
        let mut stream = connection.open_stream().await.expect("open");
        assert_eq!(connection.requests(), 1);
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        drop(stream);
        drop(connection);
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_counts_stream_up_requests() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connection = xhttp_up_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let _stream = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let _ = done_rx.await;
        });

        let connection = xhttp_up_client("/xhttp")
            .handshake(Box::new(client_io))
            .await
            .expect("handshake");
        let _stream = connection.open_stream().await.expect("open");
        assert_eq!(connection.requests(), 2);
        let _ = done_tx.send(());
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_stream_up_echoes() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = xhttp_up_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_up_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_packet_up_echoes() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connection = xhttp_packet_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_packet_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        let _ = done_tx.send(());
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_auto_accepts_stream_one() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = xhttp_auto_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_auto_accepts_stream_up() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = xhttp_auto_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_up_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_auto_accepts_packet_up() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connection = xhttp_auto_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_packet_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        let _ = done_tx.send(());
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_auto_client_uses_packet_up() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connection = xhttp_auto_server("/xhttp")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut stream = connection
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

        let mut stream = xhttp_auto_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        let _ = done_tx.send(());
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_preserves_half_close() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = xhttp_server("/xhttp")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.expect("read");
            assert_eq!(request, b"ping");
            stream.write_all(b"pong").await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = xhttp_client("/xhttp")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        stream.write_all(b"ping").await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        assert_eq!(response, b"pong");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_client_sends_reference_request_headers() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("handshake");
            let (request, mut respond) = timeout(Duration::from_secs(2), connection.accept())
                .await
                .expect("accept timeout")
                .expect("accept")
                .expect("request");
            let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.uri().path(), "/xhttp/");
            assert_eq!(
                request
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .expect("content type"),
                "application/grpc"
            );
            let referer = request
                .headers()
                .get(header::REFERER)
                .expect("referer")
                .to_str()
                .expect("referer text");
            let padding = referer
                .split("x_padding=")
                .nth(1)
                .expect("padding")
                .to_owned();
            assert!((xhttp::MIN_PADDING..=xhttp::MAX_PADDING).contains(&padding.len()));
            assert!(padding.bytes().all(|byte| byte == b'X'));

            let headers = xhttp::response_headers(&padding).expect("headers");
            let mut response = Response::builder().status(StatusCode::OK);
            for (name, value) in &headers {
                response = response.header(name.clone(), value.clone());
            }
            let response = response.body(()).expect("response");
            let mut send = respond.send_response(response, false).expect("send");
            let mut recv = request.into_body();
            let chunk = timeout(Duration::from_secs(2), recv.data())
                .await
                .expect("data timeout")
                .expect("data")
                .expect("bytes");
            send.send_data(chunk.clone(), false).expect("echo");
            recv.flow_control()
                .release_capacity(chunk.len())
                .expect("release");
            send.send_data(Bytes::new(), true).expect("end");
            drop(driver);
        });

        let mut stream = timeout(
            Duration::from_secs(2),
            xhttp_client("/xhttp").connect(Box::new(client_io)),
        )
        .await
        .expect("connect timeout")
        .expect("connect");
        timeout(Duration::from_secs(2), stream.write_all(b"ping"))
            .await
            .expect("write timeout")
            .expect("write");
        let mut buffer = [0_u8; 4];
        timeout(Duration::from_secs(2), stream.read_exact(&mut buffer))
            .await
            .expect("read timeout")
            .expect("read");
        assert_eq!(&buffer, b"ping");
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn xhttp_server_rejects_missing_padding() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            assert!(
                xhttp_server("/xhttp")
                    .accept(Box::new(server_io))
                    .await
                    .is_err()
            );
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/xhttp/")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(())
            .expect("request");
        let (response, _send) = sender.send_request(request, true).expect("send");
        assert_eq!(
            response.await.expect("response").status(),
            StatusCode::BAD_REQUEST
        );
        connection_task.abort();
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn grpc_client_rejects_a_non_zero_status() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("handshake");
            let (_request, mut respond) =
                connection.accept().await.expect("accept").expect("request");
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(())
                .expect("response");
            let mut send = respond.send_response(response, false).expect("response");
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("5"));
            send.send_trailers(trailers).expect("trailers");
            while let Some(result) = connection.accept().await {
                if result.is_err() {
                    break;
                }
            }
        });

        let mut stream = grpc_client("svc")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        let mut buffer = [0_u8; 1];
        let error = stream.read(&mut buffer).await.expect_err("status");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("status 5"));
        drop(stream);
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn grpc_client_rejects_a_wrong_content_type() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("handshake");
            let (_request, mut respond) =
                connection.accept().await.expect("accept").expect("request");
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(())
                .expect("response");
            let mut send = respond.send_response(response, false).expect("response");
            send.send_data(Bytes::new(), true).expect("end");
            while let Some(result) = connection.accept().await {
                if result.is_err() {
                    break;
                }
            }
        });

        let mut stream = grpc_client("svc")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        let mut buffer = [0_u8; 1];
        let error = stream.read(&mut buffer).await.expect_err("content type");
        assert!(error.to_string().contains("content-type"));
        drop(stream);
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn grpc_server_sends_trailers() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(b"pong").await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/svc/Tun")
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .body(())
            .expect("request");
        let (response, mut send) = sender.send_request(request, false).expect("send");
        let response = response.await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let mut recv = response.into_body();
        send.send_data(Bytes::from_static(b"\0\0\0\0\x06\x0a\x04ping"), false)
            .expect("data");
        let mut body = Vec::new();
        while body.len() < 11 {
            let chunk = recv.data().await.expect("chunk").expect("bytes");
            body.extend_from_slice(&chunk);
            recv.flow_control()
                .release_capacity(chunk.len())
                .expect("release");
        }
        assert_eq!(&body[..5], &[0, 0, 0, 0, 6]);
        assert_eq!(&body[5..], b"\x0a\x04pong");
        assert!(recv.data().await.is_none());
        let trailers = recv.trailers().await.expect("trailers").expect("status");
        assert_eq!(trailers.get("grpc-status").expect("status"), "0");
        task.await.expect("server task");
        connection_task.abort();
    }

    #[tokio::test]
    async fn grpc_server_rejects_a_wrong_path() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            assert!(
                grpc_server("svc")
                    .accept(Box::new(server_io))
                    .await
                    .is_err()
            );
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/wrong/Tun")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(())
            .expect("request");
        let (response, _send) = sender.send_request(request, true).expect("send");
        assert_eq!(
            response.await.expect("response").status(),
            StatusCode::BAD_REQUEST
        );
        connection_task.abort();
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn grpc_server_rejects_a_missing_content_type() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            assert!(
                grpc_server("svc")
                    .accept(Box::new(server_io))
                    .await
                    .is_err()
            );
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/svc/Tun")
            .body(())
            .expect("request");
        let (response, _send) = sender.send_request(request, true).expect("send");
        assert_eq!(
            response.await.expect("response").status(),
            StatusCode::BAD_REQUEST
        );
        connection_task.abort();
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn carries_a_large_message() {
        let (client_io, server_io) = duplex(4 * 1024 * 1024);
        let task = tokio::spawn(async move {
            let mut stream = server("/")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = vec![0_u8; 200_000];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let mut stream = client("/")
            .connect(Box::new(client_io))
            .await
            .expect("connect");
        let payload: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
        stream.write_all(&payload).await.expect("write");
        let mut buffer = vec![0_u8; payload.len()];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(buffer, payload);
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn multiplexes_streams_on_one_connection() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = server("/stream")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut tasks = Vec::new();
            for _ in 0..3 {
                let mut stream = connection
                    .accept_stream()
                    .await
                    .expect("connection")
                    .expect("stream");
                tasks.push(tokio::spawn(async move {
                    let mut buffer = [0_u8; 4];
                    stream.read_exact(&mut buffer).await.expect("read");
                    stream.write_all(&buffer).await.expect("write");
                    // Keep the stream open until the client half-closes so a
                    // drop cannot reset the response before it is read.
                    let mut eof = [0_u8; 1];
                    let _ = stream.read(&mut eof).await;
                    stream.shutdown().await.expect("shutdown");
                }));
            }
            for task in tasks {
                task.await.expect("echo");
            }
        });

        let connection = client("/stream")
            .handshake(Box::new(client_io))
            .await
            .expect("handshake");
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(connection.open_stream().await.expect("open stream"));
        }
        for (index, stream) in streams.iter_mut().enumerate() {
            let payload = [b'a' + index as u8; 4];
            stream.write_all(&payload).await.expect("write");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            assert_eq!(buffer, payload);
            stream.shutdown().await.expect("shutdown");
        }
        drop(connection);
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn closing_one_stream_keeps_the_connection() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = server("/")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            let mut first = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("first stream");
            let mut second = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("second stream");
            // The first stream is reset by the client; the second still works.
            let _ = first.read(&mut [0_u8; 4]).await;
            let mut buffer = [0_u8; 4];
            second.read_exact(&mut buffer).await.expect("read second");
            second.write_all(&buffer).await.expect("write second");
            let mut eof = [0_u8; 1];
            let _ = second.read(&mut eof).await;
            let _ = second.shutdown().await;
        });

        let connection = client("/")
            .handshake(Box::new(client_io))
            .await
            .expect("handshake");
        let first = connection.open_stream().await.expect("open first");
        let mut second = connection.open_stream().await.expect("open second");
        drop(first);
        second.write_all(b"pong").await.expect("write");
        let mut buffer = [0_u8; 4];
        second.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"pong");
        second.shutdown().await.expect("shutdown");
        drop(connection);
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn rejects_a_wrong_path() {
        let (client_io, server_io) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            assert!(
                server("/expected")
                    .accept(Box::new(server_io))
                    .await
                    .is_err()
            );
        });
        assert!(client("/other").connect(Box::new(client_io)).await.is_err());
        task.await.expect("server task");
    }

    #[tokio::test]
    async fn accepts_post_and_ignores_content_type() {
        use http::header::CONTENT_TYPE;

        let (client_io, server_io) = duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut stream = server("/")
                .accept(Box::new(server_io))
                .await
                .expect("accept");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/")
            .header(CONTENT_TYPE, "text/plain")
            .body(())
            .expect("request");
        let (response, mut send) = sender.send_request(request, false).expect("send");
        let response = response.await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let mut recv = response.into_body();
        send.send_data(Bytes::from_static(b"ping"), false)
            .expect("data");
        let chunk = recv.data().await.expect("chunk").expect("bytes");
        assert_eq!(&chunk[..], b"ping");
        recv.flow_control()
            .release_capacity(chunk.len())
            .expect("release");
        connection_task.abort();
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn a_bad_path_does_not_close_the_connection() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = server("/ok")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            assert!(matches!(
                connection.accept_stream().await,
                Some(Err(H2Error::Protocol))
            ));
            let mut stream = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("valid stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            stream.shutdown().await.expect("shutdown");
        });

        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });

        let request = Request::builder()
            .method(Method::PUT)
            .uri("https://localhost/wrong")
            .body(())
            .expect("request");
        let (response, _send) = sender.send_request(request, true).expect("send");
        assert_eq!(
            response.await.expect("response").status(),
            StatusCode::BAD_REQUEST
        );

        let request = Request::builder()
            .method(Method::PUT)
            .uri("https://localhost/ok")
            .body(())
            .expect("request");
        let (response, mut send) = sender.send_request(request, false).expect("send");
        assert_eq!(response.await.expect("response").status(), StatusCode::OK);
        send.send_data(Bytes::from_static(b"ping"), false)
            .expect("data");
        server_task.await.expect("server task");
        connection_task.abort();
    }

    #[tokio::test]
    async fn rejects_a_wrong_method() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            assert!(server("/").accept(Box::new(server_io)).await.is_err());
        });
        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .method(Method::GET)
            .uri("https://localhost/")
            .body(())
            .expect("request");
        let (response, _send) = sender.send_request(request, false).expect("send");
        let response = response.await.expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        connection_task.abort();
        server_task.await.expect("server task");
    }
    #[tokio::test]
    async fn activity_stream_tracks_transport_reads() {
        let (mut peer, stream) = duplex(64);
        let activity = ReadActivity::new();
        let mut stream = ActivityStream {
            inner: Box::new(stream),
            activity: Arc::clone(&activity),
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(activity.idle() >= Duration::from_millis(15));

        peer.write_all(b"x").await.expect("write");
        let mut buffer = [0_u8; 1];
        stream.read_exact(&mut buffer).await.expect("read");
        assert!(activity.idle() < Duration::from_millis(15));
    }

    #[tokio::test]
    async fn keepalive_pings_an_idle_connection() {
        let (client_io, server_io) = duplex(1024 * 1024);
        let task = tokio::spawn(async move {
            let mut connection = server("/")
                .accept_connection(Box::new(server_io))
                .await
                .expect("accept connection");
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut stream = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            let mut buffer = [0_u8; 4];
            stream.read_exact(&mut buffer).await.expect("read");
            stream.write_all(&buffer).await.expect("write");
            let mut eof = [0_u8; 1];
            let _ = stream.read(&mut eof).await;
            stream.shutdown().await.expect("shutdown");
        });

        let client = H2Client::new(H2ClientOptions {
            host: "localhost".into(),
            path: "/".into(),
            tls: false,
            mode: H2Mode::Tunnel,
            keep_alive: Some(Duration::from_millis(10)),
        });
        let connection = client
            .handshake(Box::new(client_io))
            .await
            .expect("handshake");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!connection.is_closed());

        let mut stream = connection.open_stream().await.expect("open");
        stream.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
        task.await.expect("server task");
    }
}
