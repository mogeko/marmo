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

use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinHandle};

use crate::grpc::{GrpcRole, GrpcStream};
use crate::lifecycle::{ActivityGuard, Lifecycle};
use crate::stream::{BoxFuture, BoxStream, ConnectionLifecycle};
use crate::xhttp::{self, XhttpMode, XhttpOptions};

use super::error::H2Error;
use super::options::{H2ClientOptions, H2Mode, MAX_FRAME, MAX_HEADER_LIST, PING_TIMEOUT};
use super::stream::{bridge, validate_options};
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
        let lifecycle = Lifecycle::new();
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
                lifecycle,
                runtime: tokio::runtime::Handle::current(),
                requests: AtomicU32::new(0),
            }),
        })
    }
}

/// Monotonic clock of the last transport read.
pub(super) struct ReadActivity {
    start: Instant,
    last_millis: AtomicU64,
}

impl ReadActivity {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            last_millis: AtomicU64::new(0),
        })
    }

    pub(super) fn touch(&self) {
        let millis = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_millis.store(millis, Ordering::Relaxed);
    }

    pub(super) fn idle(&self) -> Duration {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.last_millis.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// Counts bytes read from the underlying transport for read-idle detection.
pub(super) struct ActivityStream {
    pub(super) inner: BoxStream,
    pub(super) activity: Arc<ReadActivity>,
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
        &'a self, post: xhttp::PacketPost<'a>,
    ) -> crate::stream::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.connection
                .send_packet_post(&self.xhttp, &self.scheme, post)
                .await
                .map_err(std::io::Error::other)
        })
    }
}

pub(super) struct ClientInner {
    options: H2ClientOptions,
    sender: h2::client::SendRequest<Bytes>,
    task: JoinHandle<()>,
    keep_alive_task: Option<JoinHandle<()>>,
    closed: Arc<AtomicBool>,
    lifecycle: Arc<Lifecycle>,
    runtime: tokio::runtime::Handle,
    requests: AtomicU32,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        self.lifecycle.close();
        self.task.abort();
        if let Some(task) = self.keep_alive_task.take() {
            task.abort();
        }
    }
}

impl ClientInner {
    fn acquire(self: &Arc<Self>) -> Result<ActivityGuard, H2Error> {
        let keepalive: Arc<dyn Any + Send + Sync> = Arc::clone(self) as Arc<dyn Any + Send + Sync>;
        self.lifecycle
            .try_acquire_keeping(keepalive)
            .ok_or(H2Error::Closed)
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

    fn acquire(&self) -> Result<ActivityGuard, H2Error> {
        self.inner.acquire()
    }

    /// Resolves when every active stream lease has been released.
    pub async fn wait_drained(&self) {
        self.inner.lifecycle.wait_drained().await;
    }

    /// Waits for the connection to finish closing.
    pub async fn wait_closed(&self) {
        self.inner.lifecycle.wait_closed().await;
    }

    fn begin_close(&self) {
        let lifecycle = Arc::clone(&self.inner.lifecycle);
        lifecycle.retire();
        let task: AbortHandle = self.inner.task.abort_handle();
        let keep_alive = self
            .inner
            .keep_alive_task
            .as_ref()
            .map(JoinHandle::abort_handle);
        if lifecycle.active() == 0 {
            lifecycle.close();
            task.abort();
            if let Some(task) = keep_alive {
                task.abort();
            }
        } else {
            self.inner.runtime.spawn(async move {
                lifecycle.wait_drained().await;
                lifecycle.close();
                task.abort();
                if let Some(task) = keep_alive {
                    task.abort();
                }
            });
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
        let lease = self.acquire()?;
        self.count_request();
        let (response, send) = sender
            .send_request(request, false)
            .map_err(|error| H2Error::Handshake(error.to_string()))?;
        let keepalive = KeepAlive::Client {
            _connection: Arc::clone(&self.inner),
            _lease: lease,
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

        let post_lease = self.acquire()?;
        let get_lease = self.acquire()?;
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
                _lease: post_lease,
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
                _lease: get_lease,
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
        let lease = self.acquire()?;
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
                _lease: lease,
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
                    .post(xhttp::PacketPost {
                        session_path: &path,
                        sequence,
                        data: &buffer[..length],
                    })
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
        &self, xhttp: &XhttpOptions, scheme: &str, post: xhttp::PacketPost<'_>,
    ) -> Result<(), H2Error> {
        let xhttp::PacketPost {
            session_path,
            sequence,
            data,
        } = post;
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
        let lease = self.acquire()?;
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
                _lease: lease,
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
    pub async fn send_packet(&self, post: xhttp::PacketPost<'_>) -> Result<(), H2Error> {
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
        self.send_packet_post(xhttp, scheme, post).await
    }

    /// Whether the connection driver has finished.
    ///
    /// A finished driver means every later [`open_stream`](Self::open_stream)
    /// call fails; active streams fail independently.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.lifecycle.is_closed()
            || self.inner.task.is_finished()
            || self.inner.closed.load(Ordering::Acquire)
    }
}

impl ConnectionLifecycle for H2ClientConnection {
    fn retire(&self) {
        self.inner.lifecycle.retire();
    }

    fn wait_drained(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.inner.lifecycle.wait_drained().await;
        })
    }

    fn close(&self) {
        self.begin_close();
    }

    fn abort(&self) {
        self.inner.lifecycle.retire();
        self.inner.lifecycle.close();
        self.inner.task.abort();
        if let Some(task) = &self.inner.keep_alive_task {
            task.abort();
        }
    }

    fn is_closed(&self) -> bool {
        H2ClientConnection::is_closed(self)
    }
}

pub(super) enum KeepAlive {
    None,
    Client {
        _connection: Arc<ClientInner>,
        _lease: ActivityGuard,
    },
    Tracked {
        _lease: ActivityGuard,
    },
    Server {
        connection: JoinHandle<()>,
        stop: Option<oneshot::Sender<()>>,
    },
}
