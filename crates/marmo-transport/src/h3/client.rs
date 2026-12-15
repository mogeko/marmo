//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;
use h3_quinn::Connection as H3Connection;
use http::header;
use http::{Request, StatusCode};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use super::error::H3Error;
use super::options::H3ClientOptions;
use super::stream::client_stream;
use crate::lifecycle::Lifecycle;
use crate::stream::{BoxFuture, BoxStream, ConnectionLifecycle};

use crate::quic::QuicConnection;
use crate::xhttp::{self, XhttpMode};

/// Buffer for each direction of an H3 stream.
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
        &'a self, post: xhttp::PacketPost<'a>,
    ) -> crate::stream::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            self.connection
                .send_packet_post(post)
                .await
                .map_err(std::io::Error::other)
        })
    }
}

struct ClientInner {
    options: H3ClientOptions,
    sender: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    task: JoinHandle<()>,
    shutdown: watch::Sender<bool>,
    _connection: QuicConnection,
    lifecycle: Arc<Lifecycle>,
    requests: AtomicU32,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        self.lifecycle.close();
        self.task.abort();
    }
}

impl ClientInner {
    fn acquire_connection(self: &Arc<Self>) -> Result<crate::lifecycle::ActivityGuard, H3Error> {
        let keepalive: Arc<dyn Any + Send + Sync> = Arc::clone(self) as Arc<dyn Any + Send + Sync>;
        self.lifecycle
            .try_acquire_keeping(keepalive)
            .ok_or(H3Error::Closed)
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
    pub async fn send_packet_post(&self, post: xhttp::PacketPost<'_>) -> Result<(), H3Error> {
        let _lease = self.inner.acquire_connection()?;
        let xhttp::PacketPost {
            session_path,
            sequence,
            data,
        } = post;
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
        let lease = self.inner.acquire_connection()?;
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
        Ok(client_stream(send, recv, lease))
    }

    /// Whether the H3 driver has finished.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.lifecycle.is_closed()
            || self.inner.task.is_finished()
            || self.inner._connection.is_closed()
    }

    fn begin_close(&self) {
        self.inner.lifecycle.retire();
        self.inner.shutdown.send_replace(true);
    }

    /// Waits for the connection driver to finish closing.
    pub async fn wait_closed(&self) {
        self.inner.lifecycle.wait_closed().await;
    }
}

impl ConnectionLifecycle for H3ClientConnection {
    fn retire(&self) {
        self.begin_close();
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
        self.inner._connection.close(0, b"HTTP/3 aborted");
        self.inner.task.abort();
    }

    fn is_closed(&self) -> bool {
        H3ClientConnection::is_closed(self)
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
        let lifecycle = Lifecycle::new();
        let task_lifecycle = Arc::clone(&lifecycle);
        let task_connection = connection.clone();
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut closing = false;
            loop {
                if !closing && *shutdown_rx.borrow() {
                    let _ = driver.shutdown(0).await;
                    closing = true;
                    continue;
                }
                if closing {
                    tokio::select! {
                        _ = driver.wait_idle() => break,
                        () = task_lifecycle.wait_drained() => {
                            task_connection.close(0, b"HTTP/3 client closed");
                            break;
                        }
                    }
                } else {
                    tokio::select! {
                        _ = driver.wait_idle() => break,
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            task_lifecycle.close();
        });
        Ok(H3ClientConnection {
            inner: Arc::new(ClientInner {
                options: self.options.clone(),
                sender: Mutex::new(sender),
                task,
                shutdown,
                _connection: connection,
                lifecycle,
                requests: AtomicU32::new(0),
            }),
        })
    }
}
