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

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle};

use crate::grpc::{self, GrpcRole, GrpcStream, HunkMode};
use crate::lifecycle::Lifecycle;
use crate::stream::{BoxFuture, BoxStream, BufferLease, ByteBudget, ConnectionLifecycle};
use crate::xhttp::{
    self, XhttpAutoTable, XhttpMode, XhttpPacketTable, XhttpRequestKind, XhttpSessionRole,
    XhttpSessionTable,
};

use super::client::KeepAlive;
use super::error::H2Error;
use super::options::{H2Mode, H2ServerOptions, MAX_FRAME, MAX_HEADER_LIST, StreamKind};
use super::stream::bridge;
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
        let lifecycle = Lifecycle::new();
        let driver_lifecycle = Arc::clone(&lifecycle);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (sender, streams) = mpsc::channel(self.options.max_streams as usize);
        let driver = tokio::spawn(async move {
            DriveConfig {
                path,
                mode,
                sessions,
                packets,
                autos: auto,
                streams: sender,
                lifecycle: driver_lifecycle,
            }
            .run(connection, shutdown_rx)
            .await;
        });
        let abort = driver.abort_handle();
        Ok(H2ServerConnection {
            streams,
            shutdown,
            abort,
            lifecycle,
            _driver: driver,
        })
    }
}

/// One HTTP/2 server connection that accepts multiple streams.
pub struct H2ServerConnection {
    streams: mpsc::Receiver<Result<BoxStream, H2Error>>,
    shutdown: watch::Sender<bool>,
    abort: AbortHandle,
    lifecycle: Arc<Lifecycle>,
    _driver: JoinHandle<()>,
}

impl Drop for H2ServerConnection {
    fn drop(&mut self) {
        self.signal_shutdown();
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

    fn signal_shutdown(&self) {
        self.lifecycle.retire();
        self.shutdown.send_replace(true);
    }

    /// Resolves when every active stream lease has been released.
    pub async fn wait_drained(&self) {
        self.lifecycle.wait_drained().await;
    }

    /// Waits for the connection driver to finish closing.
    pub async fn wait_closed(&self) {
        self.lifecycle.wait_closed().await;
    }
}

impl ConnectionLifecycle for H2ServerConnection {
    fn retire(&self) {
        self.signal_shutdown();
    }

    fn wait_drained(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.lifecycle.wait_drained().await;
        })
    }

    fn close(&self) {
        self.signal_shutdown();
    }

    fn abort(&self) {
        self.lifecycle.retire();
        self.lifecycle.close();
        self.abort.abort();
    }

    fn is_closed(&self) -> bool {
        self.lifecycle.is_closed()
    }
}

struct DriveConfig {
    path: String,
    mode: H2Mode,
    sessions: Arc<XhttpSessionTable>,
    packets: Arc<XhttpPacketTable>,
    autos: Arc<XhttpAutoTable>,
    streams: mpsc::Sender<Result<BoxStream, H2Error>>,
    lifecycle: Arc<Lifecycle>,
}

impl DriveConfig {
    async fn run(
        self, mut connection: h2::server::Connection<BoxStream, Bytes>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut reap = tokio::time::interval(Duration::from_secs(5));
        let mut closing = false;
        loop {
            if !closing && *shutdown.borrow() {
                connection.graceful_shutdown();
                closing = true;
                continue;
            }
            if closing && self.lifecycle.active() == 0 {
                break;
            }
            let accepted = tokio::select! {
                _ = reap.tick() => {
                    self.sessions.expire();
                    self.packets.expire();
                    self.autos.expire();
                    continue;
                }
                changed = shutdown.changed(), if !closing => {
                    let _ = changed;
                    continue;
                }
                () = self.lifecycle.wait_drained(), if closing => break,
                accepted = connection.accept() => accepted,
            };
            let Some(accepted) = accepted else {
                break;
            };
            let (request, respond) = match accepted {
                Ok(value) => value,
                Err(error) => {
                    let _ = self.send(Err(H2Error::Handshake(error.to_string()))).await;
                    break;
                }
            };
            if !self.handle(request, respond).await {
                break;
            }
        }
        self.lifecycle.close();
    }

    async fn send(&self, result: Result<BoxStream, H2Error>) -> bool {
        let _ = self.streams.send(result).await;
        true
    }

    fn lease(&self) -> Option<crate::lifecycle::ActivityGuard> {
        self.lifecycle.try_acquire()
    }

    async fn handle(
        &self, request: Request<RecvStream>, mut respond: h2::server::SendResponse<Bytes>,
    ) -> bool {
        match accept_request(request, &mut respond, &self.path, &self.mode) {
            Ok(parts) => self.dispatch(parts).await,
            Err(error) => self.send(Err(error)).await,
        }
    }

    async fn dispatch(&self, mut parts: RequestParts) -> bool {
        let Some(lease) = self.lease() else {
            return true;
        };
        let session = parts.session.take();
        let packet = parts.packet.take();
        let auto_request = parts.auto.take();
        let stream = finish_stream(parts, KeepAlive::Tracked { _lease: lease });
        if let Some(request) = auto_request {
            return self.dispatch_auto(request, stream).await;
        }
        if let Some(packet) = packet {
            return self.dispatch_packet(packet, stream).await;
        }
        if let Some((session, role)) = session {
            return match self.sessions.insert(&session, role, stream) {
                Ok(Some(stream)) => self.send(Ok(stream)).await,
                Ok(None) => true,
                Err(_) => self.send(Err(H2Error::Protocol)).await,
            };
        }
        self.send(Ok(stream)).await
    }

    async fn dispatch_auto(&self, request: AutoRequest, stream: BoxStream) -> bool {
        match request {
            AutoRequest::Download(session) => match self.autos.insert_download(&session, stream) {
                Ok(Some(stream)) => self.send(Ok(stream)).await,
                Ok(None) => true,
                Err(_) => self.send(Err(H2Error::Protocol)).await,
            },
            AutoRequest::StreamUp(session) => match self.autos.insert_stream_up(&session, stream) {
                Ok(Some(stream)) => self.send(Ok(stream)).await,
                Ok(None) => true,
                Err(_) => self.send(Err(H2Error::Protocol)).await,
            },
            AutoRequest::Packet(session, sequence) => {
                let autos = Arc::clone(&self.autos);
                let streams = self.streams.clone();
                tokio::spawn(async move {
                    let budget = autos.memory_budget();
                    let (mut stream, data) = read_packet_body(stream, budget).await;
                    let (data, lease) = match data {
                        Ok(data) => data,
                        Err(()) => {
                            let _ = stream.shutdown().await;
                            let _ = streams.send(Err(H2Error::Protocol)).await;
                            return;
                        }
                    };
                    let result = autos.insert_packet_reserved(&session, sequence, data, lease);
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
                true
            }
        }
    }

    async fn dispatch_packet(&self, packet: PacketRequest, stream: BoxStream) -> bool {
        match packet {
            PacketRequest::Download(session) => {
                match self.packets.insert_download(&session, stream) {
                    Ok(Some(stream)) => self.send(Ok(stream)).await,
                    Ok(None) => true,
                    Err(_) => self.send(Err(H2Error::Protocol)).await,
                }
            }
            PacketRequest::Upload(session, sequence) => {
                let packets = Arc::clone(&self.packets);
                let streams = self.streams.clone();
                tokio::spawn(async move {
                    let budget = packets.memory_budget();
                    let (mut stream, data) = read_packet_body(stream, budget).await;
                    let result = match data {
                        Ok((data, lease)) => {
                            packets.insert_upload_reserved(&session, sequence, data, lease)
                        }
                        Err(()) => Err(xhttp::XhttpError::InvalidRequest),
                    };
                    let _ = stream.shutdown().await;
                    if result.is_err() {
                        let _ = streams.send(Err(H2Error::Protocol)).await;
                    }
                });
                true
            }
        }
    }
}

async fn read_packet_body(
    mut stream: BoxStream, budget: ByteBudget,
) -> (BoxStream, Result<(Vec<u8>, BufferLease), ()>) {
    let mut data = Vec::new();
    let mut lease = budget.try_reserve(0).expect("zero-byte lease");
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => break,
            Ok(length) => {
                if data.len() + length > xhttp::MAX_POST_BYTES {
                    return (stream, Err(()));
                }
                if !lease.try_grow(length) {
                    return (stream, Err(()));
                }
                data.extend_from_slice(&buffer[..length]);
            }
            Err(_) => return (stream, Err(())),
        }
    }
    (stream, Ok((data, lease)))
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
