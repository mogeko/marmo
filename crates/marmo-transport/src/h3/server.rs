//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::any::Any;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3_quinn::Connection as H3Connection;
use http::{Response, StatusCode};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};

use super::error::H3Error;
use super::options::{H3_STREAMS, H3ServerOptions};
use super::stream::{reject_h3, server_stream};
use crate::lifecycle::{ActivityGuard, Lifecycle};
use crate::stream::{BoxFuture, BoxStream, BufferLease, ByteBudget, ConnectionLifecycle};

use crate::quic::QuicConnection;
use crate::xhttp::{
    self, XhttpAutoTable, XhttpMode, XhttpPacketTable, XhttpRequestKind, XhttpSessionRole,
    XhttpSessionTable,
};

/// Buffer for each direction of an H3 stream.
/// One H3 server connection that accepts XHTTP request streams.
pub struct H3ServerConnection {
    streams: mpsc::Receiver<Result<BoxStream, H3Error>>,
    shutdown: watch::Sender<bool>,
    abort: AbortHandle,
    lifecycle: Arc<Lifecycle>,
    _driver: JoinHandle<()>,
}

impl Drop for H3ServerConnection {
    fn drop(&mut self) {
        self.signal_shutdown();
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

    fn signal_shutdown(&self) {
        self.lifecycle.retire();
        self.shutdown.send_replace(true);
    }

    /// Waits for the connection driver to finish closing.
    pub async fn wait_closed(&self) {
        self.lifecycle.wait_closed().await;
    }
}

impl ConnectionLifecycle for H3ServerConnection {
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
        let server: h3::server::Connection<_, Bytes> =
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
        let lifecycle = Lifecycle::new();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (sender, streams) = mpsc::channel(H3_STREAMS);
        let driver = tokio::spawn(
            DriveConfig {
                options,
                sessions,
                packets,
                autos,
                sender,
                lifecycle: Arc::clone(&lifecycle),
                connection: Arc::new(connection),
            }
            .run(server, shutdown_rx),
        );
        let abort = driver.abort_handle();
        Ok(H3ServerConnection {
            streams,
            shutdown,
            abort,
            lifecycle,
            _driver: driver,
        })
    }
}

type RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct ClassifiedRequests {
    packet: Option<PacketRequest>,
    auto: Option<AutoRequest>,
    session: Option<(String, XhttpSessionRole)>,
}

struct DriveConfig {
    options: H3ServerOptions,
    sessions: Arc<XhttpSessionTable>,
    packets: Arc<XhttpPacketTable>,
    autos: Arc<XhttpAutoTable>,
    sender: mpsc::Sender<Result<BoxStream, H3Error>>,
    lifecycle: Arc<Lifecycle>,
    connection: Arc<QuicConnection>,
}

impl DriveConfig {
    async fn run(
        self, mut server: h3::server::Connection<H3Connection, Bytes>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut reap = tokio::time::interval(std::time::Duration::from_secs(5));
        let mut closing = false;
        loop {
            if !closing && *shutdown.borrow() {
                let _ = server.shutdown(0).await;
                closing = true;
                continue;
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
                accepted = server.accept() => accepted,
            };
            let resolver = match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) => {
                    self.connection.wait_closed().await;
                    break;
                }
                Err(error) if closing => {
                    let _ = error;
                    break;
                }
                Err(error) => {
                    let _ = self.send(Err(H3Error::Request(error.to_string()))).await;
                    break;
                }
            };
            let (request, stream) = match resolver.resolve_request().await {
                Ok(value) => value,
                Err(error) => {
                    if closing {
                        break;
                    }
                    let _ = self.send(Err(H3Error::Request(error.to_string()))).await;
                    break;
                }
            };
            if !self.handle(request, stream).await {
                break;
            }
        }
        self.lifecycle.close();
    }

    fn lease(&self) -> Option<ActivityGuard> {
        let keepalive: Arc<dyn Any + Send + Sync> =
            Arc::clone(&self.connection) as Arc<dyn Any + Send + Sync>;
        self.lifecycle.try_acquire_keeping(keepalive)
    }

    async fn send(&self, result: Result<BoxStream, H3Error>) -> bool {
        let _ = self.sender.send(result).await;
        true
    }

    async fn handle(&self, request: http::Request<()>, mut stream: RequestStream) -> bool {
        let ClassifiedRequests {
            packet,
            auto,
            session,
        } = match self.classify(&request) {
            Some(parts) => parts,
            None => {
                reject_h3(&mut stream).await;
                return self.send(Err(H3Error::Protocol)).await;
            }
        };
        let padding = match xhttp::padding() {
            Ok(padding) => padding,
            Err(error) => return self.send(Err(error.into())).await,
        };
        let headers = match xhttp::response_headers(&padding) {
            Ok(headers) => headers,
            Err(error) => return self.send(Err(error.into())).await,
        };
        let mut response = Response::builder().status(StatusCode::OK);
        for (name, value) in &headers {
            response = response.header(name.clone(), value.clone());
        }
        let response = match response.body(()) {
            Ok(response) => response,
            Err(error) => return self.send(Err(H3Error::Request(error.to_string()))).await,
        };
        if stream.send_response(response).await.is_err() {
            return false;
        }
        if let Some(auto) = auto {
            return self.dispatch_auto(auto, stream).await;
        }
        if let Some(packet) = packet {
            return self.dispatch_packet(packet, stream).await;
        }
        if let Some((session, role)) = session {
            let Some(lease) = self.lease() else {
                return true;
            };
            let (send, recv) = stream.split();
            let stream = server_stream(send, recv, lease);
            return match self.sessions.insert(&session, role, stream) {
                Ok(Some(stream)) => self.send(Ok(stream)).await,
                Ok(None) => true,
                Err(_) => self.send(Err(H3Error::Protocol)).await,
            };
        }
        let Some(lease) = self.lease() else {
            return true;
        };
        let (send, recv) = stream.split();
        self.send(Ok(server_stream(send, recv, lease))).await
    }

    fn classify(&self, request: &http::Request<()>) -> Option<ClassifiedRequests> {
        let mode = self.options.xhttp.mode();
        let kind = xhttp::classify_request(request, &self.options.xhttp).ok()?;
        let mut packet = None;
        let mut auto = None;
        let mut session = None;
        match kind {
            XhttpRequestKind::StreamOne if mode.accepts_stream_one() => {}
            XhttpRequestKind::StreamUpUpload { session: id } if mode.accepts_stream_up() => {
                if mode == XhttpMode::Auto {
                    auto = Some(AutoRequest::StreamUp(id));
                } else {
                    session = Some((id, XhttpSessionRole::Upload));
                }
            }
            XhttpRequestKind::Download { session: id } if mode.accepts_download() => match mode {
                XhttpMode::Auto => auto = Some(AutoRequest::Download(id)),
                XhttpMode::PacketUp => packet = Some(PacketRequest::Download(id)),
                _ => session = Some((id, XhttpSessionRole::Download)),
            },
            XhttpRequestKind::PacketUpload {
                session: id,
                sequence,
            } if mode.accepts_packet_up() => {
                if mode == XhttpMode::Auto {
                    auto = Some(AutoRequest::Packet(id, sequence));
                } else {
                    packet = Some(PacketRequest::Upload(id, sequence));
                }
            }
            _ => return None,
        }
        Some(ClassifiedRequests {
            packet,
            auto,
            session,
        })
    }

    async fn dispatch_auto(&self, request: AutoRequest, mut stream: RequestStream) -> bool {
        match request {
            AutoRequest::Download(session) => {
                let Some(lease) = self.lease() else {
                    return true;
                };
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv, lease);
                self.send_insert(self.autos.insert_download(&session, stream))
                    .await
            }
            AutoRequest::StreamUp(session) => {
                let Some(lease) = self.lease() else {
                    return true;
                };
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv, lease);
                self.send_insert(self.autos.insert_stream_up(&session, stream))
                    .await
            }
            AutoRequest::Packet(session, sequence) => {
                let Some(_lease) = self.lease() else {
                    return true;
                };
                let budget = self.autos.memory_budget();
                let (data, lease) = match read_post(&mut stream, &budget).await {
                    Ok(data) => data,
                    Err(()) => {
                        let _ = stream.finish().await;
                        return self.send(Err(H3Error::Protocol)).await;
                    }
                };
                let result = self
                    .autos
                    .insert_packet_reserved(&session, sequence, data, lease);
                let _ = stream.finish().await;
                self.send_insert(result).await
            }
        }
    }

    async fn dispatch_packet(&self, packet: PacketRequest, mut stream: RequestStream) -> bool {
        match packet {
            PacketRequest::Download(session) => {
                let Some(lease) = self.lease() else {
                    return true;
                };
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv, lease);
                self.send_insert(self.packets.insert_download(&session, stream))
                    .await
            }
            PacketRequest::Upload(session, sequence) => {
                let Some(_lease) = self.lease() else {
                    return true;
                };
                let budget = self.packets.memory_budget();
                let result = match read_post(&mut stream, &budget).await {
                    Ok((data, lease)) => self
                        .packets
                        .insert_upload_reserved(&session, sequence, data, lease),
                    Err(()) => Err(xhttp::XhttpError::InvalidRequest),
                };
                let _ = stream.finish().await;
                match result {
                    Ok(()) => true,
                    Err(_) => self.send(Err(H3Error::Protocol)).await,
                }
            }
        }
    }

    async fn send_insert<T>(&self, result: Result<Option<T>, xhttp::XhttpError>) -> bool
    where
        T: Into<BoxStream>,
    {
        match result {
            Ok(Some(stream)) => self.send(Ok(stream.into())).await,
            Ok(None) => true,
            Err(_) => self.send(Err(H3Error::Protocol)).await,
        }
    }
}

async fn read_post(
    stream: &mut RequestStream, budget: &ByteBudget,
) -> Result<(Vec<u8>, BufferLease), ()> {
    let mut data = Vec::new();
    let mut lease = budget.try_reserve(0).ok_or(())?;
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                if data.len() + bytes.len() > xhttp::MAX_POST_BYTES {
                    return Err(());
                }
                if !lease.try_grow(bytes.len()) {
                    return Err(());
                }
                data.extend_from_slice(&bytes);
            }
            Ok(None) => return Ok((data, lease)),
            Err(_) => return Err(()),
        }
    }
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
