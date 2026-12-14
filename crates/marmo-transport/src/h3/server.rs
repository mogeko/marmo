//! Minimal HTTP/3 request adapter used by Hysteria2 authentication.
//!
//! Hysteria2 authenticates with one HTTP/3 request on the same QUIC connection
//! that later carries proxy streams and datagrams. This module only owns that
//! request; the caller keeps the underlying `quinn::Connection`.

use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3_quinn::Connection as H3Connection;
use http::{Response, StatusCode};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::error::H3Error;
use super::options::{H3_STREAMS, H3ServerOptions};
use super::stream::{reject_h3, server_stream};
use crate::stream::BoxStream;

use crate::quic::QuicConnection;
use crate::xhttp::{
    self, XhttpAutoTable, XhttpMode, XhttpPacketTable, XhttpRequestKind, XhttpSessionRole,
    XhttpSessionTable,
};

/// Buffer for each direction of an H3 stream.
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
        let (sender, streams) = mpsc::channel(H3_STREAMS);
        let driver = tokio::spawn(
            DriveConfig {
                options,
                sessions,
                packets,
                autos,
                sender,
            }
            .run(server),
        );
        Ok(H3ServerConnection {
            streams,
            driver,
            _connection: connection,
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
}

impl DriveConfig {
    async fn run(self, mut server: h3::server::Connection<H3Connection, Bytes>) {
        let mut reap = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            let resolver = match tokio::select! {
                _ = reap.tick() => {
                    self.sessions.expire();
                    self.packets.expire();
                    self.autos.expire();
                    continue;
                }
                accepted = server.accept() => accepted,
            } {
                Ok(Some(resolver)) => resolver,
                Ok(None) => break,
                Err(error) => {
                    let _ = self.send(Err(H3Error::Request(error.to_string()))).await;
                    break;
                }
            };
            let (request, stream) = match resolver.resolve_request().await {
                Ok(value) => value,
                Err(error) => {
                    let _ = self.send(Err(H3Error::Request(error.to_string()))).await;
                    break;
                }
            };
            if !self.handle(request, stream).await {
                break;
            }
        }
    }

    async fn send(&self, result: Result<BoxStream, H3Error>) -> bool {
        self.sender.send(result).await.is_ok()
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
            let (send, recv) = stream.split();
            let stream = server_stream(send, recv);
            return match self.sessions.insert(&session, role, stream) {
                Ok(Some(stream)) => self.send(Ok(stream)).await,
                Ok(None) => true,
                Err(_) => self.send(Err(H3Error::Protocol)).await,
            };
        }
        let (send, recv) = stream.split();
        self.send(Ok(server_stream(send, recv))).await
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
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv);
                self.send_insert(self.autos.insert_download(&session, stream))
                    .await
            }
            AutoRequest::StreamUp(session) => {
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv);
                self.send_insert(self.autos.insert_stream_up(&session, stream))
                    .await
            }
            AutoRequest::Packet(session, sequence) => {
                let data = match read_post(&mut stream).await {
                    Ok(data) => data,
                    Err(()) => {
                        let _ = stream.finish().await;
                        return self.send(Err(H3Error::Protocol)).await;
                    }
                };
                let result = self.autos.insert_packet(&session, sequence, data);
                let _ = stream.finish().await;
                self.send_insert(result).await
            }
        }
    }

    async fn dispatch_packet(&self, packet: PacketRequest, mut stream: RequestStream) -> bool {
        match packet {
            PacketRequest::Download(session) => {
                let (send, recv) = stream.split();
                let stream = server_stream(send, recv);
                self.send_insert(self.packets.insert_download(&session, stream))
                    .await
            }
            PacketRequest::Upload(session, sequence) => {
                let result = match read_post(&mut stream).await {
                    Ok(data) => self.packets.insert_upload(&session, sequence, data),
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

async fn read_post(stream: &mut RequestStream) -> Result<Vec<u8>, ()> {
    let mut data = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                if data.len() + bytes.len() > xhttp::MAX_POST_BYTES {
                    return Err(());
                }
                data.extend_from_slice(&bytes);
            }
            Ok(None) => return Ok(data),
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
