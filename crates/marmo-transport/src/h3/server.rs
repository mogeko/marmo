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

enum PacketRequest {
    Download(String),
    Upload(String, u64),
}

enum AutoRequest {
    Download(String),
    StreamUp(String),
    Packet(String, u64),
}
