//! VLESS inbound: TLS termination, UUID authentication, TCP and simple UoT.

use std::io;
use std::sync::Arc;

use marmo_net::{Endpoint, Network};
use marmo_proto::id::Uuid;
use marmo_proto::vless::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, REQUEST_HEADER_MAX, RequestProgress, is_mux_target,
    request_progress,
};
use marmo_transport::h2::H2ServerOptions;
use marmo_transport::h3::H3ServerOptions;
use marmo_transport::quic::QuicConnection;
use marmo_transport::stream::{AcceptedStream, BoxFuture, BoxStream, Layer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::inbound::sniff::{self, Policy};
use crate::routing::{Action, Metadata};
use crate::runtime::Context;
use crate::runtime::{Deadline, wait_for_activity};
use crate::session::{BoxDatagram, DatagramError};
use crate::wire::vless::{UotReader, write_udp_frame};
use zeroize::Zeroizing;

/// Bounded queue between the frame reader and the outbound reply task.
const UDP_QUEUE: usize = 16;
/// Empty VLESS response header.
const RESPONSE: [u8; 2] = [0, 0];

/// Handles one accepted VLESS connection.
pub(crate) async fn handle(
    client: TcpStream, context: Arc<Context>, inbound: Arc<str>, uuid: Arc<Uuid>,
    layers: Arc<[Arc<dyn Layer>]>, sniffing: Option<Policy>, deadline: Deadline,
) {
    let token = context.supervisor.token();
    let Some(source) = client.peer_addr().ok().map(Endpoint::from) else {
        return;
    };
    let prepared = tokio::select! {
        _ = token.cancelled() => return,
        result = deadline.run(prepare(client, &layers, &uuid)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(
        prepared, source, context, inbound, sniffing, deadline, token,
    )
    .await;
}

/// Handles one stream accepted from a VLESS HTTP/2 connection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_stream(
    stream: BoxStream, source: Endpoint, context: Arc<Context>, inbound: Arc<str>, uuid: Arc<Uuid>,
    sniffing: Option<Policy>, deadline: Deadline, token: CancellationToken,
) {
    let prepared = tokio::select! {
        _ = token.cancelled() => return,
        result = deadline.run(prepare_stream(stream, &uuid)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(
        prepared, source, context, inbound, sniffing, deadline, token,
    )
    .await;
}

/// Serves every stream on one VLESS HTTP/2 connection.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h2(
    client: TcpStream, context: Arc<Context>, inbound: Arc<str>, uuid: Arc<Uuid>,
    layers: Arc<[Arc<dyn Layer>]>, options: H2ServerOptions, sniffing: Option<Policy>,
    deadline: Deadline,
) {
    let handler_context = Arc::clone(&context);
    let handler: Arc<super::h2::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let context = Arc::clone(&handler_context);
            let inbound = Arc::clone(&inbound);
            let uuid = Arc::clone(&uuid);
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(
                    stream, source, context, inbound, uuid, sniffing, deadline, token,
                )
                .await;
            });
            future
        });
    super::h2::serve(client, layers, options, context, deadline, handler).await;
}

/// Serves every XHTTP stream on one VLESS HTTP/3 connection.
pub(crate) async fn serve_h3(
    connection: QuicConnection, context: Arc<Context>, inbound: Arc<str>, uuid: Arc<Uuid>,
    options: H3ServerOptions, sniffing: Option<Policy>, token: CancellationToken,
) {
    let source = Endpoint::from(connection.remote_address());
    let handler_context = Arc::clone(&context);
    let handler: Arc<super::h3::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let context = Arc::clone(&handler_context);
            let inbound = Arc::clone(&inbound);
            let uuid = Arc::clone(&uuid);
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(
                    stream, source, context, inbound, uuid, sniffing, deadline, token,
                )
                .await;
            });
            future
        });
    super::h3::serve(connection, options, context, source, handler, token).await;
}

struct Prepared {
    stream: BoxStream,
    command: u8,
    target: Endpoint,
    leftover: Vec<u8>,
}

async fn prepare(
    client: TcpStream, layers: &[Arc<dyn Layer>], uuid: &Uuid,
) -> io::Result<Prepared> {
    let mut stream = AcceptedStream {
        stream: Box::new(client),
        alpn: None,
    };
    for layer in layers {
        stream = layer
            .accept_stream(stream)
            .await
            .map_err(io::Error::other)?;
    }
    prepare_stream(stream.stream, uuid).await
}

async fn prepare_stream(mut stream: BoxStream, uuid: &Uuid) -> io::Result<Prepared> {
    let mut buffer = Zeroizing::new([0_u8; REQUEST_HEADER_MAX]);
    let mut filled = 0;
    loop {
        match request_progress(&buffer[..filled]) {
            RequestProgress::Complete(request) => {
                if !uuid.matches(request.uuid.as_bytes()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "invalid VLESS UUID",
                    ));
                }
                return Ok(Prepared {
                    stream,
                    command: request.command,
                    target: request.target,
                    leftover: buffer[request.consumed..filled].to_vec(),
                });
            }
            RequestProgress::Invalid => {
                return Err(invalid("invalid VLESS request"));
            }
            RequestProgress::NeedMore => {}
        }
        if filled == buffer.len() {
            return Err(invalid("VLESS request header is too long"));
        }
        let read = stream.read(&mut buffer[filled..]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VLESS request header is truncated",
            ));
        }
        filled += read;
    }
}

async fn serve_prepared(
    prepared: Prepared, source: Endpoint, context: Arc<Context>, inbound: Arc<str>,
    sniffing: Option<Policy>, deadline: Deadline, token: CancellationToken,
) {
    let Prepared {
        stream,
        command,
        target,
        leftover,
    } = prepared;
    match command {
        COMMAND_TCP => {
            connect_relay(
                stream, &context, &inbound, source, target, leftover, token, deadline, sniffing,
            )
            .await;
        }
        COMMAND_UDP => {
            handle_udp(
                stream, context, inbound, source, target, leftover, token, deadline,
            )
            .await;
        }
        COMMAND_MUX => {
            if !is_mux_target(&target) {
                return;
            }
            handle_mux(stream, leftover, context, inbound, source, token).await;
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_relay(
    mut stream: BoxStream, context: &Context, inbound: &str, source: Endpoint, target: Endpoint,
    mut leftover: Vec<u8>, token: CancellationToken, deadline: Deadline, sniffing: Option<Policy>,
) {
    let mut domain = target.domain().map(str::to_owned);
    if let (Some(policy), None) = (sniffing, domain.as_deref()) {
        let sniffed = tokio::select! {
            _ = token.cancelled() => return,
            result = deadline.run(sniff::sniff_stream(stream, leftover, policy)) => result,
        };
        let Ok(sniffed) = sniffed else {
            return;
        };
        stream = sniffed.stream;
        domain = sniffed.domain;
        leftover = Vec::new();
    }

    let Some(action) = route(
        context,
        inbound,
        source,
        &target,
        Network::Tcp,
        domain.as_deref(),
    )
    .await
    else {
        return;
    };
    let connected = tokio::select! {
        _ = token.cancelled() => return,
        result = deadline.run(context.connect(action, &target)) => result,
    };
    let Ok(Ok(connected)) = connected else {
        return;
    };
    let mut remote = connected.stream;
    if stream.write_all(&RESPONSE).await.is_err() {
        return;
    }
    if !leftover.is_empty() && remote.write_all(&leftover).await.is_err() {
        return;
    }
    relay_streams(stream, remote, context, token).await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp(
    mut stream: BoxStream, context: Arc<Context>, inbound: Arc<str>, source: Endpoint,
    target: Endpoint, leftover: Vec<u8>, token: CancellationToken, deadline: Deadline,
) {
    let ipv4 = source.ip().is_none_or(|ip| ip.is_ipv4());
    let Some(action) = route(
        &context,
        &inbound,
        source,
        &target,
        Network::Udp,
        target.domain(),
    )
    .await
    else {
        return;
    };
    let outbound = tokio::select! {
        _ = token.cancelled() => return,
        result = deadline.run(context.udp_outbound(action, ipv4, &target)) => result,
    };
    let Ok(Ok(Some(outbound))) = outbound else {
        return;
    };
    if stream.write_all(&RESPONSE).await.is_err() {
        return;
    }

    let (mut reader, writer) = tokio::io::split(stream);
    let Ok(mut frames) = UotReader::new(&leftover) else {
        return;
    };
    let activity = Arc::new(Notify::new());
    let (sender, receiver) = mpsc::channel(UDP_QUEUE);
    let mut reply = tokio::spawn(reply_loop(
        writer,
        receiver,
        outbound,
        target,
        token.clone(),
        Arc::clone(&activity),
    ));

    loop {
        let next = tokio::select! {
            _ = token.cancelled() => break,
            idle = wait_for_activity(context.limits.idle_timeout, &activity) => {
                if idle {
                    break;
                }
                continue;
            }
            result = frames.next(&mut reader) => result,
        };
        let Ok(Some(payload)) = next else {
            break;
        };
        if payload.is_empty() {
            continue;
        }
        // A slow client must not block this loop while the bounded reply
        // queue is full; dropping one datagram is preferable to pinning the
        // connection permit indefinitely.
        match sender.try_send(payload) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => continue,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
    drop(sender);
    let drain = context
        .limits
        .idle_timeout
        .unwrap_or(context.limits.handshake_timeout);
    if tokio::time::timeout(drain, &mut reply).await.is_err() {
        reply.abort();
        let _ = reply.await;
    }
}

async fn handle_mux(
    mut stream: BoxStream, leftover: Vec<u8>, context: Arc<Context>, inbound: Arc<str>,
    source: Endpoint, token: CancellationToken,
) {
    if stream.write_all(&RESPONSE).await.is_err() {
        return;
    }
    super::mux::serve(stream, &leftover, context, inbound, source, token).await;
}

async fn reply_loop(
    mut writer: WriteHalf<BoxStream>, mut receiver: mpsc::Receiver<Vec<u8>>,
    mut outbound: BoxDatagram, target: Endpoint, token: CancellationToken, activity: Arc<Notify>,
) {
    let mut buffer = vec![0_u8; outbound.max_datagram_size()];
    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            message = receiver.recv() => {
                let Some(payload) = message else {
                    break;
                };
                if outbound.send_to(&target, &payload).await.is_err() {
                    break;
                }
            }
            received = outbound.recv_from(&mut buffer) => {
                let (length, _source) = match received {
                    Ok(reply) => reply,
                    Err(DatagramError::NoReply) => continue,
                    Err(DatagramError::Io(_)) => break,
                };
                activity.notify_one();
                if write_udp_frame(&mut writer, &buffer[..length])
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn route(
    context: &Context, inbound: &str, source: Endpoint, target: &Endpoint, network: Network,
    domain: Option<&str>,
) -> Option<Action> {
    let metadata = Metadata {
        network,
        source,
        destination: target.clone(),
        domain,
        inbound: Some(inbound),
        process: None,
    };
    Some(context.route(metadata).await)
}

async fn relay_streams(
    client: BoxStream, remote: BoxStream, context: &Context, token: CancellationToken,
) {
    context.relay_streams(client, remote, &token).await;
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
