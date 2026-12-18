//! VLESS inbound: TLS termination, UUID authentication, TCP and simple UoT.

use std::io;
use std::sync::Arc;

use marmo_net::{Endpoint, Network};
use marmo_proto::id::Uuid;
use marmo_proto::vless::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, REQUEST_HEADER_MAX, RequestProgress, is_mux_target,
    request_progress,
};
#[cfg(feature = "http2")]
use marmo_transport::h2::H2ServerOptions;
#[cfg(feature = "http3")]
use marmo_transport::h3::H3ServerOptions;
#[cfg(feature = "http3")]
use marmo_transport::quic::QuicConnection;
#[cfg(any(feature = "http2", feature = "http3"))]
use marmo_transport::stream::BoxFuture;
use marmo_transport::stream::{AcceptedStream, BoxStream, BufferLease, Layer};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use crate::inbound::InboundEnv;
use crate::inbound::sniff;
use crate::routing::{Action, Metadata};
use crate::runtime::Context;
use crate::runtime::wait_for_activity;
use crate::session::{BoxDatagram, DatagramError};
use crate::wire::vless::{UotReader, write_udp_frame};
use zeroize::Zeroizing;

/// Bounded queue between the frame reader and the outbound reply task.
const UDP_QUEUE: usize = 16;

struct QueuedPayload {
    payload: Vec<u8>,
    _lease: BufferLease,
}
/// Empty VLESS response header.
const RESPONSE: [u8; 2] = [0, 0];

/// Handles one accepted VLESS connection.
pub(crate) async fn handle(
    client: TcpStream, env: InboundEnv, uuid: Arc<Uuid>, layers: Arc<[Arc<dyn Layer>]>,
) {
    let prepared = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(prepare(client, &layers, &uuid)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(prepared, env).await;
}

/// Handles one stream accepted from a VLESS HTTP/2 or HTTP/3 connection.
#[cfg(any(feature = "http2", feature = "http3"))]
pub(crate) async fn handle_stream(stream: BoxStream, env: InboundEnv, uuid: Arc<Uuid>) {
    let prepared = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(prepare_stream(stream, &uuid)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(prepared, env).await;
}

/// Serves every stream on one VLESS HTTP/2 connection.
#[cfg(feature = "http2")]
pub(crate) async fn serve_h2(
    client: TcpStream, env: InboundEnv, uuid: Arc<Uuid>, layers: Arc<[Arc<dyn Layer>]>,
    options: H2ServerOptions,
) {
    let handler_env = env.clone();
    let handler: Arc<super::h2::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let uuid = Arc::clone(&uuid);
            let mut env = handler_env.clone();
            env.source = source;
            env.deadline = deadline;
            env.token = token;
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(stream, env, uuid).await;
            });
            future
        });
    let context = env.context;
    let deadline = env.deadline;
    let inbound = env.inbound;
    super::h2::serve(client, layers, options, context, deadline, handler, inbound).await;
}

/// Serves every XHTTP stream on one VLESS HTTP/3 connection.
#[cfg(feature = "http3")]
pub(crate) async fn serve_h3(
    connection: QuicConnection, env: InboundEnv, uuid: Arc<Uuid>, options: H3ServerOptions,
) {
    let handler_env = env.clone();
    let handler: Arc<super::h3::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let uuid = Arc::clone(&uuid);
            let mut env = handler_env.clone();
            env.source = source;
            env.deadline = deadline;
            env.token = token;
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(stream, env, uuid).await;
            });
            future
        });
    let source = env.source;
    let context = env.context;
    let token = env.token;
    let inbound = env.inbound;
    super::h3::serve(
        connection, options, context, source, handler, token, inbound,
    )
    .await;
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

async fn serve_prepared(prepared: Prepared, env: InboundEnv) {
    let Prepared {
        stream,
        command,
        target,
        leftover,
    } = prepared;
    match command {
        COMMAND_TCP => connect_relay(stream, env, target, leftover).await,
        COMMAND_UDP => handle_udp(stream, env, target, leftover).await,
        COMMAND_MUX if is_mux_target(&target) => handle_mux(stream, leftover, env).await,
        _ => {}
    }
}

async fn connect_relay(
    mut stream: BoxStream, env: InboundEnv, target: Endpoint, mut leftover: Vec<u8>,
) {
    let mut domain = target.domain().map(str::to_owned);
    if let (Some(policy), None) = (env.sniffing, domain.as_deref()) {
        let sniffed = tokio::select! {
            _ = env.token.cancelled() => return,
            result = env.deadline.run(sniff::sniff_stream(stream, leftover, policy)) => result,
        };
        let Ok(sniffed) = sniffed else {
            return;
        };
        stream = sniffed.stream;
        domain = sniffed.domain;
        leftover = Vec::new();
    }

    let Some(action) = route(
        &env.context,
        &env.inbound,
        env.source.clone(),
        &target,
        Network::Tcp,
        domain.as_deref(),
    )
    .await
    else {
        return;
    };
    let connected = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(env.context.connect(action, &target)) => result,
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
    env.context.relay_streams(stream, remote, &env.token).await;
}

async fn handle_udp(mut stream: BoxStream, env: InboundEnv, target: Endpoint, leftover: Vec<u8>) {
    let ipv4 = env.source.ip().is_none_or(|ip| ip.is_ipv4());
    let Some(action) = route(
        &env.context,
        &env.inbound,
        env.source.clone(),
        &target,
        Network::Udp,
        target.domain(),
    )
    .await
    else {
        return;
    };
    let outbound = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(env.context.udp_outbound(action, ipv4, &target)) => result,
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
    let (sender, receiver) = mpsc::channel::<QueuedPayload>(UDP_QUEUE);
    let mut reply = tokio::spawn(reply_loop(
        writer,
        receiver,
        outbound,
        target,
        env.token.clone(),
        Arc::clone(&activity),
    ));

    loop {
        let next = tokio::select! {
            _ = env.token.cancelled() => break,
            idle = wait_for_activity(env.context.limits.idle_timeout, &activity) => {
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
        let Some(lease) = env
            .context
            .supervisor
            .session_memory()
            .try_reserve(payload.capacity())
        else {
            continue;
        };
        match sender.try_send(QueuedPayload {
            payload,
            _lease: lease,
        }) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => continue,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
    drop(sender);
    let drain = env
        .context
        .limits
        .idle_timeout
        .unwrap_or(env.context.limits.handshake_timeout);
    if tokio::time::timeout(drain, &mut reply).await.is_err() {
        reply.abort();
        let _ = reply.await;
    }
}

async fn handle_mux(mut stream: BoxStream, leftover: Vec<u8>, env: InboundEnv) {
    if stream.write_all(&RESPONSE).await.is_err() {
        return;
    }
    super::mux::serve(stream, &leftover, env).await;
}

async fn reply_loop(
    mut writer: WriteHalf<BoxStream>, mut receiver: mpsc::Receiver<QueuedPayload>,
    mut outbound: BoxDatagram, target: Endpoint, token: CancellationToken, activity: Arc<Notify>,
) {
    let mut buffer = vec![0_u8; outbound.max_datagram_size()];
    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            message = receiver.recv() => {
                let Some(message) = message else {
                    break;
                };
                if outbound
                    .send_to(&target, &message.payload)
                    .await
                    .is_err()
                {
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

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
