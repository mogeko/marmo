//! VMess inbound: AEAD header, replay filter, TCP, UDP, and Mux.Cool.

use std::io;
use std::sync::{Arc, Mutex};

use marmo_net::{Endpoint, Network};
use marmo_proto::vmess::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, ChunkDecoder, ChunkEncoder, CmdKey, REQUEST_HEADER_MAX,
    Request, RequestProgress, encode_response, is_mux_target, request_progress, response_keys,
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
use crate::wire::vmess::{ChunkReader, ChunkStream, ChunkWriter, ReplayFilter, now_unix, random};
use zeroize::Zeroizing;

/// Bounded queue between the chunk reader and the outbound reply task.
const UDP_QUEUE: usize = 16;
/// Encrypted response header is 18 + 4 + 16 bytes.
const RESPONSE_MAX: usize = 64;

struct QueuedPayload {
    payload: Vec<u8>,
    _lease: BufferLease,
}

/// Handles one accepted VMess connection.
pub(crate) async fn handle(
    client: TcpStream, env: InboundEnv, cmd_key: Arc<CmdKey>, replay: Arc<Mutex<ReplayFilter>>,
    layers: Arc<[Arc<dyn Layer>]>,
) {
    let prepared = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(prepare(client, &layers, &cmd_key, &replay)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(prepared, env).await;
}

/// Handles one stream accepted from a VMess HTTP/2 or HTTP/3 connection.
#[cfg(any(feature = "http2", feature = "http3"))]
pub(crate) async fn handle_stream(
    stream: BoxStream, env: InboundEnv, cmd_key: Arc<CmdKey>, replay: Arc<Mutex<ReplayFilter>>,
) {
    let prepared = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(prepare_stream(stream, &cmd_key, &replay)) => result,
    };
    let Ok(Ok(prepared)) = prepared else {
        return;
    };
    serve_prepared(prepared, env).await;
}

/// Serves every stream on one VMess HTTP/2 connection.
#[cfg(feature = "http2")]
pub(crate) async fn serve_h2(
    client: TcpStream, env: InboundEnv, cmd_key: Arc<CmdKey>, replay: Arc<Mutex<ReplayFilter>>,
    layers: Arc<[Arc<dyn Layer>]>, options: H2ServerOptions,
) {
    let handler_env = env.clone();
    let handler: Arc<super::h2::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let cmd_key = Arc::clone(&cmd_key);
            let replay = Arc::clone(&replay);
            let mut env = handler_env.clone();
            env.source = source;
            env.deadline = deadline;
            env.token = token;
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(stream, env, cmd_key, replay).await;
            });
            future
        });
    let context = env.context;
    let deadline = env.deadline;
    let inbound = env.inbound;
    super::h2::serve(client, layers, options, context, deadline, handler, inbound).await;
}

/// Serves every XHTTP stream on one VMess HTTP/3 connection.
#[cfg(feature = "http3")]
pub(crate) async fn serve_h3(
    connection: QuicConnection, env: InboundEnv, cmd_key: Arc<CmdKey>,
    replay: Arc<Mutex<ReplayFilter>>, options: H3ServerOptions,
) {
    let handler_env = env.clone();
    let handler: Arc<super::h3::StreamHandler> =
        Arc::new(move |stream, source, deadline, token| {
            let cmd_key = Arc::clone(&cmd_key);
            let replay = Arc::clone(&replay);
            let mut env = handler_env.clone();
            env.source = source;
            env.deadline = deadline;
            env.token = token;
            let future: BoxFuture<'static, ()> = Box::pin(async move {
                handle_stream(stream, env, cmd_key, replay).await;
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
    request: Request,
    leftover: Vec<u8>,
}

async fn prepare(
    client: TcpStream, layers: &[Arc<dyn Layer>], cmd_key: &CmdKey, replay: &Mutex<ReplayFilter>,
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
    prepare_stream(stream.stream, cmd_key, replay).await
}

async fn prepare_stream(
    mut stream: BoxStream, cmd_key: &CmdKey, replay: &Mutex<ReplayFilter>,
) -> io::Result<Prepared> {
    let mut buffer = Zeroizing::new([0_u8; REQUEST_HEADER_MAX]);
    let mut filled = 0;
    let now = now_unix();
    loop {
        match request_progress(&buffer[..filled], cmd_key, now) {
            RequestProgress::Complete(request) => {
                let accepted = replay
                    .lock()
                    .map_err(|_| io::Error::other("VMess replay filter is poisoned"))?
                    .check_and_insert(request.auth_id, now);
                if !accepted {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "replayed VMess auth id",
                    ));
                }
                let leftover = buffer[request.consumed..filled].to_vec();
                return Ok(Prepared {
                    stream,
                    request,
                    leftover,
                });
            }
            RequestProgress::NeedMore => {}
            RequestProgress::Unauthorized => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid VMess auth id",
                ));
            }
            RequestProgress::Invalid => {
                return Err(invalid("invalid VMess request"));
            }
        }
        if filled == buffer.len() {
            return Err(invalid("VMess request header is too long"));
        }
        let read = stream.read(&mut buffer[filled..]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VMess request header is truncated",
            ));
        }
        filled += read;
    }
}

async fn serve_prepared(prepared: Prepared, env: InboundEnv) {
    let Prepared {
        stream,
        request,
        leftover,
    } = prepared;
    match request.command {
        COMMAND_TCP => connect_relay(stream, request, leftover, env).await,
        COMMAND_UDP => handle_udp(stream, request, leftover, env).await,
        COMMAND_MUX if is_mux_target(&request.target) => {
            handle_mux(stream, request, leftover, env).await;
        }
        _ => {}
    }
}

async fn connect_relay(
    mut stream: BoxStream, request: Request, mut leftover: Vec<u8>, env: InboundEnv,
) {
    let mut domain = request.target.domain().map(str::to_owned);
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
        &request.target,
        Network::Tcp,
        domain.as_deref(),
    )
    .await
    else {
        return;
    };
    let connected = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(env.context.connect(action, &request.target)) => result,
    };
    let Ok(Ok(connected)) = connected else {
        return;
    };
    let mut response = [0_u8; RESPONSE_MAX];
    let Ok(length) = encode_response(&request, &mut response) else {
        return;
    };
    if stream.write_all(&response[..length]).await.is_err() {
        return;
    }
    let Ok(padding) = random::<64>() else {
        return;
    };
    let client: BoxStream = Box::new(ChunkStream::server(stream, &request, padding, &leftover));
    env.context
        .relay_streams(client, connected.stream, &env.token)
        .await;
}

async fn handle_udp(mut stream: BoxStream, request: Request, leftover: Vec<u8>, env: InboundEnv) {
    let ipv4 = env.source.ip().is_none_or(|ip| ip.is_ipv4());
    let Some(action) = route(
        &env.context,
        &env.inbound,
        env.source.clone(),
        &request.target,
        Network::Udp,
        request.target.domain(),
    )
    .await
    else {
        return;
    };
    let outbound = tokio::select! {
        _ = env.token.cancelled() => return,
        result = env.deadline.run(env.context.udp_outbound(action, ipv4, &request.target)) => result,
    };
    let Ok(Ok(Some(outbound))) = outbound else {
        return;
    };
    let mut response = [0_u8; RESPONSE_MAX];
    let Ok(length) = encode_response(&request, &mut response) else {
        return;
    };
    if stream.write_all(&response[..length]).await.is_err() {
        return;
    }
    let Ok(padding) = random::<64>() else {
        return;
    };
    let decoder = ChunkDecoder::new(
        request.security,
        &request.body_key,
        &request.body_iv,
        request.option,
    );
    let (response_key, response_iv) = response_keys(&request.body_key, &request.body_iv);
    let encoder = ChunkEncoder::new(
        request.security,
        &response_key,
        &response_iv,
        request.option,
        padding,
    );
    let (reader, writer) = tokio::io::split(stream);
    let mut chunks = ChunkReader::new(reader, decoder, &leftover);
    let frames = ChunkWriter::new(writer, encoder);
    let target = request.target.clone();
    let activity = Arc::new(Notify::new());
    let (sender, receiver) = mpsc::channel::<QueuedPayload>(UDP_QUEUE);
    let mut reply = tokio::spawn(reply_loop(
        frames,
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
            result = chunks.next() => result,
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

async fn handle_mux(mut stream: BoxStream, request: Request, leftover: Vec<u8>, env: InboundEnv) {
    let mut response = [0_u8; RESPONSE_MAX];
    let Ok(length) = encode_response(&request, &mut response) else {
        return;
    };
    if stream.write_all(&response[..length]).await.is_err() {
        return;
    }
    let Ok(padding) = random::<64>() else {
        return;
    };
    let client: BoxStream = Box::new(ChunkStream::server(stream, &request, padding, &leftover));
    super::mux::serve(client, &[], env).await;
}

async fn reply_loop(
    mut frames: ChunkWriter<WriteHalf<BoxStream>>, mut receiver: mpsc::Receiver<QueuedPayload>,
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
                if frames.write(&buffer[..length]).await.is_err() {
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
