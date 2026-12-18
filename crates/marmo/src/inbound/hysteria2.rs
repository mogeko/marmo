//! Hysteria2 inbound: HTTP/3 authentication, TCP streams, and UDP datagrams.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use marmo_net::{Endpoint, Network};
use marmo_proto::hysteria2::auth_matches;
use marmo_proto::hysteria2::{
    MAX_FRAGMENTS, MAX_UDP_PAYLOAD, TCP_STATUS_ERROR, TCP_STATUS_OK, UdpMessage,
    decode_udp_message, encode_tcp_response, encode_udp_message,
};
use marmo_transport::h3::{self, H3Reply, H3Response};
use marmo_transport::quic::{QuicConnection, QuicStream};
use marmo_transport::stream::{BufferLease, ByteBudget};
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::Masquerade;
use crate::config::{Hysteria2Auth, SecretString};
use crate::inbound::InboundEnv;
use crate::instance::MasqueradeMode;
use crate::metrics::{Carrier, CloseOutcome, MetricEvent, ProtocolKind, RejectReason, SessionKind};
use crate::observability::log_debug;
use crate::routing::{Action, Metadata};
use crate::runtime::Deadline;
use crate::runtime::DirectDatagram;
use crate::session::{BoxDatagram, DatagramError};
use crate::wire::hysteria2::read_tcp_request;

const MAX_ASSOCIATIONS: usize = 128;
const ASSOCIATION_QUEUE: usize = 16;
const MAX_INCOMPLETE: usize = 64;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

fn client_rate(request: &http::Request<()>) -> Option<u64> {
    request
        .headers()
        .get("hysteria-cc-rx")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|rate| *rate > 0)
}

/// Hysteria2 inbound authentication state.
pub(crate) enum Hysteria2AuthState {
    Password(SecretString),
    Users(HashMap<String, SecretString>),
}

impl Hysteria2AuthState {
    pub(crate) fn new(auth: &Hysteria2Auth) -> Self {
        match auth {
            Hysteria2Auth::Password(password) => Self::Password(password.clone()),
            Hysteria2Auth::Users(users) => {
                let mut table = HashMap::with_capacity(users.len());
                for user in users {
                    table.insert(user.id.to_ascii_lowercase(), user.password.clone());
                }
                Self::Users(table)
            }
        }
    }

    pub(crate) fn authenticate(&self, auth: &str) -> bool {
        match self {
            Self::Password(password) => auth_matches(password.expose(), auth),
            Self::Users(users) => {
                let Some((id, password)) = auth.split_once(':') else {
                    return false;
                };
                if id.is_empty() {
                    return false;
                }
                let Some(expected) = users.get(&id.to_ascii_lowercase()) else {
                    return false;
                };
                auth_matches(expected.expose(), password)
            }
        }
    }
}

/// Serves one authenticated Hysteria2 QUIC connection.
pub(crate) async fn serve_connection(
    connection: QuicConnection, env: InboundEnv, auth: Arc<Hysteria2AuthState>, udp: bool,
    masquerade: MasqueradeMode, brutal_rate: Arc<AtomicU64>,
) {
    let context = Arc::clone(&env.context);
    let inbound = Arc::clone(&env.inbound);
    let token = env.token.clone();
    let authenticated = Arc::new(AtomicBool::new(false));
    let h3_limits = masquerade.h3_limits(context.limits.handshake_timeout);
    let peer = connection.remote_address();
    let auth = {
        let authenticated = Arc::clone(&authenticated);
        let auth = Arc::clone(&auth);
        let masquerade = masquerade.clone();
        let rate_connection = connection.clone();
        let brutal_rate = Arc::clone(&brutal_rate);
        move |request: http::Request<()>| {
            let authenticated = Arc::clone(&authenticated);
            let auth = Arc::clone(&auth);
            let masquerade = masquerade.clone();
            let rate_connection = rate_connection.clone();
            let brutal_rate = Arc::clone(&brutal_rate);
            async move {
                let success = request.uri().path() == "/auth"
                    && request
                        .headers()
                        .get("hysteria-auth")
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| auth.authenticate(value));
                if success {
                    authenticated.store(true, Ordering::Release);
                    if let Some(rate) = client_rate(&request) {
                        brutal_rate.store(rate, Ordering::Relaxed);
                        rate_connection.set_bandwidth(rate);
                    }
                    return H3Reply::empty(
                        http::Response::builder()
                            .status(StatusCode::from_u16(233).expect("233"))
                            .header("hysteria-udp", if udp { "true" } else { "false" })
                            .header("hysteria-cc-rx", "0")
                            .body(())
                            .expect("response"),
                    );
                }
                match masquerade {
                    MasqueradeMode::Provider(runtime) => runtime.respond(&request, peer).await,
                    MasqueradeMode::Static(configured) => masquerade_reply(Some(&configured)),
                    MasqueradeMode::None => masquerade_reply(None),
                }
            }
        }
    };
    let guard = match h3::serve_with(connection.clone(), auth, h3_limits).await {
        Ok(guard) => guard,
        Err(_) => {
            context.metrics.record(MetricEvent::HandshakeTimeout {
                inbound: Some(&inbound),
                network: Some(Network::Udp),
                protocol: Some(ProtocolKind::Hysteria2),
            });
            connection.close(0, b"HTTP/3 authentication failed");
            return;
        }
    };
    if !authenticated.load(Ordering::Acquire) {
        // Keep the HTTP/3 state long enough for the masquerade response to
        // reach the peer; dropping the guard closes the QUIC connection.
        let _ = timeout(Duration::from_secs(2), connection.wait_closed()).await;
        drop(guard);
        return;
    }

    let source = Endpoint::from(connection.remote_address());
    let state = Arc::new(ConnectionState::default());
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            stream = connection.accept_bi() => {
                let Ok(stream) = stream else { break };
                let Some(permit) = context.supervisor.try_acquire_session() else {
                    context.metrics.record(MetricEvent::SessionRejected {
                        inbound: Some(&inbound),
                        outbound: None,
                        protocol: Some(ProtocolKind::Hysteria2),
                        carrier: Carrier::Quic,
                        kind: SessionKind::Stream,
                        reason: RejectReason::SessionBudget,
                    });
                    log_debug!(
                        target: "marmo::session",
                        inbound = %inbound,
                        carrier = "quic",
                        kind = "stream",
                        outcome = "rejected",
                        reason = "session_budget",
                    );
                    continue;
                };
                context.metrics.record(MetricEvent::SessionAccepted {
                    inbound: Some(&inbound),
                    outbound: None,
                    protocol: Some(ProtocolKind::Hysteria2),
                    carrier: Carrier::Quic,
                    kind: SessionKind::Stream,
                });
                log_debug!(
                    target: "marmo::session",
                    inbound = %inbound,
                    carrier = "quic",
                    kind = "stream",
                    outcome = "accepted",
                );
                let guard = Hysteria2StreamGuard::new(Arc::clone(&context.metrics), Arc::clone(&inbound));
                let mut task_env = env.clone();
                task_env.source = source.clone();
                task_env.token = token.child_token();
                task_env.deadline = Deadline::after(
                    context.limits.handshake_timeout,
                    Arc::clone(&context.metrics),
                );
                let _ = tasks.spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    handle_tcp(stream, task_env).await;
                });
            }
            datagram = connection.read_datagram() => {
                let Ok(datagram) = datagram else { break };
                if !udp {
                    continue;
                }
                state.handle_datagram(&connection, &env, datagram).await;
            }
        }
    }

    token.cancel();
    let grace = context.limits.shutdown_grace;
    let drain = async { while tasks.join_next().await.is_some() {} };
    if timeout(grace, drain).await.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    connection.close(0, b"connection closed");
    let _ = timeout(Duration::from_secs(1), connection.wait_closed()).await;
    drop(guard);
}

fn masquerade_reply(masquerade: Option<&Masquerade>) -> H3Reply {
    let Some(masquerade) = masquerade else {
        let response = http::Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(())
            .expect("response");
        return H3Reply::empty(response);
    };
    let status = StatusCode::from_u16(masquerade.status_code).unwrap_or(StatusCode::OK);
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &masquerade.headers {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let response: H3Response = builder.body(()).unwrap_or_else(|_| {
        http::Response::builder()
            .status(StatusCode::OK)
            .body(())
            .expect("response")
    });
    H3Reply::from_bytes(response, masquerade.content.as_bytes().to_vec())
}

async fn handle_tcp(mut stream: QuicStream, env: InboundEnv) {
    let target = match env.deadline.run(read_tcp_request(&mut stream)).await {
        Ok(Ok(target)) => target,
        Ok(Err(_)) | Err(_) => return,
    };
    let metadata = Metadata {
        network: Network::Tcp,
        source: env.source.clone(),
        destination: target.clone(),
        domain: target.domain(),
        inbound: Some(&env.inbound),
        process: None,
    };
    let action = env.context.route(metadata).await;
    let connected = match env.context.connect(action, &target).await {
        Ok(connected) => connected,
        Err(error) => {
            let response =
                encode_tcp_response(TCP_STATUS_ERROR, &error.to_string(), &[]).unwrap_or_default();
            let _ = stream.write_all(&response).await;
            return;
        }
    };
    let response = encode_tcp_response(TCP_STATUS_OK, "", &[]).unwrap_or_default();
    if stream.write_all(&response).await.is_err() {
        return;
    }
    env.context
        .relay_streams(Box::new(stream), connected.stream, &env.token)
        .await;
}

struct Association {
    sender: mpsc::Sender<QueuedPacket>,
    _permit: OwnedSemaphorePermit,
}

struct QueuedPacket {
    target: Endpoint,
    payload: Vec<u8>,
    _lease: BufferLease,
}

#[derive(Default)]
struct ConnectionState {
    associations: Mutex<HashMap<u32, Association>>,
    reassemblies: Mutex<HashMap<(u32, u16), Reassembly>>,
}

impl ConnectionState {
    async fn handle_datagram(
        self: &Arc<Self>, connection: &QuicConnection, env: &InboundEnv, bytes: Bytes,
    ) {
        let Ok(Some(message)) = decode_udp_message(&bytes) else {
            return;
        };
        self.handle_message(connection, env, message).await;
    }

    async fn handle_message(
        self: &Arc<Self>, connection: &QuicConnection, env: &InboundEnv, message: UdpMessage,
    ) {
        let session = message.session_id;
        let budget = env.context.supervisor.session_memory();
        let Some((target, payload)) = self.reassemble(message, &budget) else {
            return;
        };
        let sender = {
            let associations = self
                .associations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            associations.get(&session).map(|entry| entry.sender.clone())
        };
        if let Some(sender) = sender {
            if let Some(lease) = budget.try_reserve(payload.capacity()) {
                let _ = sender.try_send(QueuedPacket {
                    target,
                    payload,
                    _lease: lease,
                });
            }
            return;
        }

        let metadata = Metadata {
            network: Network::Udp,
            source: env.source.clone(),
            destination: target.clone(),
            domain: target.domain(),
            inbound: Some(&env.inbound),
            process: None,
        };
        let action = env.context.route(metadata).await;
        if matches!(action, Action::Reject(_)) {
            return;
        }
        let ipv4 = target.ip().map(|ip| ip.is_ipv4()).unwrap_or(true);
        let datagram: Option<BoxDatagram> = if matches!(action, Action::Direct) {
            DirectDatagram::new_any_source(env.context.dialer.clone(), ipv4)
                .await
                .ok()
                .map(|datagram| Box::new(datagram) as BoxDatagram)
        } else {
            env.context
                .udp_outbound(action, ipv4, &target)
                .await
                .unwrap_or_default()
        };
        let Some(datagram) = datagram else {
            return;
        };
        let Some(permit) = env.context.supervisor.try_acquire_session() else {
            return;
        };
        let (sender, receiver) = mpsc::channel(ASSOCIATION_QUEUE);
        {
            let mut associations = self
                .associations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if associations.len() >= MAX_ASSOCIATIONS {
                return;
            }
            associations.insert(
                session,
                Association {
                    sender: sender.clone(),
                    _permit: permit,
                },
            );
        }
        env.context.metrics.record(MetricEvent::SessionAccepted {
            inbound: Some(&env.inbound),
            outbound: None,
            protocol: Some(ProtocolKind::Hysteria2),
            carrier: Carrier::Quic,
            kind: SessionKind::Association,
        });
        let connection = connection.clone();
        let token = env.token.child_token();
        let state = Arc::clone(self);
        let idle = env
            .context
            .limits
            .idle_timeout
            .unwrap_or(Duration::from_secs(300));
        drop(tokio::spawn(async move {
            serve_association(connection, session, datagram, receiver, token, idle).await;
            state.remove(session);
        }));
        if let Some(lease) = env
            .context
            .supervisor
            .session_memory()
            .try_reserve(payload.capacity())
        {
            let _ = sender.try_send(QueuedPacket {
                target,
                payload,
                _lease: lease,
            });
        }
    }

    fn reassemble(&self, message: UdpMessage, budget: &ByteBudget) -> Option<(Endpoint, Vec<u8>)> {
        if message.fragment_count == 1 {
            return Some((message.address, message.payload));
        }
        let key = (message.session_id, message.packet_id);
        let mut reassemblies = self
            .reassemblies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reassemblies.retain(|_, value| value.created.elapsed() < REASSEMBLY_TIMEOUT);
        if !reassemblies.contains_key(&key) {
            if reassemblies.len() >= MAX_INCOMPLETE {
                return None;
            }
            let lease = budget.try_reserve(0)?;
            reassemblies.insert(
                key,
                Reassembly {
                    address: Some(message.address.clone()),
                    total: message.fragment_count,
                    parts: vec![None; usize::from(message.fragment_count)],
                    bytes: 0,
                    created: Instant::now(),
                    lease,
                },
            );
        }
        let entry = reassemblies.get_mut(&key)?;
        if entry.total != message.fragment_count || message.fragment_id >= entry.total {
            return None;
        }
        let index = usize::from(message.fragment_id);
        if entry.parts[index].is_some() {
            return None;
        }
        entry.bytes = entry.bytes.checked_add(message.payload.len())?;
        if entry.bytes > MAX_UDP_PAYLOAD || !entry.lease.try_grow(message.payload.len()) {
            reassemblies.remove(&key);
            return None;
        }
        entry.parts[index] = Some(message.payload);
        if entry.parts.iter().any(Option::is_none) {
            return None;
        }
        let mut entry = reassemblies.remove(&key)?;
        let address = entry.address?;
        if !entry.lease.try_grow(entry.bytes) {
            return None;
        }
        let _lease = entry.lease;
        let mut payload = Vec::with_capacity(entry.bytes);
        for part in entry.parts {
            payload.extend_from_slice(part.as_deref().unwrap_or_default());
        }
        Some((address, payload))
    }

    fn remove(&self, session: u32) {
        self.associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&session);
    }
}

async fn serve_association(
    connection: QuicConnection, session: u32, mut datagram: BoxDatagram,
    mut receiver: mpsc::Receiver<QueuedPacket>, token: CancellationToken, idle: Duration,
) {
    let mut buffer = vec![0_u8; MAX_UDP_PAYLOAD];
    let mut packet_id = 0_u16;
    let mut last = Instant::now();
    loop {
        let remaining = idle.saturating_sub(last.elapsed());
        tokio::select! {
            _ = token.cancelled() => break,
            _ = tokio::time::sleep(remaining) => break,
            request = receiver.recv() => {
                let Some(packet) = request else { break };
                if datagram.send_to(&packet.target, &packet.payload).await.is_err() {
                    break;
                }
                last = Instant::now();
            }
            received = datagram.recv_from(&mut buffer) => {
                match received {
                    Ok((length, source)) => {
                        last = Instant::now();
                        packet_id = packet_id.wrapping_add(1);
                        if send_reply(&connection, session, packet_id, &source, &buffer[..length])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(DatagramError::NoReply) => continue,
                    Err(DatagramError::Io(_)) => break,
                }
            }
        }
    }
}

async fn send_reply(
    connection: &QuicConnection, session: u32, packet_id: u16, source: &Endpoint, payload: &[u8],
) -> io::Result<()> {
    let maximum = connection
        .max_datagram_size()
        .ok_or_else(|| io::Error::other("QUIC datagrams are not supported"))?;
    let address = source.to_string();
    let header = 8 + address.len() + 2;
    let chunk = maximum.saturating_sub(header).max(1);
    let total = payload.len().div_ceil(chunk).max(1);
    if total > usize::from(MAX_FRAGMENTS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Hysteria2 reply needs too many fragments",
        ));
    }
    for fragment in 0..total {
        let start = fragment * chunk;
        let end = (start + chunk).min(payload.len());
        let message = UdpMessage {
            session_id: session,
            packet_id,
            fragment_id: fragment as u8,
            fragment_count: total as u8,
            address: source.clone(),
            payload: payload[start..end].to_vec(),
        };
        let encoded =
            encode_udp_message(&message).map_err(|error| io::Error::other(error.to_string()))?;
        connection
            .send_datagram(Bytes::from(encoded))
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    Ok(())
}

struct Reassembly {
    address: Option<Endpoint>,
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
    created: Instant,
    lease: BufferLease,
}

struct Hysteria2StreamGuard {
    metrics: Arc<crate::metrics::Metrics>,
    inbound: Arc<str>,
    started: std::time::Instant,
}

impl Hysteria2StreamGuard {
    fn new(metrics: Arc<crate::metrics::Metrics>, inbound: Arc<str>) -> Self {
        Self {
            metrics,
            inbound,
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for Hysteria2StreamGuard {
    fn drop(&mut self) {
        self.metrics.record(MetricEvent::SessionClosed {
            inbound: Some(&self.inbound),
            outbound: None,
            protocol: Some(ProtocolKind::Hysteria2),
            carrier: Carrier::Quic,
            kind: SessionKind::Stream,
            outcome: CloseOutcome::Normal,
            duration: self.started.elapsed(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::client_rate;

    fn request(value: Option<&str>) -> http::Request<()> {
        let mut builder = http::Request::builder()
            .method("POST")
            .uri("https://hysteria/auth");
        if let Some(value) = value {
            builder = builder.header("hysteria-cc-rx", value);
        }
        builder.body(()).expect("request")
    }

    #[test]
    fn accepts_only_positive_cc_rx() {
        assert_eq!(client_rate(&request(Some("1000"))), Some(1000));
        assert_eq!(client_rate(&request(Some("0"))), None);
        assert_eq!(client_rate(&request(Some("auto"))), None);
        assert_eq!(client_rate(&request(Some("bad"))), None);
        assert_eq!(client_rate(&request(None)), None);
    }
}
