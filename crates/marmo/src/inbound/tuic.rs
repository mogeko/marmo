//! TUIC v5 inbound: authentication, TCP streams, and UDP associations.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use marmo_net::{Endpoint, Network};
use marmo_proto::id::Uuid;
use marmo_proto::tuic::{
    ADDRESS_DOMAIN, ADDRESS_IPV4, ADDRESS_IPV6, ADDRESS_NONE, Command, PacketHeader,
    decode_authenticate, decode_command, decode_connect, decode_packet, encode_dissociate,
    encode_packet, token_matches,
};
use marmo_transport::quic::{QuicConnection, QuicRecvStream, QuicStream};
use marmo_transport::stream::{BufferLease, ByteBudget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::SecretString;
use crate::config::UdpRelayMode;
use crate::inbound::InboundEnv;
use crate::inbound::sniff;
use crate::metrics::{Carrier, CloseOutcome, MetricEvent, ProtocolKind, RejectReason, SessionKind};
use crate::observability::log_debug;
use crate::routing::{Action, Metadata};
use crate::runtime::Deadline;
use crate::runtime::DirectDatagram;
use crate::session::{BoxDatagram, DatagramError};

/// Maximum UDP associations per QUIC connection.
const MAX_ASSOCIATIONS: usize = 128;
/// Queued requests per association.
const ASSOCIATION_QUEUE: usize = 16;
/// Maximum fragments in one UDP datagram.
const MAX_FRAGMENTS: usize = 64;
/// Largest UDP payload accepted by the protocol.
const MAX_UDP_PAYLOAD: usize = 65_535;
/// Maximum Packet size on a QUIC unidirectional stream.
const MAX_STREAM_PACKET: usize = 16 * 1024;
/// Largest number of incomplete reassemblies kept per connection.
const MAX_INCOMPLETE: usize = 64;
/// Time before an incomplete reassembly is discarded.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Queued streams that may arrive before authentication.
const MAX_PENDING_UNI: usize = 8;

/// TUIC inbound credentials, keyed by UUID.
pub(crate) struct TuicCredentials {
    entries: HashMap<Uuid, SecretString>,
}

impl TuicCredentials {
    pub(crate) fn new(entries: impl IntoIterator<Item = (Uuid, SecretString)>) -> Self {
        let entries: Vec<_> = entries.into_iter().collect();
        let mut table = HashMap::with_capacity(entries.len());
        for (uuid, password) in entries {
            table.insert(uuid, password);
        }
        Self { entries: table }
    }

    pub(crate) fn lookup(&self, uuid: &Uuid) -> Option<&SecretString> {
        self.entries.get(uuid)
    }
}

/// Serves one accepted TUIC QUIC connection.
pub(crate) async fn serve_connection(
    connection: QuicConnection, env: InboundEnv, credentials: Arc<TuicCredentials>,
    auth_timeout: Duration,
) {
    let context = Arc::clone(&env.context);
    let inbound = Arc::clone(&env.inbound);
    let token = env.token.clone();
    let _source = env.source.clone();
    let pending = match timeout(auth_timeout, authenticate(&connection, &credentials)).await {
        Ok(Ok(pending)) => pending,
        Ok(Err(())) => {
            connection.close(0, b"authentication failed");
            return;
        }
        Err(_) => {
            context.metrics.record(MetricEvent::HandshakeTimeout {
                inbound: Some(&inbound),
                network: Some(Network::Udp),
                protocol: Some(ProtocolKind::Tuic),
            });
            connection.close(0, b"authentication timeout");
            return;
        }
    };
    let state = Arc::new(ConnectionState::default());
    let mut tasks = JoinSet::new();
    for pending in pending {
        let state = Arc::clone(&state);
        let connection = connection.clone();
        let mut task_env = env.clone();
        task_env.token = token.child_token();
        let _ = tasks.spawn(async move {
            handle_uni(state, connection, pending.head, pending.stream, task_env).await;
        });
    }

    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            stream = connection.accept_bi() => {
                let Ok(stream) = stream else { break };
                let Some(permit) = env.context.supervisor.try_acquire_session() else {
                    context.metrics.record(MetricEvent::SessionRejected {
                        inbound: Some(&inbound),
                        outbound: None,
                        protocol: Some(ProtocolKind::Tuic),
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
                    protocol: Some(ProtocolKind::Tuic),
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
                let guard = TuicStreamGuard::new(Arc::clone(&context.metrics), Arc::clone(&inbound));
                let mut task_env = env.clone();
                task_env.token = token.child_token();
                let deadline = Deadline::after(
                    context.limits.handshake_timeout,
                    Arc::clone(&context.metrics),
                );
                task_env.deadline = deadline;
                let _ = tasks.spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    handle_tcp(stream, task_env).await;
                });
            }
            stream = connection.accept_uni() => {
                let Ok(mut stream) = stream else { break };
                let mut head = [0_u8; 2];
                if stream.read_exact(&mut head).await.is_err() {
                    continue;
                }
                let state = Arc::clone(&state);
                let connection = connection.clone();
                let mut task_env = env.clone();
                task_env.token = token.child_token();
                let _ = tasks.spawn(async move {
                    handle_uni(state, connection, head, stream, task_env).await;
                });
            }
            datagram = connection.read_datagram() => {
                let Ok(datagram) = datagram else { break };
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
}

struct PendingUni {
    head: [u8; 2],
    stream: QuicRecvStream,
}

async fn authenticate(
    connection: &QuicConnection, credentials: &TuicCredentials,
) -> Result<Vec<PendingUni>, ()> {
    let mut pending = Vec::new();
    loop {
        let mut stream = connection.accept_uni().await.map_err(|_| ())?;
        let mut head = [0_u8; 2];
        stream.read_exact(&mut head).await.map_err(|_| ())?;
        if decode_command(&head).ok().flatten() != Some(Command::Authenticate) {
            if pending.len() >= MAX_PENDING_UNI {
                return Err(());
            }
            pending.push(PendingUni { head, stream });
            continue;
        }
        let mut rest = [0_u8; 48];
        stream.read_exact(&mut rest).await.map_err(|_| ())?;
        let mut message = [0_u8; 50];
        message[..2].copy_from_slice(&head);
        message[2..].copy_from_slice(&rest);
        let Some(authenticate) = decode_authenticate(&message).map_err(|_| ())? else {
            return Err(());
        };
        let uuid = authenticate.uuid();
        let Some(password) = credentials.lookup(uuid) else {
            return Err(());
        };
        let mut expected = [0_u8; 32];
        connection
            .export_keying_material(&mut expected, uuid.as_bytes(), password.expose().as_bytes())
            .map_err(|_| ())?;
        if !token_matches(&expected, authenticate.token()) {
            return Err(());
        }
        return Ok(pending);
    }
}

async fn handle_tcp(mut stream: QuicStream, env: InboundEnv) {
    let target = match env.deadline.run(read_connect(&mut stream)).await {
        Ok(Ok(target)) => target,
        Ok(Err(_)) | Err(_) => return,
    };
    let mut domain = target.domain().map(str::to_owned);
    let mut remote_stream = Box::new(stream) as marmo_transport::stream::BoxStream;
    if let (Some(policy), None) = (env.sniffing, domain.as_deref()) {
        let sniffed = sniff::sniff_stream(remote_stream, Vec::new(), policy).await;
        remote_stream = sniffed.stream;
        domain = sniffed.domain;
    }
    let metadata = Metadata {
        network: Network::Tcp,
        source: env.source.clone(),
        destination: target.clone(),
        domain: domain.as_deref(),
        inbound: Some(&env.inbound),
        process: None,
    };
    let action = env.context.route(metadata).await;
    let connected = match env.context.connect(action, &target).await {
        Ok(connected) => connected,
        Err(_) => return,
    };
    env.context
        .relay_streams(remote_stream, connected.stream, &env.token)
        .await;
}

async fn handle_uni(
    state: Arc<ConnectionState>, connection: QuicConnection, head: [u8; 2],
    mut stream: QuicRecvStream, env: InboundEnv,
) {
    match decode_command(&head).ok().flatten() {
        Some(Command::Packet) => {
            if let Ok(Some((header, payload))) = read_packet_stream(head, &mut stream).await {
                state
                    .handle_packet(UdpRelayMode::Quic, &connection, &env, header, payload)
                    .await;
            }
        }
        Some(Command::Dissociate) => {
            let mut association = [0_u8; 2];
            if stream.read_exact(&mut association).await.is_ok() {
                state.remove(u16::from_be_bytes(association));
            }
        }
        Some(Command::Heartbeat) | Some(Command::Authenticate) | Some(Command::Connect) | None => {}
    }
}

async fn read_connect(stream: &mut QuicStream) -> io::Result<Endpoint> {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).await?;
    if decode_command(&head).ok().flatten() != Some(Command::Connect) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected TUIC Connect",
        ));
    }
    let mut message = vec![0_u8; 2];
    message.copy_from_slice(&head);
    let mut address_type = [0_u8; 1];
    stream.read_exact(&mut address_type).await?;
    message.push(address_type[0]);
    let extra = match address_type[0] {
        ADDRESS_NONE => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TUIC Connect requires an address",
            ));
        }
        ADDRESS_IPV4 => 6,
        ADDRESS_IPV6 => 18,
        ADDRESS_DOMAIN => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            message.push(length[0]);
            usize::from(length[0]) + 2
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported TUIC address",
            ));
        }
    };
    let mut rest = vec![0_u8; extra];
    stream.read_exact(&mut rest).await?;
    message.extend_from_slice(&rest);
    let (target, _) = decode_connect(&message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated TUIC Connect"))?;
    Ok(target)
}

type StreamPacket = (PacketHeader, Vec<u8>);

async fn read_packet_stream(
    head: [u8; 2], stream: &mut QuicRecvStream,
) -> io::Result<Option<StreamPacket>> {
    let mut fixed = [0_u8; 8];
    stream.read_exact(&mut fixed).await?;
    let mut message = Vec::with_capacity(32);
    message.extend_from_slice(&head);
    message.extend_from_slice(&fixed);
    let mut address_type = [0_u8; 1];
    stream.read_exact(&mut address_type).await?;
    message.push(address_type[0]);
    let extra = match address_type[0] {
        ADDRESS_NONE => 0,
        ADDRESS_IPV4 => 6,
        ADDRESS_IPV6 => 18,
        ADDRESS_DOMAIN => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            message.push(length[0]);
            usize::from(length[0]) + 2
        }
        _ => return Ok(None),
    };
    let mut rest = vec![0_u8; extra];
    stream.read_exact(&mut rest).await?;
    message.extend_from_slice(&rest);
    let (header, _) = decode_packet(&message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated TUIC Packet"))?;
    let mut payload = vec![0_u8; usize::from(header.size)];
    stream.read_exact(&mut payload).await?;
    Ok(Some((header, payload)))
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
    associations: Mutex<HashMap<u16, Association>>,
    reassemblies: Mutex<HashMap<(u16, u16), Reassembly>>,
}

impl ConnectionState {
    async fn handle_datagram(
        self: &Arc<Self>, connection: &QuicConnection, env: &InboundEnv, bytes: Bytes,
    ) {
        let Ok(Some((header, consumed))) = decode_packet(&bytes) else {
            return;
        };
        if bytes[consumed..].len() != usize::from(header.size) {
            return;
        }
        self.handle_packet(
            UdpRelayMode::Native,
            connection,
            env,
            header,
            bytes[consumed..].to_vec(),
        )
        .await;
    }

    async fn handle_packet(
        self: &Arc<Self>, mode: UdpRelayMode, connection: &QuicConnection, env: &InboundEnv,
        header: PacketHeader, payload: Vec<u8>,
    ) {
        let association = header.assoc_id;
        let budget = env.context.supervisor.session_memory();
        let Some((target, payload)) = self.reassemble(header, &payload, &budget) else {
            return;
        };
        let sender = {
            let associations = self
                .associations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            associations
                .get(&association)
                .map(|entry| entry.sender.clone())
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
            match DirectDatagram::new_any_source(env.context.dialer.clone(), ipv4).await {
                Ok(datagram) => Some(Box::new(datagram) as BoxDatagram),
                Err(_) => None,
            }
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
                association,
                Association {
                    sender: sender.clone(),
                    _permit: permit,
                },
            );
        }
        env.context.metrics.record(MetricEvent::SessionAccepted {
            inbound: Some(&env.inbound),
            outbound: None,
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
            kind: SessionKind::Association,
        });
        let connection = connection.clone();
        let token = env.token.child_token();
        let sender_state = Arc::clone(self);
        let idle = env
            .context
            .limits
            .idle_timeout
            .unwrap_or(Duration::from_secs(300));
        drop(tokio::spawn(async move {
            serve_association(
                connection,
                association,
                mode,
                datagram,
                receiver,
                token,
                idle,
            )
            .await;
            sender_state.remove(association);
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

    fn reassemble(
        &self, header: PacketHeader, payload: &[u8], budget: &ByteBudget,
    ) -> Option<(Endpoint, Vec<u8>)> {
        let key = (header.assoc_id, header.packet_id);
        let mut reassemblies = self
            .reassemblies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reassemblies.retain(|_, value| value.created.elapsed() < REASSEMBLY_TIMEOUT);
        if header.frag_total == 1 {
            return Some((header.address?, payload.to_vec()));
        }
        if !reassemblies.contains_key(&key) {
            if reassemblies.len() >= MAX_INCOMPLETE {
                return None;
            }
            let lease = budget.try_reserve(0)?;
            reassemblies.insert(
                key,
                Reassembly {
                    address: header.address.clone(),
                    total: header.frag_total,
                    parts: vec![None; usize::from(header.frag_total)],
                    bytes: 0,
                    created: Instant::now(),
                    lease,
                },
            );
        }
        let entry = reassemblies.get_mut(&key)?;
        if entry.total != header.frag_total || header.frag_id >= entry.total {
            return None;
        }
        let index = usize::from(header.frag_id);
        if entry.parts[index].is_some() {
            return None;
        }
        entry.bytes = entry.bytes.checked_add(payload.len())?;
        if entry.bytes > MAX_UDP_PAYLOAD || !entry.lease.try_grow(payload.len()) {
            reassemblies.remove(&key);
            return None;
        }
        entry.parts[index] = Some(payload.to_vec());
        if entry.parts.iter().any(Option::is_none) {
            return None;
        }
        let mut entry = reassemblies.remove(&key)?;
        let address = entry.address?;
        if !entry.lease.try_grow(entry.bytes) {
            return None;
        }
        let _lease = entry.lease;
        let mut complete = Vec::with_capacity(entry.bytes);
        for part in entry.parts {
            complete.extend_from_slice(part.as_deref().unwrap_or_default());
        }
        Some((address, complete))
    }

    fn remove(&self, association: u16) {
        self.associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&association);
    }
}

async fn serve_association(
    connection: QuicConnection, association: u16, mode: UdpRelayMode, mut datagram: BoxDatagram,
    mut receiver: mpsc::Receiver<QueuedPacket>, token: CancellationToken, idle: Duration,
) {
    let mut buffer = vec![0_u8; MAX_UDP_PAYLOAD];
    let mut packet_id = 0_u16;
    let mut last = Instant::now();
    let mut idle_expired = false;
    loop {
        let remaining = idle.saturating_sub(last.elapsed());
        tokio::select! {
            _ = token.cancelled() => break,
            _ = tokio::time::sleep(remaining) => {
                idle_expired = true;
                break;
            }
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
                        if send_reply(
                            &connection,
                            association,
                            packet_id,
                            mode,
                            &source,
                            &buffer[..length],
                        )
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
    if idle_expired && let Ok(mut stream) = connection.open_uni().await {
        let _ = stream.write_all(&encode_dissociate(association)).await;
        let _ = stream.shutdown().await;
    }
}

async fn send_reply(
    connection: &QuicConnection, association: u16, packet_id: u16, mode: UdpRelayMode,
    source: &Endpoint, payload: &[u8],
) -> io::Result<()> {
    let maximum = match mode {
        UdpRelayMode::Native => connection
            .max_datagram_size()
            .ok_or_else(|| io::Error::other("QUIC datagrams are not supported"))?,
        UdpRelayMode::Quic => MAX_STREAM_PACKET,
    };
    let first = PacketHeader {
        assoc_id: association,
        packet_id,
        frag_total: 1,
        frag_id: 0,
        size: 0,
        address: Some(source.clone()),
    };
    let header_len = encode_packet(&first, &[])
        .map_err(|error| io::Error::other(error.to_string()))?
        .len();
    let chunk = maximum.saturating_sub(header_len).max(1);
    let total = payload.len().div_ceil(chunk).max(1);
    if total > MAX_FRAGMENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC reply needs too many fragments",
        ));
    }
    for fragment in 0..total {
        let start = fragment * chunk;
        let end = (start + chunk).min(payload.len());
        let header = PacketHeader {
            assoc_id: association,
            packet_id,
            frag_total: total as u8,
            frag_id: fragment as u8,
            size: (end - start) as u16,
            address: (fragment == 0).then(|| source.clone()),
        };
        let encoded = encode_packet(&header, &payload[start..end])
            .map_err(|error| io::Error::other(error.to_string()))?;
        match mode {
            UdpRelayMode::Native => connection
                .send_datagram(Bytes::from(encoded))
                .map_err(|error| io::Error::other(error.to_string()))?,
            UdpRelayMode::Quic => {
                let mut stream = connection
                    .open_uni()
                    .await
                    .map_err(|error| io::Error::other(error.to_string()))?;
                stream.write_all(&encoded).await?;
                stream.shutdown().await?;
            }
        }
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

struct TuicStreamGuard {
    metrics: Arc<crate::metrics::Metrics>,
    inbound: Arc<str>,
    started: std::time::Instant,
}

impl TuicStreamGuard {
    fn new(metrics: Arc<crate::metrics::Metrics>, inbound: Arc<str>) -> Self {
        Self {
            metrics,
            inbound,
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for TuicStreamGuard {
    fn drop(&mut self) {
        self.metrics.record(MetricEvent::SessionClosed {
            inbound: Some(&self.inbound),
            outbound: None,
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
            kind: SessionKind::Stream,
            outcome: CloseOutcome::Normal,
            duration: self.started.elapsed(),
        });
    }
}
