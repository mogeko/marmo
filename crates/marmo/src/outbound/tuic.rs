//! TUIC v5 outbound: one authenticated QUIC connection per node.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use bytes::Bytes;
use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::tuic::{
    COMMAND_HEARTBEAT, PacketHeader, VERSION, decode_packet, encode_authenticate, encode_connect,
    encode_dissociate, encode_packet,
};
use marmo_transport::quic::{QuicClientEndpoint, QuicConnection, QuicProfile, QuicRecvStream};
use marmo_transport::stream::{BoxFuture, BoxStream, BufferLease, ByteBudget, ConnectionLifecycle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{Mux, MuxMode, SecretString, UdpRelayMode};
use crate::connection::pool::{
    Backpressure, ReusePolicy, Selection, SessionConnection, SessionDialer, SessionPool,
    SessionPoolConfig,
};
use crate::instance::QuicSettings;
use crate::metrics::{Carrier, CloseOutcome, MetricEvent, Metrics, ProtocolKind};
use crate::outbound::Outbound;
use crate::runtime::{Dialer, OutboundBudget};
use crate::session::Connected;
use crate::session::{BoxDatagram, Datagram, DatagramError};

/// Maximum UDP associations per QUIC connection.
const MAX_ASSOCIATIONS: usize = 128;
/// Queued replies per association.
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
const REASSEMBLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// A TUIC outbound node.
pub(crate) struct TuicOutbound {
    pub(crate) tag: Arc<str>,
    pub(crate) server: Endpoint,
    pub(crate) uuid: Arc<Uuid>,
    pub(crate) password: Arc<SecretString>,
    pub(crate) tls: crate::instance::OutboundTlsConfig,
    pub(crate) congestion: marmo_transport::quic::QuicCongestion,
    pub(crate) udp_relay_mode: UdpRelayMode,
    pub(crate) heartbeat: Option<std::time::Duration>,
    pub(crate) mux: Mux,
    pub(crate) dialer: Dialer,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) shutdown_grace: std::time::Duration,
    pub(crate) budgets: OutboundBudget,
    pub(crate) memory: ByteBudget,
    pub(crate) pool: OnceLock<Arc<TuicPool>>,
}

/// The TUIC outbound pool.
pub(crate) type TuicPool = SessionPool<Arc<TuicConnection>>;

impl Outbound for TuicOutbound {
    fn connect<'a>(&'a self, target: &'a Endpoint) -> BoxFuture<'a, io::Result<Connected>> {
        Box::pin(async move {
            let pool = self.pool()?;
            let stream = pool.open_stream(Some(target)).await?;
            Ok(Connected::with_bound(stream, None))
        })
    }

    fn connect_datagram<'a>(
        &'a self, target: &'a Endpoint, _ipv4: bool,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            let pool = self.pool()?;
            let Some(datagram) = pool.open_datagram(Some(target)).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TUIC carrier has no datagrams",
                ));
            };
            Ok(Some(datagram))
        })
    }

    fn start(&self, runtime: &Handle, token: &CancellationToken) -> Vec<JoinHandle<()>> {
        if self.pool.get().is_some() {
            return Vec::new();
        }
        let options = self.tls.quic_options(QuicSettings::client(
            None,
            self.congestion,
            None,
            None,
            None,
            QuicProfile::Tuic,
        ));
        let endpoint = QuicClientEndpoint::bind(SocketAddr::from(([0_u16; 8], 0)), options)
            .or_else(|_| {
                let options = self.tls.quic_options(QuicSettings::client(
                    None,
                    self.congestion,
                    None,
                    None,
                    None,
                    QuicProfile::Tuic,
                ));
                QuicClientEndpoint::bind(SocketAddr::from(([0, 0, 0, 0], 0)), options)
            });
        let Ok(endpoint) = endpoint else {
            return Vec::new();
        };
        let dialer = Arc::new(TuicDialer {
            tag: Arc::clone(&self.tag),
            endpoint: endpoint.clone(),
            server: self.server.clone(),
            dialer: self.dialer.clone(),
            uuid: Arc::clone(&self.uuid),
            password: Arc::clone(&self.password),
            mode: self.udp_relay_mode,
            heartbeat: self.heartbeat,
            metrics: Arc::clone(&self.metrics),
            memory: self.memory.clone(),
            runtime: runtime.clone(),
            token: token.child_token(),
        });
        let connections = if self.mux.mode == MuxMode::Transport {
            4
        } else {
            1
        };
        let pool = TuicPool::new_with_budgets(
            runtime.clone(),
            token.clone(),
            dialer,
            pool_config(connections, self.shutdown_grace),
            Some(self.budgets.clone()),
        );
        let pool_supervisor = pool.supervisor();
        let _ = self.pool.set(pool);
        let endpoint_token = token.child_token();
        let endpoint_supervisor = runtime.spawn(async move {
            endpoint_token.cancelled().await;
            endpoint.close();
        });
        vec![endpoint_supervisor, pool_supervisor]
    }
}

impl TuicOutbound {
    fn pool(&self) -> io::Result<Arc<TuicPool>> {
        self.pool.get().cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "TUIC outbound is not started")
        })
    }
}

fn pool_config(connections: usize, shutdown_grace: std::time::Duration) -> SessionPoolConfig {
    SessionPoolConfig {
        max_connections: connections,
        max_streams_per_connection: 64,
        max_operations_per_connection: 64,
        max_in_flight: connections * 64,
        max_migrations: 0,
        backpressure: Backpressure::Wait,
        selection: Selection::LeastLoaded,
        reuse: ReusePolicy::default(),
        shutdown_grace,
    }
}

struct TuicDialer {
    tag: Arc<str>,
    endpoint: QuicClientEndpoint,
    server: Endpoint,
    dialer: Dialer,
    uuid: Arc<Uuid>,
    password: Arc<SecretString>,
    mode: UdpRelayMode,
    heartbeat: Option<std::time::Duration>,
    metrics: Arc<Metrics>,
    memory: ByteBudget,
    runtime: Handle,
    token: CancellationToken,
}

impl SessionDialer<Arc<TuicConnection>> for TuicDialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<Arc<TuicConnection>>> {
        Box::pin(async move {
            let remote = self
                .dialer
                .resolve(&self.server)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let connection = self
                .endpoint
                .connect(remote)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let mut token = [0_u8; 32];
            connection
                .export_keying_material(
                    &mut token,
                    self.uuid.as_bytes(),
                    self.password.expose().as_bytes(),
                )
                .map_err(|error| io::Error::other(error.to_string()))?;
            let authenticate = encode_authenticate(&self.uuid, &token);
            let mut stream = connection
                .open_uni()
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            stream
                .write_all(&authenticate)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            stream
                .shutdown()
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;

            Ok(TuicConnection::new(
                connection,
                self.mode,
                self.heartbeat,
                ConnectionShared {
                    runtime: self.runtime.clone(),
                    token: self.token.child_token(),
                    metrics: Arc::clone(&self.metrics),
                    memory: self.memory.clone(),
                    outbound: Arc::clone(&self.tag),
                },
            ))
        })
    }
}

pub(crate) struct TuicConnection {
    connection: QuicConnection,
    mode: UdpRelayMode,
    token: CancellationToken,
    associations: Mutex<HashMap<u16, mpsc::Sender<QueuedReply>>>,
    commands: mpsc::Sender<u16>,
    next_association: AtomicU16,
    reassemblies: Mutex<HashMap<(u16, u16), Reassembly>>,
    memory: ByteBudget,
    metrics: Arc<Metrics>,
    outbound: Arc<str>,
}

struct QueuedReply {
    source: Endpoint,
    payload: Bytes,
    _lease: BufferLease,
}

struct ConnectionShared {
    runtime: Handle,
    token: CancellationToken,
    metrics: Arc<Metrics>,
    memory: ByteBudget,
    outbound: Arc<str>,
}

impl TuicConnection {
    fn new(
        connection: QuicConnection, mode: UdpRelayMode, heartbeat: Option<std::time::Duration>,
        shared: ConnectionShared,
    ) -> Arc<Self> {
        let (commands, receiver) = mpsc::channel(ASSOCIATION_QUEUE);
        let ConnectionShared {
            runtime,
            token,
            metrics,
            memory,
            outbound,
        } = shared;
        metrics.record(MetricEvent::PoolConnectionOpened {
            outbound: Some(&outbound),
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
        });
        let this = Arc::new(Self {
            connection,
            mode,
            token: token.clone(),
            associations: Mutex::new(HashMap::new()),
            commands,
            next_association: AtomicU16::new(1),
            reassemblies: Mutex::new(HashMap::new()),
            memory,
            metrics,
            outbound,
        });
        let dispatcher = Arc::clone(&this);
        let _dispatcher = runtime.spawn(async move {
            dispatcher.dispatch(receiver).await;
        });
        if let Some(interval) = heartbeat {
            let heartbeat = Arc::clone(&this);
            let _heartbeat = runtime.spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                loop {
                    tokio::select! {
                        _ = token.cancelled() => break,
                        _ = ticker.tick() => {
                            let payload = Bytes::from_static(&[VERSION, COMMAND_HEARTBEAT]);
                            let _ = heartbeat.connection.send_datagram(payload);
                        }
                    }
                }
            });
        }
        this
    }

    fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    fn shutdown(&self) {
        self.token.cancel();
        ConnectionLifecycle::close(&self.connection);
    }

    async fn open_tcp(&self, target: &Endpoint) -> io::Result<BoxStream> {
        let mut stream = self
            .connection
            .open_bi()
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        stream
            .write_all(
                &encode_connect(target).map_err(|error| io::Error::other(error.to_string()))?,
            )
            .await?;
        Ok(Box::new(stream) as BoxStream)
    }

    async fn open_datagram(self: &Arc<Self>) -> io::Result<TuicDatagram> {
        let (sender, receiver) = mpsc::channel::<QueuedReply>(ASSOCIATION_QUEUE);
        let association = {
            let mut associations = self
                .associations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if associations.len() >= MAX_ASSOCIATIONS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "TUIC UDP association limit reached",
                ));
            }
            let association = loop {
                let candidate = self.next_association.fetch_add(1, Ordering::Relaxed);
                if !associations.contains_key(&candidate) {
                    break candidate;
                }
            };
            associations.insert(association, sender);
            association
        };
        Ok(TuicDatagram {
            connection: Arc::clone(self),
            association,
            next_packet: AtomicU16::new(1),
            receiver,
        })
    }

    async fn send_packet(
        &self, association: u16, packet_id: u16, target: &Endpoint, payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC UDP payload is too large",
            ));
        }
        let maximum = match self.mode {
            UdpRelayMode::Native => self
                .connection
                .max_datagram_size()
                .ok_or_else(|| io::Error::other("QUIC datagrams are not supported"))
                .map_err(|error| io::Error::other(error.to_string()))?,
            UdpRelayMode::Quic => MAX_STREAM_PACKET,
        };
        let first = PacketHeader {
            assoc_id: association,
            packet_id,
            frag_total: 1,
            frag_id: 0,
            size: 0,
            address: Some(target.clone()),
        };
        let header_len = encode_packet(&first, &[])
            .map_err(|error| io::Error::other(error.to_string()))?
            .len();
        let chunk = maximum.saturating_sub(header_len).max(1);
        let total = payload.len().div_ceil(chunk).max(1);
        if total > MAX_FRAGMENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC UDP payload needs too many fragments",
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
                address: (fragment == 0).then(|| target.clone()),
            };
            let encoded = encode_packet(&header, &payload[start..end])
                .map_err(|error| io::Error::other(error.to_string()))?;
            match self.mode {
                UdpRelayMode::Native => self
                    .connection
                    .send_datagram(Bytes::from(encoded))
                    .map_err(|error| io::Error::other(error.to_string()))?,
                UdpRelayMode::Quic => {
                    let mut stream = self
                        .connection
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

    fn remove_association(&self, association: u16) {
        let mut associations = self
            .associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        associations.remove(&association);
        drop(associations);
        let _ = self.commands.try_send(association);
    }

    async fn dispatch(self: Arc<Self>, mut commands: mpsc::Receiver<u16>) {
        loop {
            tokio::select! {
                _ = self.token.cancelled() => break,
                _ = self.connection.wait_closed() => break,
                association = commands.recv() => {
                    let Some(association) = association else {
                        break;
                    };
                    if let Ok(mut stream) = self.connection.open_uni().await {
                        let _ = stream.write_all(&encode_dissociate(association)).await;
                        let _ = stream.shutdown().await;
                    }
                }
                packet = self.connection.read_datagram() => {
                    let Ok(packet) = packet else {
                        break;
                    };
                    self.handle_packet(&packet);
                }
                stream = self.connection.accept_uni() => {
                    let Ok(mut stream) = stream else {
                        break;
                    };
                    if let Ok(Ok(Some(packet))) =
                        timeout(REASSEMBLY_TIMEOUT, read_stream_packet(&mut stream)).await
                    {
                        self.handle_packet(&packet);
                    }
                }
            }
        }
        self.token.cancel();
    }

    fn handle_packet(&self, bytes: &[u8]) {
        let Ok(Some((header, consumed))) = decode_packet(bytes) else {
            return;
        };
        let payload = &bytes[consumed..];
        if payload.len() != usize::from(header.size) {
            return;
        }
        let association = header.assoc_id;
        let Some(address) = self.reassemble(header, payload, &self.memory) else {
            return;
        };
        let associations = self
            .associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sender) = associations.get(&association) {
            let (source, payload) = address;
            let Some(lease) = self.memory.try_reserve(payload.capacity()) else {
                return;
            };
            let _ = sender.try_send(QueuedReply {
                source,
                payload: Bytes::from(payload),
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
}

impl SessionConnection for Arc<TuicConnection> {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let target = target.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUIC requires a target")
            })?;
            TuicConnection::open_tcp(self, target).await
        })
    }

    fn open_datagram<'a>(
        &'a self, _target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            let datagram = TuicConnection::open_datagram(self).await?;
            Ok(Some(Box::new(datagram) as BoxDatagram))
        })
    }

    fn is_closed(&self) -> bool {
        TuicConnection::is_closed(self)
    }

    fn retire(&self) {
        ConnectionLifecycle::retire(&self.connection);
    }

    fn close(&self) {
        TuicConnection::shutdown(self);
    }

    fn abort(&self) {
        self.token.cancel();
        ConnectionLifecycle::abort(&self.connection);
    }

    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.connection.wait_closed().await })
    }
}

impl Drop for TuicConnection {
    fn drop(&mut self) {
        self.token.cancel();
        ConnectionLifecycle::abort(&self.connection);
        self.metrics.record(MetricEvent::PoolConnectionClosed {
            outbound: Some(&self.outbound),
            protocol: Some(ProtocolKind::Tuic),
            carrier: Carrier::Quic,
            outcome: CloseOutcome::Normal,
        });
    }
}

struct Reassembly {
    address: Option<Endpoint>,
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    bytes: usize,
    created: Instant,
    lease: BufferLease,
}

struct TuicDatagram {
    connection: Arc<TuicConnection>,
    association: u16,
    next_packet: AtomicU16,
    receiver: mpsc::Receiver<QueuedReply>,
}

impl Datagram for TuicDatagram {
    fn send_to<'a>(
        &'a mut self, target: &'a Endpoint, payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DatagramError>> {
        Box::pin(async move {
            let packet = self.next_packet.fetch_add(1, Ordering::Relaxed);
            self.connection
                .send_packet(self.association, packet, target, payload)
                .await
                .map_err(DatagramError::Io)
        })
    }

    fn recv_from<'a>(
        &'a mut self, buffer: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, Endpoint), DatagramError>> {
        Box::pin(async move {
            let reply = self.receiver.recv().await.ok_or_else(|| {
                DatagramError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "TUIC association is closed",
                ))
            })?;
            let length = reply.payload.len().min(buffer.len());
            buffer[..length].copy_from_slice(&reply.payload[..length]);
            Ok((length, reply.source))
        })
    }

    fn max_datagram_size(&self) -> usize {
        MAX_UDP_PAYLOAD
    }
}

impl Drop for TuicDatagram {
    fn drop(&mut self) {
        self.connection.remove_association(self.association);
    }
}

async fn read_stream_packet(stream: &mut QuicRecvStream) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0_u8; 10];
    if stream.read_exact(&mut head).await.is_err() {
        return Ok(None);
    }
    let Some(kind) = marmo_proto::tuic::decode_command(&head).ok().flatten() else {
        return Ok(None);
    };
    if kind != marmo_proto::tuic::Command::Packet {
        return Ok(None);
    }
    let mut address = vec![0_u8; 1];
    stream.read_exact(&mut address).await?;
    let extra = match address[0] {
        marmo_proto::tuic::ADDRESS_NONE => 0,
        marmo_proto::tuic::ADDRESS_IPV4 => 6,
        marmo_proto::tuic::ADDRESS_IPV6 => 18,
        marmo_proto::tuic::ADDRESS_DOMAIN => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            address.push(length[0]);
            usize::from(length[0]) + 2
        }
        _ => return Ok(None),
    };
    let mut rest = vec![0_u8; extra];
    stream.read_exact(&mut rest).await?;
    address.extend_from_slice(&rest);
    let mut packet = head.to_vec();
    packet.extend_from_slice(&address);
    let Ok(Some((header, _))) = decode_packet(&packet) else {
        return Ok(None);
    };
    let mut payload = vec![0_u8; usize::from(header.size)];
    stream.read_exact(&mut payload).await?;
    packet.extend_from_slice(&payload);
    Ok(Some(packet))
}
