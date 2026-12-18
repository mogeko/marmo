//! Hysteria2 outbound: HTTP/3 authentication, TCP streams, and UDP datagrams.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use marmo_net::Endpoint;
use marmo_proto::hysteria2::{
    MAX_ADDRESS_LEN, MAX_FRAGMENTS, MAX_UDP_PAYLOAD, TCP_STATUS_OK, TcpResponse, UdpMessage,
    decode_udp_message, encode_tcp_request, encode_udp_message,
};
use marmo_transport::h3::{self, H3ClientGuard};
use marmo_transport::quic::{QuicClientEndpoint, QuicConnection, QuicProfile};
use marmo_transport::stream::{BoxFuture, BoxStream, BufferLease, ByteBudget, ConnectionLifecycle};
use tokio::io::AsyncWriteExt;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{Bandwidth, Mux, MuxMode, Obfs, SecretString};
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
use crate::wire::hysteria2::read_tcp_response;

const MAX_ASSOCIATIONS: usize = 128;
const ASSOCIATION_QUEUE: usize = 16;
const MAX_INCOMPLETE: usize = 64;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

/// A Hysteria2 outbound node.
pub(crate) struct Hysteria2Outbound {
    pub(crate) tag: Arc<str>,
    pub(crate) server: Endpoint,
    pub(crate) password: Arc<SecretString>,
    pub(crate) tls: crate::instance::OutboundTlsConfig,
    pub(crate) congestion: marmo_transport::quic::QuicCongestion,
    pub(crate) bandwidth: Bandwidth,
    pub(crate) mux: Mux,
    pub(crate) obfs: Option<Obfs>,
    pub(crate) dialer: Dialer,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) shutdown_grace: std::time::Duration,
    pub(crate) budgets: OutboundBudget,
    pub(crate) memory: ByteBudget,
    pub(crate) pool: OnceLock<Arc<Hysteria2Pool>>,
}

/// The Hysteria2 outbound pool.
pub(crate) type Hysteria2Pool = SessionPool<Arc<Hysteria2Connection>>;

impl Outbound for Hysteria2Outbound {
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
                    "Hysteria2 server has UDP disabled",
                ));
            };
            Ok(Some(datagram))
        })
    }

    fn start(&self, runtime: &Handle, token: &CancellationToken) -> Vec<JoinHandle<()>> {
        if self.pool.get().is_some() {
            return Vec::new();
        }
        let rate = Arc::new(AtomicU64::new(self.bandwidth.up_bps));
        let options = self.tls.quic_options(QuicSettings::client(
            None,
            self.congestion,
            Some(Arc::clone(&rate)),
            None,
            self.obfs.as_ref().map(Obfs::transport_options),
            QuicProfile::Hysteria2,
        ));
        let endpoint = QuicClientEndpoint::bind(SocketAddr::from(([0_u16; 8], 0)), options)
            .or_else(|_| {
                let options = self.tls.quic_options(QuicSettings::client(
                    None,
                    self.congestion,
                    Some(Arc::clone(&rate)),
                    None,
                    self.obfs.as_ref().map(Obfs::transport_options),
                    QuicProfile::Hysteria2,
                ));
                QuicClientEndpoint::bind(SocketAddr::from(([0, 0, 0, 0], 0)), options)
            });
        let Ok(endpoint) = endpoint else {
            return Vec::new();
        };
        let dialer = Arc::new(Hysteria2Dialer {
            tag: Arc::clone(&self.tag),
            endpoint: endpoint.clone(),
            server: self.server.clone(),
            dialer: self.dialer.clone(),
            password: Arc::clone(&self.password),
            bandwidth: self.bandwidth,
            rate,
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
        let pool = Hysteria2Pool::new_with_budgets(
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

impl Hysteria2Outbound {
    fn pool(&self) -> io::Result<Arc<Hysteria2Pool>> {
        self.pool.get().cloned().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "Hysteria2 outbound is not started",
            )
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

struct Hysteria2Dialer {
    tag: Arc<str>,
    endpoint: QuicClientEndpoint,
    server: Endpoint,
    dialer: Dialer,
    password: Arc<SecretString>,
    bandwidth: Bandwidth,
    rate: Arc<AtomicU64>,
    metrics: Arc<Metrics>,
    memory: ByteBudget,
    runtime: Handle,
    token: CancellationToken,
}

impl SessionDialer<Arc<Hysteria2Connection>> for Hysteria2Dialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<Arc<Hysteria2Connection>>> {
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
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://hysteria/auth")
                .header("hysteria-auth", self.password.expose())
                .header("hysteria-cc-rx", self.bandwidth.down_bps.to_string())
                .body(())
                .map_err(|error| io::Error::other(error.to_string()))?;
            let (response, h3_guard) = h3::request(connection.clone(), request)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            if response.status().as_u16() != 233 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hysteria2 authentication failed",
                ));
            }
            let udp = response
                .headers()
                .get("hysteria-udp")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            let selected = select_brutal_rate(
                response
                    .headers()
                    .get("hysteria-cc-rx")
                    .and_then(|value| value.to_str().ok()),
                self.bandwidth.up_bps,
            );
            self.rate.store(selected, Ordering::Relaxed);
            connection.set_bandwidth(selected);
            Ok(Hysteria2Connection::new(
                connection,
                h3_guard,
                udp,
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

pub(crate) struct Hysteria2Connection {
    connection: QuicConnection,
    _h3: H3ClientGuard,
    udp: bool,
    token: CancellationToken,
    associations: Mutex<HashMap<u32, mpsc::Sender<QueuedReply>>>,
    next_session: AtomicU32,
    next_packet: AtomicU16,
    reassemblies: Mutex<HashMap<(u32, u16), Reassembly>>,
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

impl Hysteria2Connection {
    fn new(
        connection: QuicConnection, h3: H3ClientGuard, udp: bool, shared: ConnectionShared,
    ) -> Arc<Self> {
        let ConnectionShared {
            runtime,
            token,
            metrics,
            memory,
            outbound,
        } = shared;
        metrics.record(MetricEvent::PoolConnectionOpened {
            outbound: Some(&outbound),
            protocol: Some(ProtocolKind::Hysteria2),
            carrier: Carrier::Quic,
        });
        let this = Arc::new(Self {
            connection,
            _h3: h3,
            udp,
            token: token.clone(),
            associations: Mutex::new(HashMap::new()),
            next_session: AtomicU32::new(1),
            next_packet: AtomicU16::new(1),
            reassemblies: Mutex::new(HashMap::new()),
            memory,
            metrics,
            outbound,
        });
        let dispatcher = Arc::clone(&this);
        let _dispatcher = runtime.spawn(async move {
            dispatcher.dispatch().await;
        });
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
        let padding = random_padding(32)?;
        let request = encode_tcp_request(target, &padding)
            .map_err(|error| io::Error::other(error.to_string()))?;
        stream.write_all(&request).await?;
        let response: TcpResponse = read_tcp_response(&mut stream).await?;
        if response.status != TCP_STATUS_OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                response.message,
            ));
        }
        Ok(Box::new(stream) as BoxStream)
    }

    async fn open_datagram(self: &Arc<Self>) -> io::Result<Hysteria2Datagram> {
        if !self.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria2 server has UDP disabled",
            ));
        }
        let (sender, receiver) = mpsc::channel::<QueuedReply>(ASSOCIATION_QUEUE);
        let session = {
            let mut associations = self
                .associations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if associations.len() >= MAX_ASSOCIATIONS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Hysteria2 UDP session limit reached",
                ));
            }
            let session = loop {
                let candidate = self.next_session.fetch_add(1, Ordering::Relaxed);
                if !associations.contains_key(&candidate) {
                    break candidate;
                }
            };
            associations.insert(session, sender);
            session
        };
        Ok(Hysteria2Datagram {
            connection: Arc::clone(self),
            session,
            receiver,
        })
    }

    async fn dispatch(self: Arc<Self>) {
        loop {
            tokio::select! {
                _ = self.token.cancelled() => break,
                _ = self.connection.wait_closed() => break,
                datagram = self.connection.read_datagram() => {
                    let Ok(datagram) = datagram else { break };
                    self.handle_datagram(&datagram);
                }
            }
        }
        self.token.cancel();
    }

    fn handle_datagram(&self, bytes: &[u8]) {
        let Ok(Some(message)) = decode_udp_message(bytes) else {
            return;
        };
        let session = message.session_id;
        let Some((address, payload)) = self.reassemble(message, &self.memory) else {
            return;
        };
        let associations = self
            .associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sender) = associations.get(&session) {
            let Some(lease) = self.memory.try_reserve(payload.capacity()) else {
                return;
            };
            let _ = sender.try_send(QueuedReply {
                source: address,
                payload: Bytes::from(payload),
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
}

impl SessionConnection for Arc<Hysteria2Connection> {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let target = target.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Hysteria2 requires a target")
            })?;
            Hysteria2Connection::open_tcp(self, target).await
        })
    }

    fn open_datagram<'a>(
        &'a self, _target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            if !self.udp {
                return Ok(None);
            }
            let datagram = Hysteria2Connection::open_datagram(self).await?;
            Ok(Some(Box::new(datagram) as BoxDatagram))
        })
    }

    fn is_closed(&self) -> bool {
        Hysteria2Connection::is_closed(self)
    }

    fn retire(&self) {
        ConnectionLifecycle::retire(&self.connection);
    }

    fn close(&self) {
        Hysteria2Connection::shutdown(self);
    }

    fn abort(&self) {
        self.token.cancel();
        ConnectionLifecycle::abort(&self.connection);
    }

    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.connection.wait_closed().await })
    }
}

impl Drop for Hysteria2Connection {
    fn drop(&mut self) {
        self.token.cancel();
        ConnectionLifecycle::abort(&self.connection);
        self.metrics.record(MetricEvent::PoolConnectionClosed {
            outbound: Some(&self.outbound),
            protocol: Some(ProtocolKind::Hysteria2),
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

struct Hysteria2Datagram {
    connection: Arc<Hysteria2Connection>,
    session: u32,
    receiver: mpsc::Receiver<QueuedReply>,
}

impl Datagram for Hysteria2Datagram {
    fn send_to<'a>(
        &'a mut self, target: &'a Endpoint, payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DatagramError>> {
        Box::pin(async move {
            let packet = self.connection.next_packet.fetch_add(1, Ordering::Relaxed);
            self.connection
                .send_message(self.session, packet, target, payload)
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
                    "Hysteria2 association is closed",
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

impl Hysteria2Connection {
    async fn send_message(
        &self, session: u32, packet: u16, target: &Endpoint, payload: &[u8],
    ) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 UDP payload is too large",
            ));
        }
        let maximum = self
            .connection
            .max_datagram_size()
            .ok_or_else(|| io::Error::other("QUIC datagrams are not supported"))?;
        let address = target.to_string();
        if address.len() > MAX_ADDRESS_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 address is too long",
            ));
        }
        let header = 8 + address.len() + 2;
        let chunk = maximum.saturating_sub(header).max(1);
        let total = payload.len().div_ceil(chunk).max(1);
        if total > usize::from(MAX_FRAGMENTS) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 payload needs too many fragments",
            ));
        }
        for fragment in 0..total {
            let start = fragment * chunk;
            let end = (start + chunk).min(payload.len());
            let message = UdpMessage {
                session_id: session,
                packet_id: packet,
                fragment_id: fragment as u8,
                fragment_count: total as u8,
                address: target.clone(),
                payload: payload[start..end].to_vec(),
            };
            let encoded = encode_udp_message(&message)
                .map_err(|error| io::Error::other(error.to_string()))?;
            self.connection
                .send_datagram(Bytes::from(encoded))
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for Hysteria2Datagram {
    fn drop(&mut self) {
        self.connection
            .associations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.session);
    }
}

fn select_brutal_rate(server_rx: Option<&str>, own_up_bps: u64) -> u64 {
    let Some(value) = server_rx else {
        return own_up_bps;
    };
    if value.eq_ignore_ascii_case("auto") {
        return 0;
    }
    match value.parse::<u64>() {
        Ok(0) | Err(_) => own_up_bps,
        Ok(server) if own_up_bps == 0 => server,
        Ok(server) => server.min(own_up_bps),
    }
}

fn random_padding(maximum: usize) -> io::Result<Vec<u8>> {
    let mut random = [0_u8; 1];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("random source unavailable"))?;
    let length = usize::from(random[0]) % (maximum + 1);
    let mut padding = vec![0_u8; length];
    getrandom::fill(&mut padding).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(padding)
}

#[cfg(test)]
mod tests {
    use super::select_brutal_rate;

    #[test]
    fn selects_the_client_rate_from_cc_rx() {
        assert_eq!(select_brutal_rate(None, 10), 10);
        assert_eq!(select_brutal_rate(None, 0), 0);
        assert_eq!(select_brutal_rate(Some("auto"), 10), 0);
        assert_eq!(select_brutal_rate(Some("auto"), 0), 0);
        assert_eq!(select_brutal_rate(Some("AUTO"), 10), 0);
        assert_eq!(select_brutal_rate(Some("0"), 10), 10);
        assert_eq!(select_brutal_rate(Some("0"), 0), 0);
        assert_eq!(select_brutal_rate(Some("5"), 10), 5);
        assert_eq!(select_brutal_rate(Some("15"), 10), 10);
        assert_eq!(select_brutal_rate(Some("5"), 0), 5);
        assert_eq!(select_brutal_rate(Some("bad"), 10), 10);
    }
}
