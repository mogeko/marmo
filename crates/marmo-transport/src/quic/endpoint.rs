//! QUIC client and server endpoints (ADR-0035).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, ServerConfig, VarInt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::connection::QuicConnection;
use super::obfs::{MAX_QUIC_PAYLOAD, ObfsSocket};
use super::{
    DEFAULT_HANDSHAKE_TIMEOUT, INCOMING_BUFFER, INCOMING_BUFFER_TOTAL, MAX_QUIC_CONNECTIONS,
    MAX_QUIC_CONNECTIONS_LIMIT, MAX_QUIC_INCOMING, ObfsOptions, QuicClientOptions, QuicCongestion,
    QuicError, QuicServerOptions, transport_config, validate_alpn, verify_alpn,
};
use crate::tls::{self, TlsClientOptions, TlsServerOptions};

struct EndpointInner {
    endpoint: Endpoint,
}

impl Drop for EndpointInner {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"endpoint closed");
    }
}

/// A QUIC endpoint for outgoing connections.
#[derive(Clone)]
pub struct QuicClientEndpoint {
    inner: Arc<EndpointInner>,
    server_name: String,
    alpn: Vec<Vec<u8>>,
    handshake_timeout: Duration,
    connections: Arc<Semaphore>,
    brutal: Option<Arc<AtomicU64>>,
}

impl QuicClientEndpoint {
    /// Binds one UDP socket with the default four-connection client limit.
    ///
    /// The call must run inside a tokio runtime.
    pub fn bind(local: SocketAddr, options: QuicClientOptions<'_>) -> Result<Self, QuicError> {
        Self::bind_with_limit(local, options, MAX_QUIC_CONNECTIONS)
    }

    /// Binds one UDP socket with an explicit client connection limit.
    ///
    /// The limit bounds concurrent QUIC connections from this endpoint. It is
    /// intended for a carrier pool whose connection target is larger than the
    /// default; the caller still owns the pool's own cap.
    ///
    /// The call must run inside a tokio runtime.
    pub fn bind_with_limit(
        local: SocketAddr, options: QuicClientOptions<'_>, max_connections: usize,
    ) -> Result<Self, QuicError> {
        if max_connections == 0 || max_connections > MAX_QUIC_CONNECTIONS_LIMIT {
            return Err(QuicError::Config(format!(
                "client connection limit must be between 1 and {MAX_QUIC_CONNECTIONS_LIMIT}"
            )));
        }
        validate_alpn(options.alpn)?;
        let tls = tls::build_client_config(&TlsClientOptions {
            server_name: options.server_name,
            alpn: options.alpn,
            required_alpn: None,
            insecure: options.insecure,
            client_certificate: options.client_certificate,
            client_private_key: options.client_private_key,
            handshake_timeout: None,
        })?;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|error| QuicError::Config(error.to_string()))?;
        let brutal = brutal_rate(options.congestion, options.brutal_rate.clone());
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport_config(
            options.idle_timeout,
            options.keep_alive,
            options.congestion,
            brutal.clone(),
            options.max_streams,
        )?);

        let mut endpoint = build_client_endpoint(local, options.obfs)?;
        endpoint.set_default_client_config(config);
        Ok(Self {
            inner: Arc::new(EndpointInner { endpoint }),
            server_name: options.server_name.to_owned(),
            alpn: options
                .alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect(),
            handshake_timeout: handshake_timeout(options.handshake_timeout)?,
            connections: Arc::new(Semaphore::new(max_connections)),
            brutal,
        })
    }

    /// Dials one connection and verifies the negotiated ALPN protocol.
    pub async fn connect(&self, remote: SocketAddr) -> Result<QuicConnection, QuicError> {
        let permit = self
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| QuicError::ConnectionLimit)?;
        let connecting = self
            .inner
            .endpoint
            .connect(remote, &self.server_name)
            .map_err(|error| QuicError::Handshake(error.to_string()))?;
        let connection = timeout(self.handshake_timeout, connecting)
            .await
            .map_err(|_| QuicError::Timeout)?
            .map_err(|error| QuicError::Handshake(error.to_string()))?;
        verify_alpn(&connection, &self.alpn)?;
        let endpoint: Arc<dyn std::any::Any + Send + Sync> =
            Arc::clone(&self.inner) as Arc<dyn std::any::Any + Send + Sync>;
        Ok(QuicConnection::new(
            connection,
            Some(permit),
            self.brutal.clone(),
            endpoint,
        ))
    }

    /// The bound UDP address.
    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        self.inner.endpoint.local_addr().map_err(QuicError::Io)
    }

    /// Closes every connection and stops accepting new ones.
    pub fn close(&self) {
        self.inner
            .endpoint
            .close(VarInt::from_u32(0), b"endpoint closed");
    }

    /// Waits for every connection to drain after [`close`](Self::close).
    pub async fn wait_idle(&self) {
        self.inner.endpoint.wait_idle().await;
    }
}

impl std::fmt::Debug for QuicClientEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicClientEndpoint")
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

/// A QUIC endpoint for incoming connections.
#[derive(Clone)]
pub struct QuicServerEndpoint {
    inner: Arc<EndpointInner>,
    alpn: Vec<Vec<u8>>,
    handshake_timeout: Duration,
    connections: Arc<Semaphore>,
    brutal: Option<Arc<AtomicU64>>,
}

impl QuicServerEndpoint {
    /// Binds one UDP socket and builds the server TLS and transport
    /// configuration.
    ///
    /// `max_connections` bounds accepted connections; the caller still applies
    /// its own admission control.
    pub fn bind(
        local: SocketAddr, max_connections: usize, options: QuicServerOptions<'_>,
    ) -> Result<Self, QuicError> {
        if max_connections == 0 {
            return Err(QuicError::Config(
                "max_connections must be greater than zero".into(),
            ));
        }
        validate_alpn(options.alpn)?;
        let tls = tls::build_server_config(&TlsServerOptions {
            certificate: options.certificate,
            private_key: options.private_key,
            alpn: options.alpn,
            client_ca: options.client_ca,
            client_auth: options.client_auth,
            handshake_timeout: None,
        })?;
        let crypto = QuicServerConfig::try_from(tls)
            .map_err(|error| QuicError::Config(error.to_string()))?;
        let brutal = brutal_rate(options.congestion, options.brutal_rate.clone());
        let mut config = ServerConfig::with_crypto(Arc::new(crypto));
        config
            .transport_config(transport_config(
                options.idle_timeout,
                None,
                options.congestion,
                brutal.clone(),
                options.max_streams,
            )?)
            .max_incoming(MAX_QUIC_INCOMING)
            .incoming_buffer_size(INCOMING_BUFFER)
            .incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);

        let endpoint = build_server_endpoint(local, config, options.obfs)?;
        Ok(Self {
            inner: Arc::new(EndpointInner { endpoint }),
            alpn: options
                .alpn
                .iter()
                .map(|protocol| protocol.as_bytes().to_vec())
                .collect(),
            handshake_timeout: handshake_timeout(options.handshake_timeout)?,
            connections: Arc::new(Semaphore::new(max_connections)),
            brutal,
        })
    }

    /// Accepts one connection.
    ///
    /// When [`max_connections`](Self::bind) is reached, the incoming attempt
    /// is refused and `ConnectionLimit` is returned.
    pub async fn accept(&self) -> Result<QuicConnection, QuicError> {
        let incoming = self
            .inner
            .endpoint
            .accept()
            .await
            .ok_or(QuicError::Closed)?;
        let permit = match self.connections.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                incoming.refuse();
                return Err(QuicError::ConnectionLimit);
            }
        };
        let connecting = incoming
            .accept()
            .map_err(|error| QuicError::Handshake(error.to_string()))?;
        let connection = timeout(self.handshake_timeout, connecting)
            .await
            .map_err(|_| QuicError::Timeout)?
            .map_err(|error| QuicError::Handshake(error.to_string()))?;
        verify_alpn(&connection, &self.alpn)?;
        let endpoint: Arc<dyn std::any::Any + Send + Sync> =
            Arc::clone(&self.inner) as Arc<dyn std::any::Any + Send + Sync>;
        Ok(QuicConnection::new(
            connection,
            Some(permit),
            self.brutal.clone(),
            endpoint,
        ))
    }

    /// The bound UDP address.
    pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
        self.inner.endpoint.local_addr().map_err(QuicError::Io)
    }

    /// Closes every connection and stops accepting new ones.
    pub fn close(&self) {
        self.inner
            .endpoint
            .close(VarInt::from_u32(0), b"endpoint closed");
    }

    /// Waits for every connection to drain after [`close`](Self::close).
    pub async fn wait_idle(&self) {
        self.inner.endpoint.wait_idle().await;
    }
}

impl std::fmt::Debug for QuicServerEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicServerEndpoint")
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

fn build_client_endpoint(
    local: SocketAddr, obfs: Option<ObfsOptions<'_>>,
) -> Result<Endpoint, QuicError> {
    let Some(obfs) = obfs else {
        return Endpoint::client(local).map_err(QuicError::Bind);
    };
    let runtime = quinn::default_runtime()
        .ok_or_else(|| QuicError::Bind(io::Error::other("no async runtime found")))?;
    let socket = bind_client_socket(local)?;
    let inner = runtime.wrap_udp_socket(socket).map_err(QuicError::Bind)?;
    let socket = obfs_socket(inner, obfs)?;
    let config = obfs_endpoint_config()?;
    Endpoint::new_with_abstract_socket(config, None, socket, runtime).map_err(QuicError::Bind)
}

fn build_server_endpoint(
    local: SocketAddr, server: ServerConfig, obfs: Option<ObfsOptions<'_>>,
) -> Result<Endpoint, QuicError> {
    let Some(obfs) = obfs else {
        return Endpoint::server(server, local).map_err(QuicError::Bind);
    };
    let runtime = quinn::default_runtime()
        .ok_or_else(|| QuicError::Bind(io::Error::other("no async runtime found")))?;
    let socket = std::net::UdpSocket::bind(local).map_err(QuicError::Bind)?;
    let inner = runtime.wrap_udp_socket(socket).map_err(QuicError::Bind)?;
    let socket = obfs_socket(inner, obfs)?;
    let config = obfs_endpoint_config()?;
    Endpoint::new_with_abstract_socket(config, Some(server), socket, runtime)
        .map_err(QuicError::Bind)
}

fn obfs_socket(
    inner: Arc<dyn AsyncUdpSocket>, obfs: ObfsOptions<'_>,
) -> Result<Arc<dyn AsyncUdpSocket>, QuicError> {
    let ObfsOptions::Salamander { password } = obfs;
    let socket =
        ObfsSocket::new(inner, password).map_err(|error| QuicError::Config(error.to_string()))?;
    Ok(Arc::new(socket))
}

fn obfs_endpoint_config() -> Result<EndpointConfig, QuicError> {
    let mut config = EndpointConfig::default();
    config
        .max_udp_payload_size(MAX_QUIC_PAYLOAD)
        .map_err(|error| QuicError::Config(error.to_string()))?;
    Ok(config)
}

fn bind_client_socket(local: SocketAddr) -> Result<std::net::UdpSocket, QuicError> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(local),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .map_err(QuicError::Bind)?;
    if local.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_nonblocking(true).map_err(QuicError::Bind)?;
    let address: socket2::SockAddr = local.into();
    socket.bind(&address).map_err(QuicError::Bind)?;
    Ok(socket.into())
}

fn handshake_timeout(value: Option<Duration>) -> Result<Duration, QuicError> {
    let value = value.unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
    if value.is_zero() {
        return Err(QuicError::Config(
            "handshake timeout must be greater than zero".into(),
        ));
    }
    Ok(value)
}

fn brutal_rate(
    congestion: Option<QuicCongestion>, rate: Option<Arc<AtomicU64>>,
) -> Option<Arc<AtomicU64>> {
    (congestion == Some(QuicCongestion::Brutal))
        .then(|| rate.unwrap_or_else(|| Arc::new(AtomicU64::new(0))))
}
