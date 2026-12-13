//! XHTTP H3 outbound connection pool (ADR-0040, ADR-0047).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::BoxFuture;
use marmo_transport::h3::{H3Client, H3ClientConnection, H3ClientOptions};
use marmo_transport::quic::{QuicClientEndpoint, QuicCongestion};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::XmuxPolicy;
use crate::direct::Dialer;
use crate::instance::OutboundTlsConfig;
use crate::metrics::{MetricEvent, Metrics};
use crate::mux::pool::{
    Backpressure, ReusePolicy, Selection, SessionConnection, SessionDialer, SessionPool,
    SessionPoolConfig,
};

/// Safety cap when XMUX leaves the connection target open.
const MAX_XMUX_CONNECTIONS: usize = 16;
/// XMUX per-connection session cap.
const MAX_XMUX_STREAMS: usize = 64;
/// XMUX in-flight cap.
const MAX_XMUX_IN_FLIGHT: usize = 256;
/// One H3 connection when XMUX is absent.
const DEFAULT_CONNECTIONS: usize = 1;
/// QUIC stream budget per connection.
const DEFAULT_STREAMS: usize = 64;

/// The H3 outbound pool.
pub(crate) type H3Pool = SessionPool<H3Connection>;

/// H3 pool bounds, optionally overridden by XMUX.
pub(crate) fn pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: DEFAULT_CONNECTIONS,
            max_streams_per_connection: DEFAULT_STREAMS,
            max_in_flight: DEFAULT_CONNECTIONS * DEFAULT_STREAMS,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::LeastLoaded,
            reuse: ReusePolicy::default(),
        };
    };
    let target = usize::try_from(policy.sample_connections()).unwrap_or(0);
    let concurrency = usize::try_from(policy.sample_concurrency()).unwrap_or(0);
    let max_connections = if target == 0 {
        if concurrency > 0 {
            MAX_XMUX_CONNECTIONS
        } else {
            DEFAULT_CONNECTIONS
        }
    } else {
        target.min(MAX_XMUX_CONNECTIONS)
    };
    let max_streams = if concurrency == 0 {
        MAX_XMUX_STREAMS
    } else {
        concurrency.min(MAX_XMUX_STREAMS)
    };
    SessionPoolConfig {
        max_connections,
        max_streams_per_connection: max_streams,
        max_in_flight: (max_connections * max_streams).min(MAX_XMUX_IN_FLIGHT),
        max_migrations: if packet { max_connections.min(16) } else { 0 },
        backpressure: Backpressure::Wait,
        selection: Selection::Random,
        reuse: ReusePolicy {
            max_reuse_times: policy.c_max_reuse_times,
            max_requests: policy.h_max_request_times,
            max_reusable: policy.h_max_reusable_secs,
            eager_fill: target > 0,
        },
    }
}

/// One H3 physical connection adapted to the session carrier boundary.
pub(crate) struct H3Connection {
    inner: H3ClientConnection,
    metrics: Arc<Metrics>,
    packet: bool,
}

impl Drop for H3Connection {
    fn drop(&mut self) {
        self.metrics.record(MetricEvent::XhttpConnectionClosed);
    }
}

impl SessionConnection for H3Connection {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<marmo_transport::BoxStream>> {
        Box::pin(async move {
            if target.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "HTTP/3 carrier does not encode a target",
                ));
            }
            self.inner
                .open_stream()
                .await
                .map_err(|error| io::Error::other(error.to_string()))
        })
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    fn requests(&self) -> u32 {
        self.inner.requests()
    }

    fn is_packet(&self) -> bool {
        self.packet
    }

    fn open_packet<'a>(
        &'a self, poster: Arc<dyn marmo_transport::xhttp::PacketPoster>,
    ) -> BoxFuture<'a, io::Result<marmo_transport::BoxStream>> {
        Box::pin(async move {
            self.inner
                .open_packet(poster)
                .await
                .map_err(|error| io::Error::other(error.to_string()))
        })
    }

    fn send_packet_post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner
                .send_packet_post(session_path, sequence, data)
                .await
                .map_err(|error| io::Error::other(error.to_string()))
        })
    }
}

/// Dials QUIC and performs the H3 handshake for one pool slot.
pub(crate) struct H3Dialer {
    endpoint: QuicClientEndpoint,
    server: Endpoint,
    options: H3ClientOptions,
    dialer: Dialer,
    metrics: Arc<Metrics>,
}

impl SessionDialer<H3Connection> for H3Dialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<H3Connection>> {
        Box::pin(async move {
            let remote = self
                .dialer
                .resolve(&self.server)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let quic = self
                .endpoint
                .connect(remote)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            let connection = H3Client::new(self.options.clone())
                .connect(quic)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            self.metrics.record(MetricEvent::XhttpConnectionOpened);
            Ok(H3Connection {
                inner: connection,
                metrics: Arc::clone(&self.metrics),
                packet: self.options.is_packet_up(),
            })
        })
    }
}

/// One H3 endpoint, its pool, and their shutdown task.
pub(crate) struct H3Transport {
    pool: Arc<H3Pool>,
    endpoint: QuicClientEndpoint,
    token: CancellationToken,
}

/// Inputs for building one H3 transport.
pub(crate) struct H3TransportConfig<'a> {
    pub(crate) server: Endpoint,
    pub(crate) options: H3ClientOptions,
    pub(crate) tls: &'a OutboundTlsConfig,
    pub(crate) dialer: Dialer,
    pub(crate) xmux: Option<XmuxPolicy>,
    pub(crate) metrics: Arc<Metrics>,
}

impl H3Transport {
    /// Builds the endpoint and pool; no connection is dialed yet.
    pub(crate) fn new(
        runtime: Handle, token: CancellationToken, config: H3TransportConfig<'_>,
    ) -> io::Result<Arc<Self>> {
        let H3TransportConfig {
            server,
            options,
            tls,
            dialer,
            xmux,
            metrics,
        } = config;
        let packet = options.is_packet_up();
        let keep_alive = xmux.and_then(XmuxPolicy::h3_keep_alive);
        let config = pool_config(xmux, packet);
        let limit = config.max_connections + config.max_migrations;
        let quic = tls.quic_options(None, QuicCongestion::Cubic, None, keep_alive, None, 128);
        let endpoint =
            QuicClientEndpoint::bind_with_limit(SocketAddr::from(([0, 0, 0, 0], 0)), quic, limit)
                .or_else(|_| {
                    let quic =
                        tls.quic_options(None, QuicCongestion::Cubic, None, keep_alive, None, 128);
                    QuicClientEndpoint::bind_with_limit(
                        SocketAddr::from(([0_u16; 8], 0)),
                        quic,
                        limit,
                    )
                })
                .map_err(|error| io::Error::other(error.to_string()))?;
        let pool_dialer = Arc::new(H3Dialer {
            endpoint: endpoint.clone(),
            server,
            options,
            dialer,
            metrics,
        });
        let pool = H3Pool::new(
            runtime,
            token.child_token(),
            pool_dialer,
            pool_config(xmux, packet),
        );
        Ok(Arc::new(Self {
            pool,
            endpoint,
            token: token.child_token(),
        }))
    }

    /// Opens one XHTTP stream from the pool.
    pub(crate) async fn open(&self) -> io::Result<marmo_transport::BoxStream> {
        self.pool.open_stream(None).await
    }

    /// Starts the pool and endpoint supervisors.
    pub(crate) fn supervisors(self: &Arc<Self>) -> Vec<JoinHandle<()>> {
        let token = self.token.clone();
        let endpoint = self.endpoint.clone();
        vec![
            self.pool.supervisor(),
            tokio::spawn(async move {
                token.cancelled().await;
                endpoint.close();
            }),
        ]
    }
}
