//! XHTTP H3 outbound connection pool (ADR-0040, ADR-0047).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h3::{H3Client, H3ClientConnection, H3ClientOptions};
use marmo_transport::quic::{QuicClientEndpoint, QuicCongestion, QuicProfile};
use marmo_transport::stream::{BoxFuture, ConnectionLifecycle};
use marmo_transport::xhttp::PacketPost;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::connection::pool::{SessionConnection, SessionDialer, SessionPool, SessionPoolConfig};
use crate::instance::OutboundTlsConfig;
use crate::instance::QuicSettings;
use crate::metrics::{Carrier, CloseOutcome, MetricEvent, Metrics, ProtocolKind};
use crate::runtime::{Dialer, OutboundBudget};

/// The H3 outbound pool.
pub(crate) type H3Pool = SessionPool<H3Connection>;

/// One H3 physical connection adapted to the session carrier boundary.
pub(crate) struct H3Connection {
    inner: H3ClientConnection,
    tag: Arc<str>,
    metrics: Arc<Metrics>,
    packet: bool,
}

impl Drop for H3Connection {
    fn drop(&mut self) {
        self.metrics.record(MetricEvent::PoolConnectionClosed {
            outbound: Some(&self.tag),
            protocol: Some(ProtocolKind::Xhttp),
            carrier: Carrier::Http3,
            outcome: CloseOutcome::Normal,
        });
    }
}

impl SessionConnection for H3Connection {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<marmo_transport::stream::BoxStream>> {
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

    fn retire(&self) {
        ConnectionLifecycle::retire(&self.inner);
    }

    fn close(&self) {
        ConnectionLifecycle::close(&self.inner);
    }

    fn abort(&self) {
        ConnectionLifecycle::abort(&self.inner);
    }

    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.inner.wait_closed().await;
        })
    }

    fn is_closed(&self) -> bool {
        ConnectionLifecycle::is_closed(&self.inner)
    }

    fn requests(&self) -> u32 {
        self.inner.requests()
    }

    fn is_packet(&self) -> bool {
        self.packet
    }

    fn open_packet<'a>(
        &'a self, poster: Arc<dyn marmo_transport::xhttp::PacketPoster>,
    ) -> BoxFuture<'a, io::Result<marmo_transport::stream::BoxStream>> {
        Box::pin(async move {
            self.inner
                .open_packet(poster)
                .await
                .map_err(|error| io::Error::other(error.to_string()))
        })
    }

    fn send_packet_post<'a>(&'a self, post: PacketPost<'a>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner
                .send_packet_post(post)
                .await
                .map_err(|error| io::Error::other(error.to_string()))
        })
    }
}

/// Dials QUIC and performs the H3 handshake for one pool slot.
pub(crate) struct H3Dialer {
    tag: Arc<str>,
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
            self.metrics.record(MetricEvent::PoolConnectionOpened {
                outbound: Some(&self.tag),
                protocol: Some(ProtocolKind::Xhttp),
                carrier: Carrier::Http3,
            });
            Ok(H3Connection {
                inner: connection,
                tag: Arc::clone(&self.tag),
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
    pub(crate) tag: Arc<str>,
    pub(crate) server: Endpoint,
    pub(crate) options: H3ClientOptions,
    pub(crate) tls: &'a OutboundTlsConfig,
    pub(crate) dialer: Dialer,
    pub(crate) pool: SessionPoolConfig,
    pub(crate) keep_alive: Option<std::time::Duration>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) budgets: OutboundBudget,
}

impl H3Transport {
    /// Builds the endpoint and pool; no connection is dialed yet.
    pub(crate) fn new(
        runtime: Handle, token: CancellationToken, config: H3TransportConfig<'_>,
    ) -> io::Result<Arc<Self>> {
        let H3TransportConfig {
            tag,
            server,
            options,
            tls,
            dialer,
            pool: config,
            keep_alive,
            metrics,
            budgets,
        } = config;
        let limit = config.max_connections + config.max_migrations;
        let quic = tls.quic_options(QuicSettings::client(
            None,
            QuicCongestion::Cubic,
            None,
            keep_alive,
            None,
            QuicProfile::XhttpH3,
        ));
        let endpoint =
            QuicClientEndpoint::bind_with_limit(SocketAddr::from(([0, 0, 0, 0], 0)), quic, limit)
                .or_else(|_| {
                    let quic = tls.quic_options(QuicSettings::client(
                        None,
                        QuicCongestion::Cubic,
                        None,
                        keep_alive,
                        None,
                        QuicProfile::XhttpH3,
                    ));
                    QuicClientEndpoint::bind_with_limit(
                        SocketAddr::from(([0_u16; 8], 0)),
                        quic,
                        limit,
                    )
                })
                .map_err(|error| io::Error::other(error.to_string()))?;
        let pool_dialer = Arc::new(H3Dialer {
            tag,
            endpoint: endpoint.clone(),
            server,
            options,
            dialer,
            metrics,
        });
        let pool = H3Pool::new_with_budgets(
            runtime,
            token.child_token(),
            pool_dialer,
            config,
            Some(budgets),
        );
        Ok(Arc::new(Self {
            pool,
            endpoint,
            token: token.child_token(),
        }))
    }

    /// Opens one XHTTP stream from the pool.
    pub(crate) async fn open(&self) -> io::Result<marmo_transport::stream::BoxStream> {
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
