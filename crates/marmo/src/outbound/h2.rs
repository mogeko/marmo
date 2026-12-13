//! HTTP/2 connection factory and pool instantiation (ADR-0031, ADR-0043).
//!
//! The pool machinery lives in [`crate::mux::pool`] because QUIC and Mux.Cool
//! reuse it. This module only knows how to dial TCP + TLS, perform the HTTP/2
//! handshake, and adapt the transport connection to the session carrier.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h2::{H2Client, H2ClientConnection, H2ClientOptions, H2Mode};
use marmo_transport::{BoxFuture, BoxStream, Layer};

use crate::config::XmuxPolicy;
use crate::direct::Dialer;
use crate::metrics::{MetricEvent, Metrics};
use crate::mux::pool::{
    Backpressure, ReusePolicy, Selection, SessionConnection, SessionDialer, SessionPool,
    SessionPoolConfig,
};

/// Physical HTTP/2 connections per outbound.
const MAX_CONNECTIONS: usize = 4;
/// Concurrent streams per HTTP/2 connection.
const MAX_STREAMS: usize = 16;
/// Logical streams in flight per outbound.
const MAX_IN_FLIGHT: usize = MAX_CONNECTIONS * MAX_STREAMS;
/// Safety cap when XMUX leaves the connection target open.
const MAX_XMUX_CONNECTIONS: usize = 16;
/// XMUX per-connection session cap.
const MAX_XMUX_STREAMS: usize = 64;
/// XMUX in-flight cap.
const MAX_XMUX_IN_FLIGHT: usize = 256;

/// The HTTP/2 outbound pool.
pub(crate) type H2Pool = SessionPool<H2Connection>;

/// HTTP/2 pool bounds, optionally overridden by XMUX.
pub(crate) fn pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: MAX_CONNECTIONS,
            max_streams_per_connection: MAX_STREAMS,
            max_in_flight: MAX_IN_FLIGHT,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
            reuse: ReusePolicy::default(),
        };
    };
    let target = usize::try_from(policy.sample_connections()).unwrap_or(0);
    let concurrency = usize::try_from(policy.sample_concurrency()).unwrap_or(0);
    let max_connections = if target == 0 {
        if concurrency > 0 {
            MAX_XMUX_CONNECTIONS
        } else {
            1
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

/// Dials TCP, applies TLS, and performs the HTTP/2 handshake.
pub(crate) struct H2Dialer {
    pub(crate) server: Endpoint,
    pub(crate) options: H2ClientOptions,
    pub(crate) layers: Vec<Arc<dyn Layer>>,
    pub(crate) dialer: Dialer,
    pub(crate) metrics: Arc<Metrics>,
}

impl SessionDialer<H2Connection> for H2Dialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<H2Connection>> {
        Box::pin(async move {
            let inner = self.dialer.connect(&self.server).await?;
            let mut stream: BoxStream = Box::new(inner);
            for layer in &self.layers {
                stream = layer.wrap(stream).await.map_err(io::Error::other)?;
            }
            let connection = H2Client::new(self.options.clone())
                .handshake(stream)
                .await
                .map_err(io::Error::other)?;
            let counted = matches!(&self.options.mode, H2Mode::Xhttp(_));
            if counted {
                self.metrics.record(MetricEvent::XhttpConnectionOpened);
            }
            Ok(H2Connection {
                inner: connection,
                metrics: counted.then(|| Arc::clone(&self.metrics)),
                packet: self.options.is_packet_up(),
            })
        })
    }
}

/// An HTTP/2 connection adapted to the session carrier boundary.
pub(crate) struct H2Connection {
    inner: H2ClientConnection,
    metrics: Option<Arc<Metrics>>,
    packet: bool,
}

impl Drop for H2Connection {
    fn drop(&mut self) {
        if let Some(metrics) = &self.metrics {
            metrics.record(MetricEvent::XhttpConnectionClosed);
        }
    }
}

impl SessionConnection for H2Connection {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            if target.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "HTTP/2 carrier does not encode a target",
                ));
            }
            H2ClientConnection::open_stream(&self.inner)
                .await
                .map_err(io::Error::other)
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
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            self.inner
                .open_packet(poster)
                .await
                .map_err(io::Error::other)
        })
    }

    fn send_packet_post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            self.inner
                .send_packet(session_path, sequence, data)
                .await
                .map_err(io::Error::other)
        })
    }
}
