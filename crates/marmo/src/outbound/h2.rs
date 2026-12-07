//! HTTP/2 connection factory and pool instantiation (ADR-0031, ADR-0043).
//!
//! The pool machinery lives in [`crate::mux::pool`] because QUIC and Mux.Cool
//! reuse it. This module only knows how to dial TCP + TLS, perform the HTTP/2
//! handshake, and adapt the transport connection to the session carrier.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h2::{H2Client, H2ClientConnection, H2ClientOptions};
use marmo_transport::{BoxFuture, BoxStream, Layer};

use crate::direct::Dialer;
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

/// The HTTP/2 outbound pool.
pub(crate) type H2Pool = SessionPool<H2Connection>;

/// Fixed HTTP/2 pool bounds.
pub(crate) fn pool_config() -> SessionPoolConfig {
    SessionPoolConfig {
        max_connections: MAX_CONNECTIONS,
        max_streams_per_connection: MAX_STREAMS,
        max_in_flight: MAX_IN_FLIGHT,
        backpressure: Backpressure::Wait,
        selection: Selection::RoundRobin,
        reuse: ReusePolicy::default(),
    }
}

/// Dials TCP, applies TLS, and performs the HTTP/2 handshake.
pub(crate) struct H2Dialer {
    pub(crate) server: Endpoint,
    pub(crate) options: H2ClientOptions,
    pub(crate) layers: Vec<Arc<dyn Layer>>,
    pub(crate) dialer: Dialer,
}

impl SessionDialer<H2Connection> for H2Dialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<H2Connection>> {
        Box::pin(async move {
            let inner = self.dialer.connect(&self.server).await?;
            let mut stream: BoxStream = Box::new(inner);
            for layer in &self.layers {
                stream = layer.wrap(stream).await.map_err(io::Error::other)?;
            }
            H2Client::new(self.options.clone())
                .handshake(stream)
                .await
                .map(H2Connection)
                .map_err(io::Error::other)
        })
    }
}

/// An HTTP/2 connection adapted to the session carrier boundary.
pub(crate) struct H2Connection(H2ClientConnection);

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
            H2ClientConnection::open_stream(&self.0)
                .await
                .map_err(io::Error::other)
        })
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}
