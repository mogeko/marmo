//! HTTP/2 connection factory and pool instantiation (ADR-0031, ADR-0043).
//!
//! The pool machinery lives in [`crate::connection::pool`] because QUIC and Mux.Cool
//! reuse it. This module only knows how to dial TCP + TLS, perform the HTTP/2
//! handshake, and adapt the transport connection to the session carrier.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h2::{H2Client, H2ClientConnection, H2ClientOptions, H2Mode};
use marmo_transport::stream::{BoxFuture, BoxStream, ConnectionLifecycle, Layer};
use marmo_transport::xhttp::PacketPost;

use crate::connection::pool::{SessionConnection, SessionDialer, SessionPool};
use crate::metrics::{Carrier, CloseOutcome, MetricEvent, Metrics, ProtocolKind};
use crate::runtime::Dialer;

/// The HTTP/2 outbound pool.
pub(crate) type H2Pool = SessionPool<H2Connection>;

/// Dials TCP, applies TLS, and performs the HTTP/2 handshake.
pub(crate) struct H2Dialer {
    pub(crate) tag: Arc<str>,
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
                self.metrics.record(MetricEvent::PoolConnectionOpened {
                    outbound: Some(&self.tag),
                    protocol: Some(ProtocolKind::Xhttp),
                    carrier: Carrier::Http2,
                });
            }
            Ok(H2Connection {
                inner: connection,
                tag: Arc::clone(&self.tag),
                metrics: counted.then(|| Arc::clone(&self.metrics)),
                packet: self.options.is_packet_up(),
            })
        })
    }
}

/// An HTTP/2 connection adapted to the session carrier boundary.
pub(crate) struct H2Connection {
    inner: H2ClientConnection,
    tag: Arc<str>,
    metrics: Option<Arc<Metrics>>,
    packet: bool,
}

impl Drop for H2Connection {
    fn drop(&mut self) {
        if let Some(metrics) = &self.metrics {
            metrics.record(MetricEvent::PoolConnectionClosed {
                outbound: Some(&self.tag),
                protocol: Some(ProtocolKind::Xhttp),
                carrier: Carrier::Http2,
                outcome: CloseOutcome::Normal,
            });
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
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            self.inner
                .open_packet(poster)
                .await
                .map_err(io::Error::other)
        })
    }

    fn send_packet_post<'a>(&'a self, post: PacketPost<'a>) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.inner.send_packet(post).await.map_err(io::Error::other) })
    }
}
