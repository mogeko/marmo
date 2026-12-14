//! HTTP/2 connection factory and pool instantiation (ADR-0031, ADR-0043).
//!
//! The pool machinery lives in [`crate::connection::pool`] because QUIC and Mux.Cool
//! reuse it. This module only knows how to dial TCP + TLS, perform the HTTP/2
//! handshake, and adapt the transport connection to the session carrier.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h2::{H2Client, H2ClientConnection, H2ClientOptions, H2Mode};
use marmo_transport::stream::{BoxFuture, BoxStream, Layer};

use crate::connection::pool::{SessionConnection, SessionDialer, SessionPool};
use crate::metrics::{MetricEvent, Metrics};
use crate::runtime::Dialer;

/// The HTTP/2 outbound pool.
pub(crate) type H2Pool = SessionPool<H2Connection>;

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
