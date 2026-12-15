//! Outbound adapters and the config-chosen outbound boundary.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::stream::{BoxFuture, Layer};
use tokio::runtime::Handle;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "http2")]
use crate::outbound::h2::H2Pool;
#[cfg(feature = "http3")]
use crate::outbound::h3::H3Transport;
use crate::runtime::{Dialer, OutboundBudget};
use crate::session::{BoxDatagram, Connected};

pub(crate) mod datagram;
pub(crate) mod direct;
#[cfg(feature = "http2")]
pub(crate) mod h2;
#[cfg(feature = "http3")]
pub(crate) mod h3;
pub(crate) mod http_connect;
#[cfg(feature = "http3")]
pub(crate) mod hysteria2;
pub(crate) mod selector;
pub(crate) mod shadowsocks;
#[cfg(feature = "tls")]
pub(crate) mod trojan;
#[cfg(feature = "quic")]
pub(crate) mod tuic;
pub(crate) mod vless;
pub(crate) mod vmess;

/// Inputs shared by an outbound base dial or carrier open.
pub(crate) struct DialRequest<'a> {
    pub(crate) dialer: &'a Dialer,
    pub(crate) server: &'a Endpoint,
    pub(crate) layers: &'a [Arc<dyn Layer>],
    #[cfg(feature = "http2")]
    pub(crate) h2_pool: Option<&'a Arc<H2Pool>>,
    #[cfg(feature = "http3")]
    pub(crate) h3_runtime: Option<&'a Arc<H3Transport>>,
}

/// One outbound chosen from config at runtime.
///
/// Concrete protocol structs implement this boundary; `Context` dispatches
/// through `Arc<dyn Outbound>` instead of matching a central enum
/// (ADR-0017, ADR-0004).
pub(crate) trait Outbound: Send + Sync {
    /// Opens a TCP stream to `target` through this outbound.
    fn connect<'a>(&'a self, target: &'a Endpoint) -> BoxFuture<'a, io::Result<Connected>>;

    /// Opens a datagram path, or `None` when the outbound has no UDP.
    fn connect_datagram<'a>(
        &'a self, target: &'a Endpoint, ipv4: bool,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>>;

    /// Whether this outbound is the direct dialer.
    fn is_direct(&self) -> bool {
        false
    }

    /// Whether every node this outbound may choose can relay UDP directly.
    fn udp_direct(&self) -> bool {
        self.is_direct()
    }

    /// Starts optional background work owned by the instance, such as a mux or
    /// HTTP/2 pool. Called once before the accept loops start.
    fn start(&self, _runtime: &Handle, _token: &CancellationToken) -> Vec<JoinHandle<()>> {
        Vec::new()
    }

    /// Starts an optional health-probe task owned by the instance.
    fn start_health(
        &self, _runtime: &Handle, _token: &CancellationToken,
    ) -> Option<JoinHandle<()>> {
        None
    }
}

/// Acquires one instance outbound physical and logical-session permit.
pub(crate) fn acquire_outbound_permits(
    budgets: &OutboundBudget,
) -> io::Result<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let connection = budgets.try_connection().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "outbound connection limit reached",
        )
    })?;
    let session = budgets.try_session().ok_or_else(|| {
        io::Error::new(io::ErrorKind::WouldBlock, "outbound session limit reached")
    })?;
    Ok((connection, session))
}

/// Wraps a non-pooled datagram association with its outbound permits.
pub(crate) fn guard_outbound_datagram(
    datagram: BoxDatagram, connection: OwnedSemaphorePermit, session: OwnedSemaphorePermit,
) -> BoxDatagram {
    Box::new(datagram::GuardedDatagram::new(
        datagram, connection, session,
    ))
}
