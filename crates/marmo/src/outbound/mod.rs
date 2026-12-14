//! Outbound adapters and the config-chosen outbound boundary.

use std::io;

use marmo_net::Endpoint;
use marmo_transport::stream::BoxFuture;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::session::{BoxDatagram, Connected};

pub(crate) mod datagram;
pub(crate) mod direct;
pub(crate) mod h2;
pub(crate) mod h3;
pub(crate) mod http_connect;
pub(crate) mod hysteria2;
pub(crate) mod selector;
pub(crate) mod shadowsocks;
pub(crate) mod trojan;
pub(crate) mod tuic;
pub(crate) mod vless;
pub(crate) mod vmess;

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
