//! Runtime execution context shared by listeners and outbound adapters.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::relay::{RelayCounters, RelayError, RelayOptions, relay_with_counters};
use marmo_transport::stream::BoxStream;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

use crate::metrics::{MetricEvent, Metrics};
use crate::outbound::Outbound;
use crate::provider::process::{ProcessRequest, ProcessRuntime};
use crate::routing::{Action, Metadata, Router};
use crate::runtime::Dialer;
use crate::runtime::RuntimeLimits;
use crate::runtime::Supervisor;
use crate::session::{BoxDatagram, Connected};

pub(crate) struct Context {
    pub(crate) runtime: Handle,
    pub(crate) supervisor: Arc<Supervisor>,
    pub(crate) router: Arc<Router>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) process: Option<Arc<ProcessRuntime>>,
    pub(crate) direct: Arc<dyn Outbound>,
    pub(crate) dialer: Dialer,
    pub(crate) outbounds: Vec<Arc<dyn Outbound>>,
    pub(crate) limits: RuntimeLimits,
}

impl Context {
    pub(crate) async fn route(&self, mut metadata: Metadata<'_>) -> Action {
        if self.router.needs_process()
            && metadata.process.is_none()
            && let Some(process) = self.process.as_ref()
        {
            let request = ProcessRequest {
                network: metadata.network,
                source: metadata.source.clone(),
                destination: metadata.destination.clone(),
            };
            metadata.process = process.lookup(&self.runtime, request).await;
        }
        self.router.route(&metadata)
    }

    pub(crate) fn udp_direct(&self, action: Action) -> bool {
        match action {
            Action::Direct => self.direct.udp_direct(),
            Action::Route(id) => self
                .outbounds
                .get(id.index() as usize)
                .is_some_and(|outbound| outbound.udp_direct()),
            Action::Reject(_) => false,
        }
    }

    pub(crate) async fn connect(&self, action: Action, target: &Endpoint) -> io::Result<Connected> {
        match action {
            Action::Direct => self.direct.connect(target).await,
            Action::Route(id) => match self.outbounds.get(id.index() as usize) {
                Some(outbound) => outbound.connect(target).await,
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "outbound id is out of range",
                )),
            },
            Action::Reject(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "route rejected the connection",
            )),
        }
    }

    /// Relays a TCP pair with the instance limits and cancellation.
    pub(crate) async fn relay_streams(
        &self, client: BoxStream, remote: BoxStream, token: &CancellationToken,
    ) {
        let options = RelayOptions {
            idle_timeout: self.limits.idle_timeout,
            uplink_grace: self.limits.uplink_grace,
            downlink_grace: self.limits.downlink_grace,
        };
        let counters = Arc::new(RelayCounters::default());
        let result = tokio::select! {
            _ = token.cancelled() => None,
            result = relay_with_counters(
                client,
                remote,
                options,
                Arc::clone(&counters),
            ) => Some(result),
        };
        let stats = counters.snapshot();
        if stats.client_to_remote != 0 || stats.remote_to_client != 0 {
            self.metrics.record(MetricEvent::BytesRelayed {
                client_to_remote: stats.client_to_remote,
                remote_to_client: stats.remote_to_client,
            });
        }
        if let Some(Err(RelayError::Idle | RelayError::HalfClose)) = result {
            self.metrics.record(MetricEvent::RelayTimeout);
        }
    }

    /// Opens a datagram path for `action`, or `None` when it has no UDP.
    ///
    /// `target` seeds protocols whose association header carries a
    /// destination, such as Trojan UDP ASSOCIATE.
    pub(crate) async fn udp_outbound(
        &self, action: Action, ipv4: bool, target: &Endpoint,
    ) -> io::Result<Option<BoxDatagram>> {
        match action {
            Action::Direct => self.direct.connect_datagram(target, ipv4).await,
            Action::Route(id) => match self.outbounds.get(id.index() as usize) {
                Some(outbound) => outbound.connect_datagram(target, ipv4).await,
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "outbound id is out of range",
                )),
            },
            Action::Reject(_) => Ok(None),
        }
    }
}
