//! Runtime execution context shared by listeners and outbound adapters.

use std::io;
use std::sync::Arc;

use marmo_net::{Endpoint, Network};
use marmo_transport::relay::{RelayCounters, RelayError, RelayOptions};
use marmo_transport::stream::BoxStream;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

use crate::metrics::{MetricEvent, Metrics, OutboundFailureReason, ProtocolKind, RouteDecision};
use crate::observability::log_debug;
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
    pub(crate) outbound_tags: Vec<Arc<str>>,
    pub(crate) outbound_protocols: Vec<ProtocolKind>,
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
        let (action, matched) = self.router.route_with_match(&metadata);
        let outbound = self.outbound_tag(action);
        let decision = match action {
            Action::Reject(_) => RouteDecision::Rejected,
            _ if matched => RouteDecision::Rule,
            _ => RouteDecision::Final,
        };
        self.metrics.record(MetricEvent::RouteDecision {
            rule: None,
            outbound,
            decision,
        });
        log_debug!(
            target: "marmo::routing",
            outbound = outbound.unwrap_or("-"),
            decision = ?decision,
        );
        action
    }

    pub(crate) fn outbound_tag(&self, action: Action) -> Option<&str> {
        match action {
            Action::Route(id) => self.outbound_tags.get(id.index() as usize).map(Arc::as_ref),
            _ => None,
        }
    }

    fn outbound_meta(&self, action: Action) -> Option<(Arc<str>, ProtocolKind)> {
        match action {
            Action::Route(id) => {
                let index = id.index() as usize;
                Some((
                    Arc::clone(self.outbound_tags.get(index)?),
                    *self.outbound_protocols.get(index)?,
                ))
            }
            Action::Direct => Some((Arc::from("direct"), ProtocolKind::Direct)),
            Action::Reject(_) => None,
        }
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
        let meta = self.outbound_meta(action);
        let result = match action {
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
        };
        if result.is_err()
            && let Some((outbound, protocol)) = meta
        {
            self.metrics.record(MetricEvent::OutboundDialFailed {
                outbound: &outbound,
                protocol,
                reason: OutboundFailureReason::ConnectFailed,
            });
            log_debug!(
                target: "marmo::outbound",
                outbound = %outbound,
                protocol = ?protocol,
                attempt = "connect",
                outcome = "failed",
                error_kind = "connect_failed",
            );
        }
        result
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
            result = options
                .counters(Arc::clone(&counters))
                .run(client, remote) => Some(result),
        };
        let stats = counters.snapshot();
        if stats.client_to_remote != 0 || stats.remote_to_client != 0 {
            self.metrics.record(MetricEvent::BytesRelayed {
                inbound: None,
                outbound: None,
                client_to_remote: stats.client_to_remote,
                remote_to_client: stats.remote_to_client,
            });
        }
        if let Some(Err(RelayError::Idle | RelayError::HalfClose)) = result {
            self.metrics.record(MetricEvent::RelayTimeout {
                inbound: None,
                outbound: None,
                network: Network::Tcp,
            });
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
