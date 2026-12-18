//! Bound listeners, per-connection supervision, and the accept loops.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::metrics::{CloseOutcome, ProtocolKind};
use marmo_net::Network;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::inbound::Policy;
use crate::metrics::{MetricEvent, Metrics, MetricsSnapshot};

use super::super::wiring::InboundKind;
use super::super::{BoundAddr, BoundInstance, InstanceHandle, ServeError};
use super::dispatch::serve_inbound;
use crate::runtime::Context;
pub(super) struct ConnectionGuard {
    metrics: Arc<Metrics>,
    inbound: Arc<str>,
    network: Network,
    protocol: ProtocolKind,
    started: Instant,
}

impl ConnectionGuard {
    pub(super) fn new(
        metrics: Arc<Metrics>, inbound: Arc<str>, network: Network, protocol: ProtocolKind,
    ) -> Self {
        Self {
            metrics,
            inbound,
            network,
            protocol,
            started: Instant::now(),
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        self.metrics.record(MetricEvent::ConnectionClosed {
            inbound: &self.inbound,
            outbound: None,
            network: self.network,
            protocol: self.protocol,
            outcome: CloseOutcome::Normal,
            duration: elapsed,
        });
        crate::observability::log_debug!(
            target: "marmo::connection",
            inbound = %self.inbound,
            network = ?self.network,
            protocol = ?self.protocol,
            outcome = "normal",
            duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        );
    }
}

/// Aborts outbound background tasks when serving ends or the future is dropped.
#[derive(Default)]
struct BackgroundTasks(Vec<tokio::task::JoinHandle<()>>);

impl BackgroundTasks {
    fn abort_all(&mut self) {
        for task in self.0.drain(..) {
            task.abort();
        }
    }

    /// Waits for pool supervisors to drain, aborting any that exceed `grace`.
    async fn shutdown(&mut self, grace: Duration) {
        let tasks = std::mem::take(&mut self.0);
        let deadline = tokio::time::Instant::now() + grace;
        for mut task in tasks {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if timeout(remaining, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for BackgroundTasks {
    fn drop(&mut self) {
        self.abort_all();
    }
}

pub(crate) enum BoundListener {
    Tcp(TcpListener),
    #[cfg(feature = "quic")]
    Quic(marmo_transport::quic::QuicServerEndpoint),
}

pub(crate) struct BoundInbound {
    pub(crate) tag: Arc<str>,
    pub(crate) kind: InboundKind,
    pub(crate) listener: BoundListener,
    pub(crate) local_addr: SocketAddr,
    pub(crate) udp: Option<UdpSocket>,
    pub(crate) sniffing: Option<Policy>,
}

impl BoundInstance {
    /// Returns the bound address of every listener: TCP per inbound, plus UDP
    /// for protocols that serve both.
    pub fn local_addrs(&self) -> impl Iterator<Item = BoundAddr<'_>> {
        self.inbounds.iter().flat_map(|inbound| {
            let primary = BoundAddr {
                tag: inbound.tag.as_ref(),
                network: match inbound.listener {
                    BoundListener::Tcp(_) => Network::Tcp,
                    #[cfg(feature = "quic")]
                    BoundListener::Quic(_) => Network::Udp,
                },
                addr: inbound.local_addr,
            };
            let udp = inbound
                .udp
                .as_ref()
                .and_then(|socket| socket.local_addr().ok())
                .map(|addr| BoundAddr {
                    tag: inbound.tag.as_ref(),
                    network: Network::Udp,
                    addr,
                });
            std::iter::once(primary).chain(udp)
        })
    }

    /// Returns a cloneable control handle.
    #[must_use]
    pub fn handle(&self) -> InstanceHandle {
        InstanceHandle {
            token: self.supervisor.token(),
            supervisor: Arc::clone(&self.supervisor),
            metrics: Arc::clone(&self.metrics),
            ready: self.ready.subscribe(),
        }
    }

    /// Returns a point-in-time copy of the instance counters.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        let mut snapshot = self.metrics.snapshot();
        self.supervisor.fill_budget_metrics(&mut snapshot);
        snapshot
    }

    /// Accepts until the handle shuts down or a listener fails.
    pub async fn serve(self) -> Result<(), ServeError> {
        let supervisor = Arc::clone(&self.supervisor);
        let runtime = self.runtime.clone();
        let limits = self.limits;
        let dialer = self.dialer;
        let outbound_tags = self.outbound_tags;
        let outbound_protocols = self.outbound_protocols;
        let context = Arc::new(Context {
            runtime: runtime.clone(),
            supervisor: Arc::clone(&supervisor),
            router: self.router,
            metrics: self.metrics,
            process: self.process,
            direct: Arc::new(crate::outbound::direct::DirectOutbound::new(
                dialer.clone(),
                supervisor.outbound_budget(),
            )),
            dialer,
            outbounds: self.outbounds,
            outbound_tags,
            outbound_protocols,
            limits,
        });
        let token = supervisor.token();
        let mut background = BackgroundTasks::default();
        for outbound in &context.outbounds {
            background
                .0
                .extend(outbound.start(&context.runtime, &token));
            if let Some(task) = outbound.start_health(&context.runtime, &token) {
                background.0.push(task);
            }
        }

        let mut tasks = JoinSet::new();
        for inbound in self.inbounds {
            let context = Arc::clone(&context);
            let _ = tasks.spawn_on(serve_inbound(inbound, context), &runtime);
        }
        let _ = self.ready.send_replace(true);
        crate::observability::log_info!(target: "marmo::instance", phase = "ready");
        tokio::task::yield_now().await;

        let mut fatal = None;
        while !tasks.is_empty() {
            tokio::select! {
                _ = token.cancelled() => break,
                result = tasks.join_next() => match result {
                    Some(Ok(Ok(()))) => {}
                    Some(Ok(Err(error))) => {
                        fatal = Some(error);
                        supervisor.cancel();
                        break;
                    }
                    Some(Err(error)) => {
                        fatal = Some(ServeError::Task(error.to_string()));
                        supervisor.cancel();
                        break;
                    }
                    None => break,
                }
            }
        }

        let grace = limits.shutdown_grace;
        crate::observability::log_info!(target: "marmo::instance", phase = "drain");
        supervisor.cancel();
        background.shutdown(grace).await;
        let drain = async { while tasks.join_next().await.is_some() {} };
        let reason = if timeout(grace, drain).await.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            "grace_expired"
        } else {
            "drained"
        };
        crate::observability::log_info!(target: "marmo::instance", phase = "stop", reason);
        let _ = reason;
        match fatal {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Like [`BoundInstance::serve`], but also stops when `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<(), ServeError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let token = self.supervisor.token();
        let serve = self.serve();
        tokio::pin!(serve);
        tokio::select! {
            result = &mut serve => result,
            _ = shutdown => {
                token.cancel();
                serve.await
            }
        }
    }
}
