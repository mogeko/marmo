//! Bound listeners, per-connection supervision, and the accept loops.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use marmo_net::Endpoint;
use marmo_transport::quic::{QuicError, QuicServerEndpoint};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};
use tokio_util::sync::CancellationToken;

use crate::inbound::{self, InboundEnv, Policy};
use crate::metrics::{MetricEvent, RejectReason, TaskScope};
use crate::observability::{InstrumentFuture, debug_span, log_debug};
use crate::runtime::Context;
use marmo_net::Network;

use super::super::ServeError;
use super::super::wiring::InboundKind;
use super::bound::ConnectionGuard;
use super::common::reap_finished;

struct QuicInbound {
    tag: Arc<str>,
    kind: InboundKind,
    sniffing: Option<Policy>,
    context: Arc<Context>,
}

pub(super) async fn serve_quic_inbound(
    tag: Arc<str>, kind: InboundKind, endpoint: QuicServerEndpoint, sniffing: Option<Policy>,
    context: Arc<Context>,
) -> Result<(), ServeError> {
    let inbound = QuicInbound {
        tag,
        kind,
        sniffing,
        context,
    };
    inbound.serve(endpoint).await
}

impl QuicInbound {
    async fn serve(&self, endpoint: QuicServerEndpoint) -> Result<(), ServeError> {
        let token = self.context.supervisor.token();
        let mut connections = JoinSet::new();
        let mut reap = interval(Duration::from_secs(1));
        // Accepting includes the QUIC handshake, so the future is pinned and
        // kept across iterations. Dropping it to reap finished tasks would
        // abort a handshake that is in progress.
        let mut accept = Box::pin(endpoint.accept());
        let fatal = loop {
            reap_finished(
                &mut connections,
                &self.context.metrics,
                TaskScope::Connection,
                Some(&self.tag),
            );
            tokio::select! {
                _ = token.cancelled() => break None,
                _ = reap.tick() => reap_finished(&mut connections, &self.context.metrics, TaskScope::Connection, Some(&self.tag)),
                accepted = accept.as_mut() => {
                    match self.on_accept(accepted, &mut connections, &token) {
                        Ok(()) => {}
                        Err(Some(error)) => break Some(error),
                        Err(None) => break None,
                    }
                    accept = Box::pin(endpoint.accept());
                }
            }
        };
        drop(accept);
        self.shutdown(endpoint, &mut connections).await;
        match fatal {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn on_accept(
        &self, accepted: Result<marmo_transport::quic::QuicConnection, QuicError>,
        connections: &mut JoinSet<()>, token: &CancellationToken,
    ) -> Result<(), Option<ServeError>> {
        let protocol = self.kind.protocol_kind();
        let connection = match accepted {
            Ok(connection) => connection,
            Err(QuicError::ConnectionLimit) => {
                self.context
                    .metrics
                    .record(MetricEvent::ConnectionRejected {
                        inbound: &self.tag,
                        network: Network::Udp,
                        protocol,
                        reason: RejectReason::MaxConnections,
                    });
                log_debug!(
                    target: "marmo::inbound",
                    inbound = %self.tag,
                    network = ?Network::Udp,
                    protocol = ?protocol,
                    outcome = "rejected",
                    reason = "connection_limit",
                );
                return Ok(());
            }
            Err(QuicError::Closed) => return Err(None),
            Err(error) => {
                return Err(Some(ServeError::Accept {
                    inbound: self.tag.to_string(),
                    source: io::Error::other(error.to_string()),
                }));
            }
        };
        let Some(permit) = self.context.supervisor.try_acquire() else {
            self.context
                .metrics
                .record(MetricEvent::ConnectionRejected {
                    inbound: &self.tag,
                    network: Network::Udp,
                    protocol,
                    reason: RejectReason::MaxConnections,
                });
            log_debug!(
                target: "marmo::inbound",
                inbound = %self.tag,
                network = ?Network::Udp,
                protocol = ?protocol,
                outcome = "rejected",
                reason = "max_connections",
            );
            connection.close(0, b"connection limit");
            return Ok(());
        };
        self.context
            .metrics
            .record(MetricEvent::ConnectionAccepted {
                inbound: &self.tag,
                network: Network::Udp,
                protocol,
            });
        log_debug!(
            target: "marmo::inbound",
            inbound = %self.tag,
            network = ?Network::Udp,
            protocol = ?protocol,
            outcome = "accepted",
        );
        let span = debug_span!(
            target: "marmo::connection",
            "connection",
            inbound = %self.tag,
            network = ?Network::Udp,
            protocol = ?protocol,
        );
        let env = InboundEnv {
            source: Endpoint::from(connection.remote_address()),
            context: Arc::clone(&self.context),
            inbound: Arc::clone(&self.tag),
            sniffing: self.sniffing,
            deadline: crate::runtime::Deadline::after(
                self.context.limits.handshake_timeout,
                Arc::clone(&self.context.metrics),
            ),
            token: token.child_token(),
        };
        let guard = ConnectionGuard::new(
            Arc::clone(&self.context.metrics),
            Arc::clone(&self.tag),
            Network::Udp,
            protocol,
        );
        let kind = self.kind.clone();
        let runtime = self.context.runtime.clone();
        let _ = connections.spawn_on(
            async move {
                let _permit = permit;
                let _guard = guard;
                dispatch_connection(kind, connection, env)
                    .instrument_with(span)
                    .await;
            },
            &runtime,
        );
        Ok(())
    }

    async fn shutdown(&self, endpoint: QuicServerEndpoint, connections: &mut JoinSet<()>) {
        endpoint.close();
        let grace = self.context.limits.shutdown_grace;
        let drain = async { while connections.join_next().await.is_some() {} };
        if timeout(grace, drain).await.is_err() {
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
        // A peer that vanished after receiving CONNECTION_CLOSE can keep `quinn`
        // draining until its idle timeout. Cap the wait instead of delaying the
        // instance shutdown.
        let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    }
}

async fn dispatch_connection(
    kind: InboundKind, connection: marmo_transport::quic::QuicConnection, env: InboundEnv,
) {
    match kind {
        InboundKind::Tuic {
            credentials,
            auth_timeout,
            ..
        } => inbound::tuic::serve_connection(connection, env, credentials, auth_timeout).await,
        #[cfg(feature = "http3")]
        InboundKind::Hysteria2 {
            auth,
            udp,
            masquerade,
            brutal_rate,
            ..
        } => {
            inbound::hysteria2::serve_connection(
                connection,
                env,
                auth,
                udp,
                masquerade,
                brutal_rate,
            )
            .await;
        }
        #[cfg(feature = "http3")]
        InboundKind::Vless {
            uuid,
            h3: Some(options),
            ..
        } => inbound::vless::serve_h3(connection, env, uuid, options).await,
        #[cfg(feature = "http3")]
        InboundKind::Vmess {
            cmd_key,
            replay,
            h3: Some(options),
            ..
        } => inbound::vmess::serve_h3(connection, env, cmd_key, replay, options).await,
        _ => {}
    }
}
