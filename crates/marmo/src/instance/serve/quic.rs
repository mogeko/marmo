//! Bound listeners, per-connection supervision, and the accept loops.

use std::io;
use std::sync::Arc;

use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{interval, timeout};

use crate::inbound::Policy;
use crate::inbound::{self};
use crate::metrics::MetricEvent;

use super::super::ServeError;
use super::super::wiring::InboundKind;
use super::bound::ConnectionGuard;
use super::common::reap_finished;
use crate::runtime::Context;
pub(super) async fn serve_quic_inbound(
    tag: Arc<str>, kind: InboundKind, endpoint: marmo_transport::quic::QuicServerEndpoint,
    sniffing: Option<Policy>, context: Arc<Context>,
) -> Result<(), ServeError> {
    let token = context.supervisor.token();
    let mut connections = JoinSet::new();
    let mut reap = interval(Duration::from_secs(1));
    let mut fatal = None;
    let runtime = context.runtime.clone();
    // Accepting includes the QUIC handshake, so the future is pinned and kept
    // across iterations. Dropping it to reap finished tasks would abort a
    // handshake that is in progress.
    let mut accept = Box::pin(endpoint.accept());

    loop {
        reap_finished(&mut connections, &context.metrics);
        tokio::select! {
            _ = token.cancelled() => break,
            _ = reap.tick() => {
                reap_finished(&mut connections, &context.metrics);
            }
            accepted = accept.as_mut() => {
                match accepted {
                    Ok(connection) => {
                        if let Some(permit) = context.supervisor.try_acquire() {
                            context.metrics.record(MetricEvent::ConnectionAccepted);
                            let task_tag = Arc::clone(&tag);
                            let task_context = Arc::clone(&context);
                            let guard = ConnectionGuard(Arc::clone(&context.metrics));
                            let connection_token = token.child_token();
                            let connection_kind = kind.clone();
                            let _ = connections.spawn_on(async move {
                                let _permit = permit;
                                let _guard = guard;
                                match connection_kind {
                                    InboundKind::Tuic {
                                        credentials,
                                        auth_timeout,
                                        ..
                                    } => {
                                        inbound::tuic::serve_connection(
                                            connection,
                                            task_context,
                                            task_tag,
                                            credentials,
                                            auth_timeout,
                                            sniffing,
                                            connection_token,
                                        )
                                        .await;
                                    }
                                    InboundKind::Hysteria2 {
                                        auth,
                                        udp,
                                        masquerade,
                                        brutal_rate,
                                        ..
                                    } => {
                                        inbound::hysteria2::serve_connection(
                                            connection,
                                            task_context,
                                            task_tag,
                                            auth,
                                            udp,
                                            masquerade,
                                            brutal_rate,
                                            connection_token,
                                        )
                                        .await;
                                    }
                                    InboundKind::Vless {
                                        uuid,
                                        h3: Some(options),
                                        ..
                                    } => {
                                        inbound::vless::serve_h3(
                                            connection,
                                            task_context,
                                            task_tag,
                                            uuid,
                                            options,
                                            sniffing,
                                            connection_token,
                                        )
                                        .await;
                                    }
                                    InboundKind::Vmess {
                                        cmd_key,
                                        replay,
                                        h3: Some(options),
                                        ..
                                    } => {
                                        inbound::vmess::serve_h3(
                                            connection,
                                            task_context,
                                            task_tag,
                                            cmd_key,
                                            replay,
                                            options,
                                            sniffing,
                                            connection_token,
                                        )
                                        .await;
                                    }
                                    _ => {}
                                }
                            }, &runtime);
                        } else {
                            context.metrics.record(MetricEvent::ConnectionRejected);
                            connection.close(0, b"connection limit");
                        }
                    }
                    Err(marmo_transport::quic::QuicError::ConnectionLimit) => {
                        context.metrics.record(MetricEvent::ConnectionRejected);
                    }
                    Err(marmo_transport::quic::QuicError::Closed) => break,
                    Err(error) => {
                        fatal = Some(ServeError::Accept {
                            inbound: tag.to_string(),
                            source: io::Error::other(error.to_string()),
                        });
                        break;
                    }
                }
                accept = Box::pin(endpoint.accept());
            }
        }
    }

    endpoint.close();
    let grace = context.limits.shutdown_grace;
    let drain = async { while connections.join_next().await.is_some() {} };
    if timeout(grace, drain).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    // A peer that vanished after receiving CONNECTION_CLOSE can keep `quinn`
    // draining until its idle timeout. Cap the wait instead of delaying the
    // instance shutdown.
    let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    match fatal {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
