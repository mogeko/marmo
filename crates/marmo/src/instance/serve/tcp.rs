//! Bound listeners, per-connection supervision, and the accept loops.

use std::io;
use std::sync::Arc;

use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};

use crate::inbound::Policy;
use crate::inbound::{self, http, socks5};
use crate::metrics::MetricEvent;
use crate::runtime::Deadline;

use super::super::ServeError;
use super::super::wiring::InboundKind;
use super::bound::ConnectionGuard;
use super::common::{reap_finished, record_task_result};
use crate::runtime::Context;
pub(super) async fn serve_tcp_inbound(
    tag: Arc<str>, kind: InboundKind, listener: TcpListener, mut udp: Option<UdpSocket>,
    sniffing: Option<Policy>, context: Arc<Context>,
) -> Result<(), ServeError> {
    let token = context.supervisor.token();
    let mut connections = JoinSet::new();
    let mut shared = JoinSet::new();
    let mut reap = interval(Duration::from_secs(1));
    let mut fatal = None;
    let runtime = context.runtime.clone();

    if let Some(socket) = udp.take()
        && let InboundKind::Shadowsocks { method, key, .. } = &kind
    {
        let udp_context = Arc::clone(&context);
        let tag = Arc::clone(&tag);
        let (method, key) = (*method, Arc::clone(key));
        let _ = shared.spawn_on(
            inbound::shadowsocks_udp::serve(socket, udp_context, tag, method, key),
            &runtime,
        );
    }

    loop {
        reap_finished(&mut connections, &context.metrics);
        tokio::select! {
            _ = token.cancelled() => break,
            _ = reap.tick() => {
                reap_finished(&mut connections, &context.metrics);
            }
            Some(result) = shared.join_next(), if !shared.is_empty() => {
                if token.is_cancelled() {
                    break;
                }
                record_task_result(&result, &context.metrics);
                fatal = Some(ServeError::Task(match result {
                    Ok(()) => "shared UDP listener stopped".into(),
                    Err(error) => error.to_string(),
                }));
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(source) => {
                        fatal = Some(ServeError::Accept {
                            inbound: tag.to_string(),
                            source,
                        });
                        break;
                    }
                };

                let Some(permit) = context.supervisor.try_acquire() else {
                    context.metrics.record(MetricEvent::ConnectionRejected);
                    drop(stream);
                    continue;
                };
                context.metrics.record(MetricEvent::ConnectionAccepted);
                let tag = Arc::clone(&tag);
                let kind = kind.clone();
                let task_context = Arc::clone(&context);
                let deadline = Deadline::after(
                    context.limits.handshake_timeout,
                    Arc::clone(&context.metrics),
                );
                let guard = ConnectionGuard(Arc::clone(&context.metrics));
                let runtime = context.runtime.clone();
                let _ = connections.spawn_on(async move {
                    let _permit = permit;
                    let _guard = guard;
                    match kind {
                        InboundKind::Socks5 => {
                            socks5::handle(stream, task_context, tag, sniffing, deadline).await;
                        }
                        InboundKind::Http => {
                            http::handle(stream, task_context, tag, sniffing, deadline).await;
                        }
                        InboundKind::Shadowsocks {
                            method,
                            key,
                            replay,
                        } => {
                            inbound::shadowsocks::handle(
                                stream,
                                task_context,
                                tag,
                                method,
                                key,
                                replay,
                                sniffing,
                                deadline,
                            )
                            .await;
                        }
                        InboundKind::Trojan {
                            password,
                            tls,
                            fallback,
                        } => {
                            inbound::trojan::handle(
                                stream,
                                task_context,
                                tag,
                                tls,
                                password,
                                fallback,
                                sniffing,
                                deadline,
                            )
                            .await;
                        }
                        InboundKind::Tuic { .. } | InboundKind::Hysteria2 { .. } => {}
                        InboundKind::Vless {
                            uuid, layers, h2, ..
                        } => {
                            if let Some(options) = h2 {
                                inbound::vless::serve_h2(
                                    stream,
                                    task_context,
                                    tag,
                                    uuid,
                                    layers,
                                    options,
                                    sniffing,
                                    deadline,
                                )
                                .await;
                            } else {
                                inbound::vless::handle(
                                    stream,
                                    task_context,
                                    tag,
                                    uuid,
                                    layers,
                                    sniffing,
                                    deadline,
                                )
                                .await;
                            }
                        }
                        InboundKind::Vmess {
                            cmd_key,
                            replay,
                            layers,
                            h2,
                            ..
                        } => {
                            if let Some(options) = h2 {
                                inbound::vmess::serve_h2(
                                    stream,
                                    task_context,
                                    tag,
                                    cmd_key,
                                    replay,
                                    layers,
                                    options,
                                    sniffing,
                                    deadline,
                                )
                                .await;
                            } else {
                                inbound::vmess::handle(
                                    stream,
                                    task_context,
                                    tag,
                                    cmd_key,
                                    replay,
                                    layers,
                                    sniffing,
                                    deadline,
                                )
                                .await;
                            }
                        }
                    }
                }, &runtime);
            }
        }
    }

    shared.abort_all();
    while let Some(result) = shared.join_next().await {
        record_task_result(&result, &context.metrics);
    }

    let grace = context.limits.shutdown_grace;
    let drain = async { while connections.join_next().await.is_some() {} };
    if timeout(grace, drain).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    match fatal {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
