//! Bound listeners, per-connection supervision, and the accept loops.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use marmo_net::Endpoint;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{interval, timeout};
use tokio_util::sync::CancellationToken;

#[cfg(feature = "tls")]
use crate::inbound::trojan;
use crate::inbound::{
    InboundEnv, Policy, http, shadowsocks, shadowsocks_udp, socks5, vless, vmess,
};
use crate::metrics::{MetricEvent, RejectReason, TaskScope};
use crate::observability::{InstrumentFuture, debug_span, log_debug};
use crate::runtime::{Context, Deadline};
use marmo_net::Network;

use super::super::ServeError;
use super::super::wiring::InboundKind;
use super::bound::ConnectionGuard;
use super::common::{reap_finished, record_task_result};

struct TcpInbound {
    tag: Arc<str>,
    kind: InboundKind,
    sniffing: Option<Policy>,
    context: Arc<Context>,
}

pub(super) async fn serve_tcp_inbound(
    tag: Arc<str>, kind: InboundKind, listener: TcpListener, udp: Option<UdpSocket>,
    sniffing: Option<Policy>, context: Arc<Context>,
) -> Result<(), ServeError> {
    let inbound = TcpInbound {
        tag,
        kind,
        sniffing,
        context,
    };
    inbound.serve(listener, udp).await
}

impl TcpInbound {
    async fn serve(&self, listener: TcpListener, udp: Option<UdpSocket>) -> Result<(), ServeError> {
        let token = self.context.supervisor.token();
        let mut connections = JoinSet::new();
        let mut shared = JoinSet::new();
        let mut reap = interval(Duration::from_secs(1));
        self.spawn_udp(&mut shared, udp);
        let fatal = loop {
            reap_finished(
                &mut connections,
                &self.context.metrics,
                TaskScope::Connection,
                Some(&self.tag),
            );
            tokio::select! {
                _ = token.cancelled() => break None,
                _ = reap.tick() => {
                    reap_finished(&mut connections, &self.context.metrics, TaskScope::Connection, Some(&self.tag));
                }
                Some(result) = shared.join_next(), if !shared.is_empty() => {
                    if token.is_cancelled() {
                        break None;
                    }
                    record_task_result(&result, &self.context.metrics, TaskScope::SharedListener, Some(&self.tag));
                    break Some(self.shared_error(result));
                }
                accepted = listener.accept() => {
                    if let Some(error) = self.on_accept(accepted, &mut connections, &token) {
                        break Some(error);
                    }
                }
            }
        };
        self.shutdown(&mut connections, &mut shared).await;
        match fatal {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn spawn_udp(&self, shared: &mut JoinSet<()>, udp: Option<UdpSocket>) {
        let (Some(socket), InboundKind::Shadowsocks { method, key, .. }) = (udp, &self.kind) else {
            return;
        };
        let future = shadowsocks_udp::serve(
            socket,
            Arc::clone(&self.context),
            Arc::clone(&self.tag),
            *method,
            Arc::clone(key),
        );
        let _ = shared.spawn_on(future, &self.context.runtime);
    }

    fn shared_error(&self, result: Result<(), tokio::task::JoinError>) -> ServeError {
        ServeError::Task(match result {
            Ok(()) => "shared UDP listener stopped".into(),
            Err(error) => error.to_string(),
        })
    }

    fn on_accept(
        &self, accepted: io::Result<(TcpStream, SocketAddr)>, connections: &mut JoinSet<()>,
        token: &CancellationToken,
    ) -> Option<ServeError> {
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(error) if retryable_accept(&error) => return None,
            Err(source) => {
                return Some(ServeError::Accept {
                    inbound: self.tag.to_string(),
                    source,
                });
            }
        };
        let protocol = self.kind.protocol_kind();
        let Some(permit) = self.context.supervisor.try_acquire() else {
            self.context
                .metrics
                .record(MetricEvent::ConnectionRejected {
                    inbound: &self.tag,
                    network: Network::Tcp,
                    protocol,
                    reason: RejectReason::MaxConnections,
                });
            log_debug!(
                target: "marmo::inbound",
                inbound = %self.tag,
                network = ?Network::Tcp,
                protocol = ?protocol,
                outcome = "rejected",
                reason = "max_connections",
            );
            drop(stream);
            return None;
        };
        log_debug!(
            target: "marmo::inbound",
            inbound = %self.tag,
            network = ?Network::Tcp,
            protocol = ?protocol,
            outcome = "accepted",
        );
        let span = debug_span!(
            target: "marmo::connection",
            "connection",
            inbound = %self.tag,
            network = ?Network::Tcp,
            protocol = ?protocol,
        );
        self.context
            .metrics
            .record(MetricEvent::ConnectionAccepted {
                inbound: &self.tag,
                network: Network::Tcp,
                protocol,
            });
        let guard = ConnectionGuard::new(
            Arc::clone(&self.context.metrics),
            Arc::clone(&self.tag),
            Network::Tcp,
            protocol,
        );
        let env = InboundEnv {
            source: Endpoint::from(peer),
            context: Arc::clone(&self.context),
            inbound: Arc::clone(&self.tag),
            sniffing: self.sniffing,
            deadline: Deadline::after(
                self.context.limits.handshake_timeout,
                Arc::clone(&self.context.metrics),
            ),
            token: token.child_token(),
        };
        let kind = self.kind.clone();
        let runtime = self.context.runtime.clone();
        let _ = connections.spawn_on(
            async move {
                let _permit = permit;
                let _guard = guard;
                dispatch_connection(kind, stream, env)
                    .instrument_with(span)
                    .await;
            },
            &runtime,
        );
        None
    }

    async fn shutdown(&self, connections: &mut JoinSet<()>, shared: &mut JoinSet<()>) {
        shared.abort_all();
        while let Some(result) = shared.join_next().await {
            record_task_result(
                &result,
                &self.context.metrics,
                TaskScope::SharedListener,
                Some(&self.tag),
            );
        }
        let grace = self.context.limits.shutdown_grace;
        let drain = async { while connections.join_next().await.is_some() {} };
        if timeout(grace, drain).await.is_err() {
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        }
    }
}

fn retryable_accept(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    )
}

async fn dispatch_connection(kind: InboundKind, stream: TcpStream, env: InboundEnv) {
    match kind {
        InboundKind::Socks5 => socks5::handle(stream, env).await,
        InboundKind::Http => http::handle(stream, env).await,
        InboundKind::Shadowsocks {
            method,
            key,
            replay,
        } => shadowsocks::handle(stream, env, method, key, replay).await,
        #[cfg(feature = "tls")]
        InboundKind::Trojan {
            password,
            tls,
            fallback,
        } => trojan::handle(stream, env, tls, password, fallback).await,
        #[cfg(feature = "quic")]
        InboundKind::Tuic { .. } => {}
        #[cfg(feature = "http3")]
        InboundKind::Hysteria2 { .. } => {}
        InboundKind::Vless {
            uuid,
            layers,
            #[cfg(feature = "http2")]
            h2,
            ..
        } => {
            #[cfg(feature = "http2")]
            if let Some(options) = h2 {
                vless::serve_h2(stream, env, uuid, layers, options).await;
                return;
            }
            vless::handle(stream, env, uuid, layers).await;
        }
        InboundKind::Vmess {
            cmd_key,
            replay,
            layers,
            #[cfg(feature = "http2")]
            h2,
            ..
        } => {
            #[cfg(feature = "http2")]
            if let Some(options) = h2 {
                vmess::serve_h2(stream, env, cmd_key, replay, layers, options).await;
                return;
            }
            vmess::handle(stream, env, cmd_key, replay, layers).await;
        }
    }
}
