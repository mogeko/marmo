//! Shared HTTP/3 inbound stream acceptor for XHTTP (ADR-0040).
//!
//! One accepted QUIC connection carries up to the QUIC stream limit of H3
//! request streams. TLS is terminated by the QUIC endpoint; each stream gets
//! its own handshake deadline, stream permit, and protocol handler.

use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::h3::{H3Error, H3Server, H3ServerOptions};
use marmo_transport::quic::QuicConnection;
use marmo_transport::stream::{BoxFuture, ConnectionLifecycle};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::metrics::{
    Carrier, CloseOutcome, MetricEvent, Metrics, RejectReason, SessionKind, TaskScope,
};
use crate::observability::log_debug;
use crate::runtime::Context;
use crate::runtime::Deadline;

/// One protocol handler for an accepted HTTP/3 stream.
pub(crate) type StreamHandler = dyn Fn(
        marmo_transport::stream::BoxStream,
        Endpoint,
        Deadline,
        CancellationToken,
    ) -> BoxFuture<'static, ()>
    + Send
    + Sync;

/// Serves every XHTTP stream on one HTTP/3 connection.
pub(crate) async fn serve(
    connection: QuicConnection, options: H3ServerOptions, context: Arc<Context>, source: Endpoint,
    handler: Arc<StreamHandler>, token: CancellationToken, inbound: Arc<str>,
) {
    let deadline = Deadline::after(
        context.limits.handshake_timeout,
        Arc::clone(&context.metrics),
    );
    let server = H3Server::new(options);
    let prepared = tokio::select! {
        _ = token.cancelled() => return,
        result = deadline.run(server.accept_connection(connection)) => result,
    };
    let Ok(Ok(mut connection)) = prepared else {
        return;
    };

    let connection_token = token.child_token();
    let mut tasks = JoinSet::new();
    loop {
        while let Some(result) = tasks.try_join_next() {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                context.metrics.record(MetricEvent::TaskPanicked {
                    scope: TaskScope::Connection,
                    inbound: Some(&inbound),
                });
            }
        }
        let next = tokio::select! {
            _ = token.cancelled() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    context.metrics.record(MetricEvent::TaskPanicked { scope: TaskScope::Connection, inbound: Some(&inbound) });
                }
                continue;
            }
            next = connection.accept_stream() => next,
        };
        let Some(result) = next else {
            break;
        };
        let stream = match result {
            Ok(stream) => stream,
            Err(H3Error::Protocol) => continue,
            Err(_) => break,
        };
        let Some(permit) = context.supervisor.try_acquire_session() else {
            context.metrics.record(MetricEvent::SessionRejected {
                inbound: Some(&inbound),
                outbound: None,
                protocol: None,
                carrier: Carrier::Http3,
                kind: SessionKind::Stream,
                reason: RejectReason::SessionBudget,
            });
            log_debug!(
                target: "marmo::session",
                inbound = %inbound,
                carrier = "h3",
                kind = "stream",
                outcome = "rejected",
                reason = "session_budget",
            );
            drop(stream);
            continue;
        };
        context.metrics.record(MetricEvent::SessionAccepted {
            inbound: Some(&inbound),
            outbound: None,
            protocol: None,
            carrier: Carrier::Http3,
            kind: SessionKind::Stream,
        });
        log_debug!(
            target: "marmo::session",
            inbound = %inbound,
            carrier = "h3",
            kind = "stream",
            outcome = "accepted",
        );
        let stream_deadline = Deadline::after(
            context.limits.handshake_timeout,
            Arc::clone(&context.metrics),
        );
        let guard = StreamGuard::new(Arc::clone(&context.metrics), Arc::clone(&inbound));
        let handler = Arc::clone(&handler);
        let task_context = Arc::clone(&context);
        let source = source.clone();
        let stream_token = connection_token.child_token();
        let _ = tasks.spawn_on(
            async move {
                let _permit = permit;
                let _guard = guard;
                handler(stream, source, stream_deadline, stream_token).await;
            },
            &task_context.runtime,
        );
    }

    connection.retire();
    connection_token.cancel();
    while tasks.join_next().await.is_some() {}
    connection.close();
    if tokio::time::timeout(context.limits.shutdown_grace, connection.wait_closed())
        .await
        .is_err()
    {
        connection.abort();
    }
}

/// Records a closed HTTP/3 stream even if its handler future is aborted.
struct StreamGuard {
    metrics: Arc<Metrics>,
    inbound: Arc<str>,
    started: std::time::Instant,
}

impl StreamGuard {
    fn new(metrics: Arc<Metrics>, inbound: Arc<str>) -> Self {
        Self {
            metrics,
            inbound,
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.metrics.record(MetricEvent::SessionClosed {
            inbound: Some(&self.inbound),
            outbound: None,
            protocol: None,
            carrier: Carrier::Http3,
            kind: SessionKind::Stream,
            outcome: CloseOutcome::Normal,
            duration: self.started.elapsed(),
        });
    }
}
