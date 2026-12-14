//! Bound listeners, per-connection supervision, and the accept loops.

use std::sync::Arc;

use super::super::ServeError;
use super::bound::{BoundInbound, BoundListener};
#[cfg(feature = "quic")]
use super::quic::serve_quic_inbound;
use super::tcp::serve_tcp_inbound;
use crate::runtime::Context;
pub(super) async fn serve_inbound(
    inbound: BoundInbound, context: Arc<Context>,
) -> Result<(), ServeError> {
    let BoundInbound {
        tag,
        kind,
        listener,
        local_addr: _,
        udp,
        sniffing,
    } = inbound;
    match listener {
        BoundListener::Tcp(listener) => {
            serve_tcp_inbound(tag, kind, listener, udp, sniffing, context).await
        }
        #[cfg(feature = "quic")]
        BoundListener::Quic(endpoint) => {
            serve_quic_inbound(tag, kind, endpoint, sniffing, context).await
        }
    }
}
