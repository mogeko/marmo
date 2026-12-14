//! Inbound protocol handshakes.

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use marmo_net::Endpoint;

use crate::runtime::{Context, Deadline};

pub(crate) mod h2;
pub(crate) mod h3;
pub(crate) mod http;
pub(crate) mod hysteria2;
pub(crate) mod mux;
pub(crate) mod shadowsocks;
pub(crate) mod shadowsocks_udp;
pub(crate) mod sniff;
pub(crate) mod socks5;
pub(crate) mod trojan;
pub(crate) mod tuic;
pub(crate) mod vless;
pub(crate) mod vmess;

pub(crate) use self::sniff::Policy;

/// Per-connection listener and lifecycle state shared by inbound handlers.
#[derive(Clone)]
pub(crate) struct InboundEnv {
    pub(crate) source: Endpoint,
    pub(crate) context: Arc<Context>,
    pub(crate) inbound: Arc<str>,
    pub(crate) sniffing: Option<Policy>,
    pub(crate) deadline: Deadline,
    pub(crate) token: CancellationToken,
}
