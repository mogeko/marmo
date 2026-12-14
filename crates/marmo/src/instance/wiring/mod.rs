//! Config-to-runtime wiring.

mod credentials;
mod inbound;
mod outbound;
pub(crate) mod tls;
mod transport;

pub(crate) use self::credentials::shadowsocks_credentials;
pub(crate) use self::inbound::{InboundConfig, InboundKind, InboundSpec, MasqueradeMode};
pub(super) use self::inbound::{hysteria2_congestion, quic_congestion};
pub(crate) use self::outbound::{OutboundConfig, OutboundSpec};
pub(crate) use self::tls::{InboundTlsConfig, OutboundTlsConfig, outbound_tls_config};
pub(crate) use self::transport::{client_transport, server_transport, transport_default_alpn};
