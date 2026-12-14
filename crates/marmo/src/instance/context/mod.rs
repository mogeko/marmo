//! Compiled inbound and outbound state shared by the lifecycle.

mod auth;
mod inbound;
mod outbound;
mod runtime;
mod transport;

pub(crate) use self::auth::{Hysteria2AuthState, TuicCredentials};
pub(crate) use self::inbound::{
    InboundConfig, InboundKind, InboundSpec, InboundTlsConfig, MasqueradeMode,
};
pub(crate) use self::outbound::{OutboundConfig, OutboundSpec, OutboundTlsConfig};
pub(crate) use self::runtime::Context;

pub(super) use self::inbound::{hysteria2_congestion, quic_congestion};
pub(crate) use self::outbound::outbound_tls_config;
pub(crate) use self::transport::{client_transport, server_transport, transport_default_alpn};
