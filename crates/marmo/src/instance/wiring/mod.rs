//! Config-to-runtime wiring.

mod credentials;
mod inbound;
mod outbound;
pub(crate) mod tls;
mod transport;

pub(crate) use self::credentials::shadowsocks_credentials;
#[cfg(feature = "http3")]
pub(crate) use self::inbound::MasqueradeMode;
#[cfg(feature = "http3")]
pub(super) use self::inbound::hysteria2_congestion;
#[cfg(feature = "quic")]
pub(super) use self::inbound::quic_congestion;
pub(crate) use self::inbound::{InboundConfig, InboundKind, InboundSpec};
pub(crate) use self::outbound::{OutboundConfig, OutboundSpec};
#[cfg(feature = "quic")]
pub(crate) use self::tls::OutboundTlsConfig;
#[cfg(feature = "quic")]
pub(crate) use self::tls::QuicSettings;
pub(crate) use self::tls::{InboundTlsConfig, outbound_tls_config};
pub(crate) use self::transport::{
    client_transport, server_transport, transport_default_alpn, transport_required_alpn,
};
