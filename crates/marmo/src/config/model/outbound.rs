//! Validated outbound values.

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::Method as SsMethod;

use super::super::secret::SecretString;
use super::super::{
    Bandwidth, CongestionControl, HealthCheck, Hysteria2Congestion, Mux, Strategy, StreamTransport,
    Tls, UdpRelayMode, VmessSecurity,
};
use super::auth::Obfs;

/// A validated outbound or selector.
///
/// Construct one through [`crate::config::ConfigBuilder::outbound`].
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Outbound {
    /// Direct dial.
    Direct {
        /// Unique, non-empty tag.
        tag: String,
    },
    /// HTTP CONNECT.
    Http {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
    },
    /// Outbound selector.
    Selector {
        /// Unique, non-empty tag.
        tag: String,
        /// Member tags in preference order.
        nodes: Vec<String>,
        /// Selection strategy.
        strategy: Strategy,
        /// Optional health check.
        health_check: Option<HealthCheck>,
    },
    /// Shadowsocks 2022.
    Shadowsocks {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// AEAD method.
        method: SsMethod,
        /// Base64 PSK; redacted and zeroized.
        password: SecretString,
    },
    /// Trojan over TLS.
    Trojan {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// Authentication password; redacted and zeroized.
        password: SecretString,
        /// TLS client settings.
        tls: Tls,
    },
    /// TUIC v5 over QUIC.
    Tuic {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// Client UUID.
        uuid: Uuid,
        /// Authentication password; redacted and zeroized.
        password: SecretString,
        /// TLS client settings.
        tls: Tls,
        /// QUIC congestion controller.
        congestion_control: CongestionControl,
        /// UDP carriage mode.
        udp_relay_mode: UdpRelayMode,
        /// Heartbeat interval in seconds; `0` disables it.
        heartbeat_s: u16,
        /// Connection pooling.
        mux: Mux,
    },
    /// Hysteria2 over QUIC.
    Hysteria2 {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// Authentication string; redacted and zeroized.
        password: SecretString,
        /// TLS client settings.
        tls: Tls,
        /// QUIC congestion controller.
        congestion: Hysteria2Congestion,
        /// Bandwidth policy in bytes per second.
        bandwidth: Bandwidth,
        /// Connection pooling.
        mux: Mux,
        /// Optional packet obfuscation.
        obfs: Option<Obfs>,
    },
    /// VLESS.
    Vless {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// Client UUID.
        uuid: Uuid,
        /// Optional TLS client settings.
        tls: Option<Tls>,
        /// Optional L7 stream transport.
        transport: Option<StreamTransport>,
        /// Connection reuse and UDP carriage.
        mux: Mux,
    },
    /// VMess AEAD.
    Vmess {
        /// Unique, non-empty tag.
        tag: String,
        /// Proxy server endpoint.
        server: Endpoint,
        /// Client UUID.
        uuid: Uuid,
        /// Optional TLS client settings.
        tls: Option<Tls>,
        /// Optional L7 stream transport.
        transport: Option<StreamTransport>,
        /// Connection reuse and UDP carriage.
        mux: Mux,
        /// Body cipher.
        security: VmessSecurity,
    },
}

impl Outbound {
    /// Unique tag.
    #[must_use]
    pub fn tag(&self) -> &str {
        match self {
            Self::Direct { tag }
            | Self::Http { tag, .. }
            | Self::Selector { tag, .. }
            | Self::Shadowsocks { tag, .. }
            | Self::Trojan { tag, .. }
            | Self::Tuic { tag, .. }
            | Self::Hysteria2 { tag, .. }
            | Self::Vless { tag, .. }
            | Self::Vmess { tag, .. } => tag,
        }
    }
}
