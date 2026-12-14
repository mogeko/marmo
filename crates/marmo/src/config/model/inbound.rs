//! Validated inbound values.

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::Method as SsMethod;

use super::super::secret::SecretString;
use super::super::{
    CongestionControl, Hysteria2Congestion, InboundTls, Masquerade, Sniffing, StreamTransport,
};
use super::auth::{Hysteria2Auth, Obfs, TuicUser};

/// A validated inbound listener.
///
/// The protocol variant carries exactly the fields that protocol uses; endpoint
/// and UUID parsing has already happened. Construct one through
/// [`crate::config::ConfigBuilder::inbound`].
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Inbound {
    /// SOCKS5 CONNECT and UDP ASSOCIATE.
    Socks5 {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// HTTP CONNECT and forward proxying.
    Http {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// Shadowsocks 2022.
    Shadowsocks {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// AEAD method.
        method: SsMethod,
        /// Base64 PSK; redacted and zeroized.
        password: SecretString,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// Trojan over TLS.
    Trojan {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// Authentication password; redacted and zeroized.
        password: SecretString,
        /// TLS termination settings.
        tls: InboundTls,
        /// Fallback endpoint for unauthenticated traffic.
        fallback: Option<Endpoint>,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// TUIC v5 over QUIC.
    Tuic {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound UDP listen endpoint.
        listen: Endpoint,
        /// Credential entries.
        users: Vec<TuicUser>,
        /// TLS termination settings.
        tls: InboundTls,
        /// QUIC congestion controller.
        congestion_control: CongestionControl,
        /// Authentication deadline in seconds.
        auth_timeout_s: u16,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// Hysteria2 over QUIC.
    Hysteria2 {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound UDP listen endpoint.
        listen: Endpoint,
        /// Authentication mode.
        auth: Hysteria2Auth,
        /// TLS termination settings.
        tls: InboundTls,
        /// QUIC congestion controller.
        congestion: Hysteria2Congestion,
        /// Whether UDP relay is enabled.
        udp: bool,
        /// Static HTTP/3 masquerade response.
        masquerade: Option<Masquerade>,
        /// Optional packet obfuscation.
        obfs: Option<Obfs>,
    },
    /// VLESS over TLS.
    Vless {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// Client UUID.
        uuid: Uuid,
        /// TLS termination settings.
        tls: InboundTls,
        /// Optional L7 stream transport.
        transport: Option<StreamTransport>,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
    /// VMess AEAD.
    Vmess {
        /// Unique, non-empty tag.
        tag: String,
        /// Bound listen endpoint.
        listen: Endpoint,
        /// Client UUID.
        uuid: Uuid,
        /// Optional TLS termination settings.
        tls: Option<InboundTls>,
        /// Optional L7 stream transport.
        transport: Option<StreamTransport>,
        /// Opt-in sniffing policy.
        sniffing: Option<Sniffing>,
    },
}

impl Inbound {
    /// Unique tag.
    #[must_use]
    pub fn tag(&self) -> &str {
        match self {
            Self::Socks5 { tag, .. }
            | Self::Http { tag, .. }
            | Self::Shadowsocks { tag, .. }
            | Self::Trojan { tag, .. }
            | Self::Tuic { tag, .. }
            | Self::Hysteria2 { tag, .. }
            | Self::Vless { tag, .. }
            | Self::Vmess { tag, .. } => tag,
        }
    }

    /// Bound listen endpoint.
    #[must_use]
    pub fn listen(&self) -> &Endpoint {
        match self {
            Self::Socks5 { listen, .. }
            | Self::Http { listen, .. }
            | Self::Shadowsocks { listen, .. }
            | Self::Trojan { listen, .. }
            | Self::Tuic { listen, .. }
            | Self::Hysteria2 { listen, .. }
            | Self::Vless { listen, .. }
            | Self::Vmess { listen, .. } => listen,
        }
    }

    /// Opt-in sniffing policy.
    #[must_use]
    pub fn sniffing(&self) -> Option<&Sniffing> {
        match self {
            Self::Socks5 { sniffing, .. }
            | Self::Http { sniffing, .. }
            | Self::Shadowsocks { sniffing, .. }
            | Self::Trojan { sniffing, .. }
            | Self::Tuic { sniffing, .. }
            | Self::Vless { sniffing, .. }
            | Self::Vmess { sniffing, .. } => sniffing.as_ref(),
            Self::Hysteria2 { .. } => None,
        }
    }
}
