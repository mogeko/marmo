//! Config-to-runtime inbound wiring and compiled inbound state.

use std::net::SocketAddr;
#[cfg(feature = "http3")]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
#[cfg(feature = "quic")]
use std::time::Duration;

#[cfg(feature = "tls")]
use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::{Key, Method};
#[cfg(feature = "tls")]
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::CmdKey;
#[cfg(feature = "http2")]
use marmo_transport::h2::H2ServerOptions;
#[cfg(feature = "http3")]
use marmo_transport::h3::H3ServerOptions;
#[cfg(feature = "quic")]
use marmo_transport::quic::QuicCongestion;
use marmo_transport::stream::Layer;
#[cfg(feature = "tls")]
use marmo_transport::tls::TlsServer;
#[cfg(feature = "ws")]
use marmo_transport::ws::{WsServer, WsServerOptions};

use super::super::error::BindError;
#[cfg(feature = "quic")]
use crate::config::CongestionControl;
#[cfg(feature = "http3")]
use crate::config::{Hysteria2Congestion, Masquerade};
use crate::inbound::Policy;
use crate::metrics::{Metrics, ProtocolKind};
#[cfg(feature = "http3")]
use crate::provider::masquerade::MasqueradeRuntime;
use crate::wire::shadowsocks::SaltReplay;
use crate::wire::vmess::ReplayFilter;

use super::tls::InboundTlsConfig;
#[cfg(feature = "tls")]
use super::tls::build_tls_server;
#[cfg(feature = "http3")]
use crate::inbound::hysteria2::Hysteria2AuthState;
#[cfg(feature = "quic")]
use crate::inbound::tuic::TuicCredentials;

#[cfg(feature = "quic")]
pub(crate) fn quic_congestion(value: CongestionControl) -> QuicCongestion {
    match value {
        CongestionControl::Cubic => QuicCongestion::Cubic,
        CongestionControl::NewReno => QuicCongestion::NewReno,
        CongestionControl::Bbr => QuicCongestion::Bbr,
    }
}

#[cfg(feature = "http3")]
pub(crate) fn hysteria2_congestion(value: Hysteria2Congestion) -> QuicCongestion {
    match value {
        Hysteria2Congestion::Bbr => QuicCongestion::Bbr,
        Hysteria2Congestion::Cubic => QuicCongestion::Cubic,
        Hysteria2Congestion::NewReno => QuicCongestion::NewReno,
        Hysteria2Congestion::Brutal => QuicCongestion::Brutal,
    }
}

/// The masquerade path selected for one Hysteria2 inbound.
#[cfg(feature = "http3")]
#[derive(Clone)]
pub(crate) enum MasqueradeMode {
    /// No configured response; 404.
    None,
    /// Inline static response.
    Static(Masquerade),
    /// Embedder-provided response.
    Provider(Arc<MasqueradeRuntime>),
}

#[cfg(feature = "http3")]
impl MasqueradeMode {
    pub(crate) fn h3_limits(
        &self, handshake_timeout: std::time::Duration,
    ) -> marmo_transport::h3::H3Limits {
        match self {
            Self::Provider(runtime) => runtime.h3_limits(handshake_timeout),
            Self::None | Self::Static(_) => marmo_transport::h3::H3Limits {
                handshake_timeout,
                ..marmo_transport::h3::H3Limits::default()
            },
        }
    }
}

#[derive(Clone)]
pub(crate) enum InboundKind {
    Socks5,
    Http,
    Shadowsocks {
        method: Method,
        key: Arc<Key>,
        replay: Arc<Mutex<SaltReplay>>,
    },
    #[cfg(feature = "tls")]
    Trojan {
        password: Arc<PasswordHash>,
        tls: Arc<TlsServer>,
        fallback: Option<Endpoint>,
    },
    #[cfg(feature = "quic")]
    Tuic {
        credentials: Arc<TuicCredentials>,
        tls: Arc<InboundTlsConfig>,
        congestion: QuicCongestion,
        auth_timeout: Duration,
    },
    #[cfg(feature = "http3")]
    Hysteria2 {
        auth: Arc<Hysteria2AuthState>,
        tls: Arc<InboundTlsConfig>,
        congestion: QuicCongestion,
        udp: bool,
        masquerade: MasqueradeMode,
        brutal_rate: Arc<AtomicU64>,
        obfs: Option<crate::config::Obfs>,
    },
    Vless {
        uuid: Arc<Uuid>,
        layers: Arc<[Arc<dyn Layer>]>,
        #[cfg(feature = "http2")]
        h2: Option<H2ServerOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ServerOptions>,
        #[cfg(feature = "http3")]
        tls: Arc<InboundTlsConfig>,
    },
    Vmess {
        cmd_key: Arc<CmdKey>,
        replay: Arc<Mutex<ReplayFilter>>,
        layers: Arc<[Arc<dyn Layer>]>,
        #[cfg(feature = "http2")]
        h2: Option<H2ServerOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ServerOptions>,
        #[cfg(feature = "http3")]
        tls: Option<Arc<InboundTlsConfig>>,
    },
}

impl InboundKind {
    pub(crate) fn protocol_kind(&self) -> ProtocolKind {
        match self {
            Self::Socks5 => ProtocolKind::Socks5,
            Self::Http => ProtocolKind::Http,
            Self::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
            #[cfg(feature = "tls")]
            Self::Trojan { .. } => ProtocolKind::Trojan,
            #[cfg(feature = "quic")]
            Self::Tuic { .. } => ProtocolKind::Tuic,
            #[cfg(feature = "http3")]
            Self::Hysteria2 { .. } => ProtocolKind::Hysteria2,
            Self::Vless { .. } => ProtocolKind::Vless,
            Self::Vmess { .. } => ProtocolKind::Vmess,
        }
    }
}

pub(crate) struct InboundSpec {
    pub(crate) tag: Arc<str>,
    pub(crate) config: InboundConfig,
    pub(crate) listen: SocketAddr,
    pub(crate) sniffing: Option<Policy>,
}

pub(crate) enum InboundConfig {
    Socks5,
    Http,
    Shadowsocks {
        method: Method,
        key: Arc<Key>,
    },
    #[cfg(feature = "tls")]
    Trojan {
        password: Arc<PasswordHash>,
        tls: InboundTlsConfig,
        fallback: Option<Endpoint>,
    },
    #[cfg(feature = "quic")]
    Tuic {
        credentials: Arc<TuicCredentials>,
        tls: InboundTlsConfig,
        congestion: QuicCongestion,
        auth_timeout: Duration,
    },
    #[cfg(feature = "http3")]
    Hysteria2 {
        auth: Arc<Hysteria2AuthState>,
        tls: InboundTlsConfig,
        congestion: QuicCongestion,
        udp: bool,
        masquerade: MasqueradeMode,
        obfs: Option<crate::config::Obfs>,
    },
    Vless {
        uuid: Arc<Uuid>,
        tls: InboundTlsConfig,
        #[cfg(feature = "ws")]
        ws: Option<WsServerOptions>,
        #[cfg(feature = "http2")]
        h2: Option<H2ServerOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ServerOptions>,
    },
    Vmess {
        cmd_key: Arc<CmdKey>,
        tls: Option<InboundTlsConfig>,
        #[cfg(feature = "ws")]
        ws: Option<WsServerOptions>,
        #[cfg(feature = "http2")]
        h2: Option<H2ServerOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ServerOptions>,
    },
}

impl InboundConfig {
    pub(crate) fn build(self, tag: &str, metrics: &Arc<Metrics>) -> Result<InboundKind, BindError> {
        #[cfg(not(feature = "tls"))]
        let _ = (tag, metrics);
        Ok(match self {
            Self::Socks5 => InboundKind::Socks5,
            Self::Http => InboundKind::Http,
            Self::Shadowsocks { method, key } => InboundKind::Shadowsocks {
                method,
                key,
                replay: Arc::new(Mutex::new(SaltReplay::new())),
            },
            #[cfg(feature = "tls")]
            Self::Trojan {
                password,
                tls,
                fallback,
            } => InboundKind::Trojan {
                password,
                tls: build_tls_server(&tls, tag, metrics)?,
                fallback,
            },
            #[cfg(feature = "quic")]
            Self::Tuic {
                credentials,
                tls,
                congestion,
                auth_timeout,
            } => InboundKind::Tuic {
                credentials,
                tls: Arc::new(tls),
                congestion,
                auth_timeout,
            },
            #[cfg(feature = "http3")]
            Self::Hysteria2 {
                auth,
                tls,
                congestion,
                udp,
                masquerade,
                obfs,
            } => InboundKind::Hysteria2 {
                auth,
                tls: Arc::new(tls),
                congestion,
                udp,
                masquerade,
                brutal_rate: Arc::new(AtomicU64::new(0)),
                obfs,
            },
            Self::Vless {
                uuid,
                tls,
                #[cfg(feature = "ws")]
                ws,
                #[cfg(feature = "http2")]
                h2,
                #[cfg(feature = "http3")]
                h3,
            } => {
                let tls = Arc::new(tls);
                #[cfg(not(feature = "tls"))]
                let _ = &tls;
                #[cfg_attr(not(any(feature = "tls", feature = "ws")), allow(unused_mut))]
                let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                #[cfg(feature = "tls")]
                {
                    #[cfg(feature = "http3")]
                    let h3_active = h3.is_some();
                    #[cfg(not(feature = "http3"))]
                    let h3_active = false;
                    if !h3_active {
                        layers.push(build_tls_server(&tls, tag, metrics)?);
                    }
                }
                #[cfg(feature = "ws")]
                if let Some(options) = ws {
                    layers.push(Arc::new(WsServer::new(options)));
                }
                InboundKind::Vless {
                    uuid,
                    layers: Arc::from(layers),
                    #[cfg(feature = "http2")]
                    h2,
                    #[cfg(feature = "http3")]
                    h3,
                    #[cfg(feature = "http3")]
                    tls,
                }
            }
            Self::Vmess {
                cmd_key,
                tls,
                #[cfg(feature = "ws")]
                ws,
                #[cfg(feature = "http2")]
                h2,
                #[cfg(feature = "http3")]
                h3,
            } => {
                let tls = tls.map(Arc::new);
                #[cfg(not(feature = "tls"))]
                let _ = &tls;
                #[cfg_attr(not(any(feature = "tls", feature = "ws")), allow(unused_mut))]
                let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                #[cfg(feature = "tls")]
                {
                    #[cfg(feature = "http3")]
                    let h3_active = h3.is_some();
                    #[cfg(not(feature = "http3"))]
                    let h3_active = false;
                    if !h3_active && let Some(tls) = tls.as_ref() {
                        layers.push(build_tls_server(tls, tag, metrics)?);
                    }
                }
                #[cfg(feature = "ws")]
                if let Some(options) = ws {
                    layers.push(Arc::new(WsServer::new(options)));
                }
                InboundKind::Vmess {
                    cmd_key,
                    replay: Arc::new(Mutex::new(ReplayFilter::new())),
                    layers: Arc::from(layers),
                    #[cfg(feature = "http2")]
                    h2,
                    #[cfg(feature = "http3")]
                    h3,
                    #[cfg(feature = "http3")]
                    tls,
                }
            }
        })
    }
}
