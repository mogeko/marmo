//! Config-to-runtime inbound wiring and compiled inbound state.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::{Key, Method};
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::CmdKey;
use marmo_transport::h2::H2ServerOptions;
use marmo_transport::h3::H3ServerOptions;
use marmo_transport::quic::QuicCongestion;
use marmo_transport::stream::Layer;
use marmo_transport::tls::TlsServer;
use marmo_transport::ws::{WsServer, WsServerOptions};

use super::super::error::BindError;
use crate::config::{CongestionControl, Hysteria2Congestion, Masquerade};
use crate::inbound::Policy;
use crate::metrics::Metrics;
use crate::provider::masquerade::MasqueradeRuntime;
use crate::wire::shadowsocks::SaltReplay;
use crate::wire::vmess::ReplayFilter;

use super::tls::{InboundTlsConfig, build_tls_server};
use crate::inbound::hysteria2::Hysteria2AuthState;
use crate::inbound::tuic::TuicCredentials;
pub(crate) fn quic_congestion(value: CongestionControl) -> QuicCongestion {
    match value {
        CongestionControl::Cubic => QuicCongestion::Cubic,
        CongestionControl::NewReno => QuicCongestion::NewReno,
        CongestionControl::Bbr => QuicCongestion::Bbr,
    }
}

pub(crate) fn hysteria2_congestion(value: Hysteria2Congestion) -> QuicCongestion {
    match value {
        Hysteria2Congestion::Bbr => QuicCongestion::Bbr,
        Hysteria2Congestion::Cubic => QuicCongestion::Cubic,
        Hysteria2Congestion::NewReno => QuicCongestion::NewReno,
        Hysteria2Congestion::Brutal => QuicCongestion::Brutal,
    }
}

/// The masquerade path selected for one Hysteria2 inbound.
#[derive(Clone)]
pub(crate) enum MasqueradeMode {
    /// No configured response; 404.
    None,
    /// Inline static response.
    Static(Masquerade),
    /// Embedder-provided response.
    Provider(Arc<MasqueradeRuntime>),
}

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
    Trojan {
        password: Arc<PasswordHash>,
        tls: Arc<TlsServer>,
        fallback: Option<Endpoint>,
    },
    Tuic {
        credentials: Arc<TuicCredentials>,
        tls: Arc<InboundTlsConfig>,
        congestion: QuicCongestion,
        auth_timeout: Duration,
    },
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
        h2: Option<H2ServerOptions>,
        h3: Option<H3ServerOptions>,
        tls: Arc<InboundTlsConfig>,
    },
    Vmess {
        cmd_key: Arc<CmdKey>,
        replay: Arc<Mutex<ReplayFilter>>,
        layers: Arc<[Arc<dyn Layer>]>,
        h2: Option<H2ServerOptions>,
        h3: Option<H3ServerOptions>,
        tls: Option<Arc<InboundTlsConfig>>,
    },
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
    Trojan {
        password: Arc<PasswordHash>,
        tls: InboundTlsConfig,
        fallback: Option<Endpoint>,
    },
    Tuic {
        credentials: Arc<TuicCredentials>,
        tls: InboundTlsConfig,
        congestion: QuicCongestion,
        auth_timeout: Duration,
    },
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
        ws: Option<WsServerOptions>,
        h2: Option<H2ServerOptions>,
        h3: Option<H3ServerOptions>,
    },
    Vmess {
        cmd_key: Arc<CmdKey>,
        tls: Option<InboundTlsConfig>,
        ws: Option<WsServerOptions>,
        h2: Option<H2ServerOptions>,
        h3: Option<H3ServerOptions>,
    },
}

impl InboundConfig {
    pub(crate) fn build(self, tag: &str, metrics: &Arc<Metrics>) -> Result<InboundKind, BindError> {
        Ok(match self {
            Self::Socks5 => InboundKind::Socks5,
            Self::Http => InboundKind::Http,
            Self::Shadowsocks { method, key } => InboundKind::Shadowsocks {
                method,
                key,
                replay: Arc::new(Mutex::new(SaltReplay::new())),
            },
            Self::Trojan {
                password,
                tls,
                fallback,
            } => InboundKind::Trojan {
                password,
                tls: build_tls_server(&tls, tag, metrics)?,
                fallback,
            },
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
                ws,
                h2,
                h3,
            } => {
                let tls = Arc::new(tls);
                let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                if h3.is_none() {
                    layers.push(build_tls_server(&tls, tag, metrics)?);
                }
                if let Some(options) = ws {
                    layers.push(Arc::new(WsServer::new(options)));
                }
                InboundKind::Vless {
                    uuid,
                    layers: Arc::from(layers),
                    h2,
                    h3,
                    tls,
                }
            }
            Self::Vmess {
                cmd_key,
                tls,
                ws,
                h2,
                h3,
            } => {
                let tls = tls.map(Arc::new);
                let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                if h3.is_none()
                    && let Some(tls) = tls.as_ref()
                {
                    layers.push(build_tls_server(tls, tag, metrics)?);
                }
                if let Some(options) = ws {
                    layers.push(Arc::new(WsServer::new(options)));
                }
                InboundKind::Vmess {
                    cmd_key,
                    replay: Arc::new(Mutex::new(ReplayFilter::new())),
                    layers: Arc::from(layers),
                    h2,
                    h3,
                    tls,
                }
            }
        })
    }
}
