//! Config-to-runtime outbound wiring and compiled outbound state.

use std::sync::{Arc, OnceLock};
#[cfg(feature = "quic")]
use std::time::Duration;

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::{Key, Method};
#[cfg(feature = "tls")]
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::{CmdKey, Security as VmessCipher};
#[cfg(feature = "http2")]
use marmo_transport::h2::H2ClientOptions;
#[cfg(feature = "http3")]
use marmo_transport::h3::H3ClientOptions;
#[cfg(feature = "quic")]
use marmo_transport::quic::QuicCongestion;
use marmo_transport::stream::{ByteBudget, Layer};
#[cfg(feature = "ws")]
use marmo_transport::ws::{WsClient, WsClientOptions};

use super::super::error::BindError;
#[cfg(feature = "http3")]
use crate::config::Bandwidth;
use crate::config::{HealthCheck, Mux, Strategy};
#[cfg(feature = "quic")]
use crate::config::{SecretString, UdpRelayMode};
#[cfg(any(feature = "http2", feature = "http3"))]
use crate::connection::pool::SessionPoolConfig;
use crate::metrics::{Metrics, ProtocolKind};
use crate::outbound::{self, Outbound, http_connect};
use crate::runtime::{Dialer, OutboundBudget, Supervisor};

use super::tls::OutboundTlsConfig;
#[cfg(feature = "tls")]
use super::tls::build_tls_client;
pub(crate) struct OutboundSpec {
    pub(crate) tag: Arc<str>,
    pub(crate) config: OutboundConfig,
}

pub(crate) enum OutboundConfig {
    Direct,
    Http {
        server: Endpoint,
    },
    Shadowsocks {
        server: Endpoint,
        method: Method,
        key: Arc<Key>,
    },
    #[cfg(feature = "tls")]
    Trojan {
        server: Endpoint,
        password: Arc<PasswordHash>,
        tls: OutboundTlsConfig,
    },
    #[cfg(feature = "quic")]
    Tuic {
        server: Endpoint,
        uuid: Arc<Uuid>,
        password: Arc<SecretString>,
        tls: OutboundTlsConfig,
        congestion: QuicCongestion,
        udp_relay_mode: UdpRelayMode,
        heartbeat: Option<Duration>,
        mux: Mux,
        shutdown_grace: Duration,
    },
    #[cfg(feature = "http3")]
    Hysteria2 {
        server: Endpoint,
        password: Arc<SecretString>,
        tls: OutboundTlsConfig,
        congestion: QuicCongestion,
        bandwidth: Bandwidth,
        mux: Mux,
        obfs: Option<crate::config::Obfs>,
        shutdown_grace: Duration,
    },
    Vless {
        server: Endpoint,
        uuid: Arc<Uuid>,
        tls: Option<OutboundTlsConfig>,
        mux: Mux,
        #[cfg(feature = "ws")]
        ws: Option<WsClientOptions>,
        #[cfg(feature = "http2")]
        h2: Option<H2ClientOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ClientOptions>,
        #[cfg(feature = "http2")]
        h2_pool: SessionPoolConfig,
        #[cfg(feature = "http3")]
        h3_pool: SessionPoolConfig,
        #[cfg(feature = "http3")]
        h3_keep_alive: Option<Duration>,
    },
    Vmess {
        server: Endpoint,
        cmd_key: Arc<CmdKey>,
        security: VmessCipher,
        mux: Mux,
        tls: Option<OutboundTlsConfig>,
        #[cfg(feature = "ws")]
        ws: Option<WsClientOptions>,
        #[cfg(feature = "http2")]
        h2: Option<H2ClientOptions>,
        #[cfg(feature = "http3")]
        h3: Option<H3ClientOptions>,
        #[cfg(feature = "http2")]
        h2_pool: SessionPoolConfig,
        #[cfg(feature = "http3")]
        h3_pool: SessionPoolConfig,
        #[cfg(feature = "http3")]
        h3_keep_alive: Option<Duration>,
    },
    Selector {
        nodes: Vec<String>,
        strategy: Strategy,
        health_check: Option<HealthCheck>,
    },
}

struct VlessLayers {
    layers: Vec<Arc<dyn Layer>>,
    h3_tls: Option<Arc<OutboundTlsConfig>>,
}

#[allow(clippy::too_many_arguments)]
fn vless_layers(
    tls: Option<OutboundTlsConfig>, #[cfg(feature = "ws")] ws: Option<WsClientOptions>,
    #[cfg(feature = "http2")] _h2: Option<&H2ClientOptions>,
    #[cfg(feature = "http3")] h3: Option<&H3ClientOptions>, tag: &str, metrics: &Arc<Metrics>,
) -> Result<VlessLayers, BindError> {
    #[cfg(feature = "http3")]
    let use_h3 = h3.is_some();
    #[cfg(not(feature = "http3"))]
    let use_h3 = false;
    if use_h3 {
        return Ok(VlessLayers {
            layers: Vec::new(),
            h3_tls: tls.map(Arc::new),
        });
    }
    #[cfg_attr(not(any(feature = "tls", feature = "ws")), allow(unused_mut))]
    let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
    #[cfg(feature = "tls")]
    if let Some(tls) = tls.as_ref() {
        layers.push(build_tls_client(tls, tag, metrics)?);
    }
    #[cfg(not(feature = "tls"))]
    let _ = (&tls, tag, metrics);
    #[cfg(feature = "ws")]
    if let Some(options) = ws {
        layers.push(Arc::new(WsClient::new(options)));
    }
    Ok(VlessLayers {
        layers,
        h3_tls: None,
    })
}

impl OutboundConfig {
    pub(crate) fn protocol_kind(&self) -> ProtocolKind {
        match self {
            Self::Direct => ProtocolKind::Direct,
            Self::Http { .. } => ProtocolKind::Http,
            Self::Shadowsocks { .. } => ProtocolKind::Shadowsocks,
            #[cfg(feature = "tls")]
            Self::Trojan { .. } => ProtocolKind::Trojan,
            #[cfg(feature = "quic")]
            Self::Tuic { .. } => ProtocolKind::Tuic,
            #[cfg(feature = "http3")]
            Self::Hysteria2 { .. } => ProtocolKind::Hysteria2,
            Self::Vless { .. } => ProtocolKind::Vless,
            Self::Vmess { .. } => ProtocolKind::Vmess,
            Self::Selector { .. } => ProtocolKind::Selector,
        }
    }
}

impl OutboundSpec {
    pub(crate) fn is_selector(&self) -> bool {
        matches!(self.config, OutboundConfig::Selector { .. })
    }

    pub(crate) fn protocol_kind(&self) -> ProtocolKind {
        self.config.protocol_kind()
    }

    pub(crate) fn build_node(
        self, metrics: &Arc<Metrics>, dialer: &Dialer, supervisor: &Supervisor,
    ) -> Result<Arc<dyn Outbound>, BindError> {
        let budgets: OutboundBudget = supervisor.outbound_budget();
        let memory: ByteBudget = supervisor.session_memory();
        #[cfg(not(any(
            feature = "tls",
            feature = "http2",
            feature = "http3",
            feature = "quic"
        )))]
        let _ = metrics;
        let Self { tag, config } = self;
        Ok(match config {
            OutboundConfig::Direct => Arc::new(crate::outbound::direct::DirectOutbound::new(
                dialer.clone(),
                budgets,
            )),
            OutboundConfig::Http { server } => Arc::new(http_connect::HttpOutbound {
                server,
                dialer: dialer.clone(),
                budgets,
            }),
            OutboundConfig::Shadowsocks {
                server,
                method,
                key,
            } => Arc::new(outbound::shadowsocks::ShadowsocksOutbound {
                server,
                method,
                key,
                dialer: dialer.clone(),
                budgets,
            }),
            #[cfg(feature = "tls")]
            OutboundConfig::Trojan {
                server,
                password,
                tls,
            } => Arc::new(outbound::trojan::TrojanOutbound {
                server,
                password,
                tls: build_tls_client(&tls, &tag, metrics)?,
                dialer: dialer.clone(),
                budgets,
            }),
            #[cfg(feature = "quic")]
            OutboundConfig::Tuic {
                server,
                uuid,
                password,
                tls,
                congestion,
                udp_relay_mode,
                heartbeat,
                mux,
                shutdown_grace,
            } => Arc::new(outbound::tuic::TuicOutbound {
                tag: Arc::clone(&tag),
                server,
                uuid,
                password,
                tls,
                congestion,
                udp_relay_mode,
                heartbeat,
                mux,
                dialer: dialer.clone(),
                metrics: Arc::clone(metrics),
                shutdown_grace,
                budgets: budgets.clone(),
                memory: memory.clone(),
                pool: OnceLock::new(),
            }),
            #[cfg(feature = "http3")]
            OutboundConfig::Hysteria2 {
                server,
                password,
                tls,
                congestion,
                bandwidth,
                mux,
                obfs,
                shutdown_grace,
            } => Arc::new(outbound::hysteria2::Hysteria2Outbound {
                tag: Arc::clone(&tag),
                server,
                password,
                tls,
                congestion,
                bandwidth,
                mux,
                obfs,
                dialer: dialer.clone(),
                metrics: Arc::clone(metrics),
                shutdown_grace,
                budgets: budgets.clone(),
                memory: memory.clone(),
                pool: OnceLock::new(),
            }),
            OutboundConfig::Vless {
                server,
                uuid,
                tls,
                mux,
                #[cfg(feature = "ws")]
                ws,
                #[cfg(feature = "http2")]
                h2,
                #[cfg(feature = "http3")]
                h3,
                #[cfg(feature = "http2")]
                h2_pool,
                #[cfg(feature = "http3")]
                h3_pool,
                #[cfg(feature = "http3")]
                h3_keep_alive,
            } => {
                let VlessLayers { layers, h3_tls } = vless_layers(
                    tls,
                    #[cfg(feature = "ws")]
                    ws,
                    #[cfg(feature = "http2")]
                    h2.as_ref(),
                    #[cfg(feature = "http3")]
                    h3.as_ref(),
                    &tag,
                    metrics,
                )?;
                #[cfg(not(feature = "http3"))]
                let _ = &h3_tls;
                Arc::new(outbound::vless::VlessOutbound {
                    tag: Arc::clone(&tag),
                    server,
                    uuid,
                    mux,
                    layers,
                    #[cfg(feature = "http2")]
                    h2,
                    #[cfg(feature = "http3")]
                    h3,
                    #[cfg(feature = "http3")]
                    h3_tls,
                    #[cfg(feature = "http2")]
                    h2_pool: OnceLock::new(),
                    #[cfg(feature = "http3")]
                    h3_runtime: OnceLock::new(),
                    pool: OnceLock::new(),
                    #[cfg(feature = "http2")]
                    h2_pool_config: h2_pool,
                    #[cfg(feature = "http3")]
                    h3_pool_config: h3_pool,
                    #[cfg(feature = "http3")]
                    h3_keep_alive,
                    #[cfg(any(feature = "http2", feature = "http3"))]
                    metrics: Arc::clone(metrics),
                    dialer: dialer.clone(),
                    budgets: budgets.clone(),
                    memory: memory.clone(),
                })
            }
            OutboundConfig::Vmess {
                server,
                cmd_key,
                security,
                mux,
                tls,
                #[cfg(feature = "ws")]
                ws,
                #[cfg(feature = "http2")]
                h2,
                #[cfg(feature = "http3")]
                h3,
                #[cfg(feature = "http2")]
                h2_pool,
                #[cfg(feature = "http3")]
                h3_pool,
                #[cfg(feature = "http3")]
                h3_keep_alive,
            } => {
                let VlessLayers { layers, h3_tls } = vless_layers(
                    tls,
                    #[cfg(feature = "ws")]
                    ws,
                    #[cfg(feature = "http2")]
                    h2.as_ref(),
                    #[cfg(feature = "http3")]
                    h3.as_ref(),
                    &tag,
                    metrics,
                )?;
                #[cfg(not(feature = "http3"))]
                let _ = &h3_tls;
                Arc::new(outbound::vmess::VmessOutbound {
                    tag: Arc::clone(&tag),
                    server,
                    cmd_key,
                    security,
                    mux,
                    layers,
                    #[cfg(feature = "http2")]
                    h2,
                    #[cfg(feature = "http3")]
                    h3,
                    #[cfg(feature = "http3")]
                    h3_tls,
                    #[cfg(feature = "http2")]
                    h2_pool: OnceLock::new(),
                    #[cfg(feature = "http3")]
                    h3_runtime: OnceLock::new(),
                    pool: OnceLock::new(),
                    #[cfg(feature = "http2")]
                    h2_pool_config: h2_pool,
                    #[cfg(feature = "http3")]
                    h3_pool_config: h3_pool,
                    #[cfg(feature = "http3")]
                    h3_keep_alive,
                    #[cfg(any(feature = "http2", feature = "http3"))]
                    metrics: Arc::clone(metrics),
                    dialer: dialer.clone(),
                    budgets: budgets.clone(),
                    memory: memory.clone(),
                })
            }
            OutboundConfig::Selector { .. } => {
                unreachable!("selectors are built in the second pass")
            }
        })
    }

    pub(crate) fn build_selector(
        self, built: &std::collections::HashMap<String, Arc<dyn Outbound>>, metrics: Arc<Metrics>,
    ) -> Result<Arc<dyn Outbound>, BindError> {
        let Self { tag, config } = self;
        let OutboundConfig::Selector {
            nodes,
            strategy,
            health_check,
        } = config
        else {
            unreachable!("non-selectors are built in the first pass");
        };
        let node_tags = nodes.clone();
        let mut resolved = Vec::with_capacity(nodes.len());
        for node in nodes {
            let Some(outbound) = built.get(&node) else {
                return Err(BindError::Selector {
                    tag: tag.to_string(),
                    reason: format!("unknown selector node '{node}'"),
                });
            };
            resolved.push(Arc::clone(outbound));
        }
        Ok(Arc::new(outbound::selector::SelectorOutbound::new(
            tag.to_string(),
            metrics,
            resolved,
            strategy,
            health_check,
            node_tags,
        )))
    }
}
