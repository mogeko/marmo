//! Config-to-runtime outbound wiring and compiled outbound state.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::{Key, Method};
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::{CmdKey, Security as VmessCipher};
use marmo_transport::h2::H2ClientOptions;
use marmo_transport::h3::H3ClientOptions;
use marmo_transport::quic::QuicCongestion;
use marmo_transport::stream::Layer;
use marmo_transport::ws::{WsClient, WsClientOptions};

use super::super::error::BindError;
use crate::config::{Bandwidth, HealthCheck, Mux, SecretString, Strategy, UdpRelayMode};
use crate::connection::pool::SessionPoolConfig;
use crate::metrics::Metrics;
use crate::outbound::{self, Outbound, http_connect};
use crate::runtime::Dialer;

use super::tls::{OutboundTlsConfig, build_tls_client};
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
    Trojan {
        server: Endpoint,
        password: Arc<PasswordHash>,
        tls: OutboundTlsConfig,
    },
    Tuic {
        server: Endpoint,
        uuid: Arc<Uuid>,
        password: Arc<SecretString>,
        tls: OutboundTlsConfig,
        congestion: QuicCongestion,
        udp_relay_mode: UdpRelayMode,
        heartbeat: Option<Duration>,
        mux: Mux,
    },
    Hysteria2 {
        server: Endpoint,
        password: Arc<SecretString>,
        tls: OutboundTlsConfig,
        congestion: QuicCongestion,
        bandwidth: Bandwidth,
        mux: Mux,
        obfs: Option<crate::config::Obfs>,
    },
    Vless {
        server: Endpoint,
        uuid: Arc<Uuid>,
        tls: Option<OutboundTlsConfig>,
        mux: Mux,
        ws: Option<WsClientOptions>,
        h2: Option<H2ClientOptions>,
        h3: Option<H3ClientOptions>,
        h2_pool: SessionPoolConfig,
        h3_pool: SessionPoolConfig,
        h3_keep_alive: Option<Duration>,
    },
    Vmess {
        server: Endpoint,
        cmd_key: Arc<CmdKey>,
        security: VmessCipher,
        mux: Mux,
        tls: Option<OutboundTlsConfig>,
        ws: Option<WsClientOptions>,
        h2: Option<H2ClientOptions>,
        h3: Option<H3ClientOptions>,
        h2_pool: SessionPoolConfig,
        h3_pool: SessionPoolConfig,
        h3_keep_alive: Option<Duration>,
    },
    Selector {
        nodes: Vec<String>,
        strategy: Strategy,
        health_check: Option<HealthCheck>,
    },
}

impl OutboundSpec {
    pub(crate) fn is_selector(&self) -> bool {
        matches!(self.config, OutboundConfig::Selector { .. })
    }

    pub(crate) fn build_node(
        self, metrics: &Arc<Metrics>, dialer: &Dialer,
    ) -> Result<Arc<dyn Outbound>, BindError> {
        let Self { tag, config } = self;
        Ok(match config {
            OutboundConfig::Direct => {
                Arc::new(crate::outbound::direct::DirectOutbound::new(dialer.clone()))
            }
            OutboundConfig::Http { server } => Arc::new(http_connect::HttpOutbound {
                server,
                dialer: dialer.clone(),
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
            }),
            OutboundConfig::Trojan {
                server,
                password,
                tls,
            } => Arc::new(outbound::trojan::TrojanOutbound {
                server,
                password,
                tls: build_tls_client(&tls, &tag, metrics)?,
                dialer: dialer.clone(),
            }),
            OutboundConfig::Tuic {
                server,
                uuid,
                password,
                tls,
                congestion,
                udp_relay_mode,
                heartbeat,
                mux,
            } => Arc::new(outbound::tuic::TuicOutbound {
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
                pool: OnceLock::new(),
            }),
            OutboundConfig::Hysteria2 {
                server,
                password,
                tls,
                congestion,
                bandwidth,
                mux,
                obfs,
            } => Arc::new(outbound::hysteria2::Hysteria2Outbound {
                server,
                password,
                tls,
                congestion,
                bandwidth,
                mux,
                obfs,
                dialer: dialer.clone(),
                metrics: Arc::clone(metrics),
                pool: OnceLock::new(),
            }),
            OutboundConfig::Vless {
                server,
                uuid,
                tls,
                mux,
                ws,
                h2,
                h3,
                h2_pool,
                h3_pool,
                h3_keep_alive,
            } => {
                let (layers, h3_tls) = if h3.is_some() {
                    (Vec::new(), tls.map(Arc::new))
                } else {
                    let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                    if let Some(tls) = tls.as_ref() {
                        layers.push(build_tls_client(tls, &tag, metrics)?);
                    }
                    if let Some(options) = ws {
                        layers.push(Arc::new(WsClient::new(options)));
                    }
                    (layers, None)
                };
                Arc::new(outbound::vless::VlessOutbound {
                    server,
                    uuid,
                    mux,
                    layers,
                    h2,
                    h3,
                    h3_tls,
                    h3_runtime: OnceLock::new(),
                    h2_pool: OnceLock::new(),
                    pool: OnceLock::new(),
                    h2_pool_config: h2_pool,
                    h3_pool_config: h3_pool,
                    h3_keep_alive,
                    metrics: Arc::clone(metrics),
                    dialer: dialer.clone(),
                })
            }
            OutboundConfig::Vmess {
                server,
                cmd_key,
                security,
                mux,
                tls,
                ws,
                h2,
                h3,
                h2_pool,
                h3_pool,
                h3_keep_alive,
            } => {
                let (layers, h3_tls) = if h3.is_some() {
                    (Vec::new(), tls.map(Arc::new))
                } else {
                    let mut layers: Vec<Arc<dyn Layer>> = Vec::new();
                    if let Some(tls) = tls.as_ref() {
                        layers.push(build_tls_client(tls, &tag, metrics)?);
                    }
                    if let Some(options) = ws {
                        layers.push(Arc::new(WsClient::new(options)));
                    }
                    (layers, None)
                };
                Arc::new(outbound::vmess::VmessOutbound {
                    server,
                    cmd_key,
                    security,
                    mux,
                    layers,
                    h2,
                    h3,
                    h3_tls,
                    h3_runtime: OnceLock::new(),
                    h2_pool: OnceLock::new(),
                    pool: OnceLock::new(),
                    h2_pool_config: h2_pool,
                    h3_pool_config: h3_pool,
                    h3_keep_alive,
                    metrics: Arc::clone(metrics),
                    dialer: dialer.clone(),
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
        )))
    }
}
