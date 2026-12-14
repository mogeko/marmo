//! Compiled inbound and outbound state shared by the lifecycle.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use marmo_net::Endpoint;
use marmo_proto::shadowsocks::{Key, Method};
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vless::Uuid;
use marmo_proto::vmess::{CmdKey, Security as VmessCipher};
use marmo_transport::Layer;
use marmo_transport::h2::H2ClientOptions;
use marmo_transport::h3::H3ClientOptions;
use marmo_transport::quic::{QuicClientOptions, QuicCongestion};
use marmo_transport::ws::{WsClient, WsClientOptions};
use zeroize::Zeroize;

use super::super::error::{BindError, BuildError};
use crate::config::{
    Bandwidth, HealthCheck, Mux, SecretString, Strategy, UdpRelayMode, XmuxPolicy,
};
use crate::direct::Dialer;
use crate::metrics::Metrics;
use crate::outbound::{self, Outbound, http_connect};

use super::transport::build_tls_client;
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
        xmux: Option<XmuxPolicy>,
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
        xmux: Option<XmuxPolicy>,
    },
    Selector {
        nodes: Vec<String>,
        strategy: Strategy,
        health_check: Option<HealthCheck>,
    },
}

pub(crate) fn outbound_tls_config(
    tls: &crate::config::Tls, server: &Endpoint, tag: &str, default_alpn: Option<&str>,
    required_alpn: Option<&str>,
) -> Result<OutboundTlsConfig, BuildError> {
    let server_name = tls
        .sni
        .clone()
        .or_else(|| server.domain().map(str::to_owned))
        .or_else(|| server.ip().map(|ip| ip.to_string()))
        .ok_or_else(|| BuildError::OutboundOption {
            tag: tag.to_owned(),
            reason: "tls.sni is required".into(),
        })?;
    let alpn = match tls.alpn.clone() {
        Some(alpn) => alpn,
        None => default_alpn.map(str::to_owned).into_iter().collect(),
    };
    Ok(OutboundTlsConfig {
        server_name,
        alpn,
        required_alpn: tls
            .required_alpn
            .clone()
            .or_else(|| required_alpn.map(str::to_owned)),
        insecure: tls.insecure,
        client_certificate: tls.client_certificate.clone(),
        client_private_key: tls.client_private_key.clone(),
        handshake_timeout: Duration::from_secs(u64::from(tls.handshake_timeout_s)),
    })
}

pub(crate) struct OutboundTlsConfig {
    pub(crate) server_name: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) required_alpn: Option<String>,
    pub(crate) insecure: bool,
    pub(crate) client_certificate: Option<String>,
    pub(crate) client_private_key: Option<String>,
    pub(crate) handshake_timeout: Duration,
}

impl OutboundTlsConfig {
    pub(crate) fn quic_options<'a>(
        &'a self, idle_timeout: Option<Duration>, congestion: QuicCongestion,
        brutal_rate: Option<Arc<std::sync::atomic::AtomicU64>>, keep_alive: Option<Duration>,
        obfs: Option<marmo_transport::quic::ObfsOptions<'a>>, max_streams: u32,
    ) -> QuicClientOptions<'a> {
        QuicClientOptions {
            server_name: &self.server_name,
            alpn: &self.alpn,
            insecure: self.insecure,
            client_certificate: self.client_certificate.as_deref(),
            client_private_key: self.client_private_key.as_deref(),
            idle_timeout,
            keep_alive,
            handshake_timeout: Some(self.handshake_timeout),
            congestion: Some(congestion),
            brutal_rate,
            obfs,
            max_streams,
        }
    }
}

impl Drop for OutboundTlsConfig {
    fn drop(&mut self) {
        if let Some(certificate) = self.client_certificate.as_mut() {
            certificate.zeroize();
        }
        if let Some(key) = self.client_private_key.as_mut() {
            key.zeroize();
        }
    }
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
            OutboundConfig::Direct => Arc::new(crate::direct::DirectOutbound::new(dialer.clone())),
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
                xmux,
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
                    xmux,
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
                xmux,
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
                    xmux,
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
