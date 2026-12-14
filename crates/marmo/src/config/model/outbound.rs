//! Validated outbound values.

use marmo_net::Endpoint;
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::Method as SsMethod;

use super::super::raw::{RawOutbound, RawOutboundProtocol};
use super::super::secret::SecretString;
use super::super::{
    Bandwidth, ConfigError, CongestionControl, HealthCheck, Hysteria2Congestion, Mux, Strategy,
    StreamNetwork, StreamTransport, Tls, UdpRelayMode, VmessSecurity,
};
use super::auth::Obfs;
use super::compile::{
    conversion_error, conversion_method_text, conversion_secret_text, conversion_server,
    conversion_uuid_text,
};
use crate::capability::MuxCapability;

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

struct RawCommon<'a> {
    tag: &'a str,
    server: &'a Endpoint,
    uuid: &'a Uuid,
    tls: &'a Option<Tls>,
    transport: &'a Option<StreamTransport>,
    mux: Mux,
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

    pub(crate) fn from_raw(raw: &RawOutbound, index: usize) -> Result<Self, ConfigError> {
        match raw.protocol {
            RawOutboundProtocol::Direct => Ok(Self::Direct {
                tag: raw.tag.clone(),
            }),
            RawOutboundProtocol::Http => Ok(Self::Http {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
            }),
            RawOutboundProtocol::Selector => Ok(Self::Selector {
                tag: raw.tag.clone(),
                nodes: raw.nodes.clone().unwrap_or_default(),
                strategy: raw.strategy.ok_or_else(|| {
                    conversion_error(format!("outbounds[{index}].strategy"), "required")
                })?,
                health_check: raw.health_check.clone(),
            }),
            RawOutboundProtocol::Shadowsocks => Ok(Self::Shadowsocks {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                method: conversion_method_text(
                    raw.method.as_deref(),
                    format!("outbounds[{index}].method"),
                )?,
                password: conversion_secret_text(
                    raw.password.as_deref(),
                    format!("outbounds[{index}].password"),
                )?,
            }),
            RawOutboundProtocol::Trojan => Ok(Self::Trojan {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                password: conversion_secret_text(
                    raw.password.as_deref(),
                    format!("outbounds[{index}].password"),
                )?,
                tls: raw.tls.clone().ok_or_else(|| {
                    conversion_error(format!("outbounds[{index}].tls"), "required for trojan")
                })?,
            }),
            RawOutboundProtocol::Hysteria2 => Ok(Self::Hysteria2 {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                password: conversion_secret_text(
                    raw.password.as_deref(),
                    format!("outbounds[{index}].password"),
                )?,
                tls: raw.tls.clone().ok_or_else(|| {
                    conversion_error(format!("outbounds[{index}].tls"), "required for hysteria2")
                })?,
                congestion: raw.congestion.unwrap_or_default(),
                bandwidth: raw.bandwidth.unwrap_or_default(),
                mux: super::compile::resolve_quic_mux(raw.mux, index)?,
                obfs: raw
                    .obfs
                    .as_ref()
                    .map(|obfs| Obfs::from_raw(obfs, format!("outbounds[{index}].obfs.password")))
                    .transpose()?,
            }),
            RawOutboundProtocol::Tuic => Ok(Self::Tuic {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                uuid: conversion_uuid_text(
                    raw.uuid.as_deref(),
                    format!("outbounds[{index}].uuid"),
                )?,
                password: conversion_secret_text(
                    raw.password.as_deref(),
                    format!("outbounds[{index}].password"),
                )?,
                tls: raw.tls.clone().ok_or_else(|| {
                    conversion_error(format!("outbounds[{index}].tls"), "required for tuic")
                })?,
                congestion_control: raw.congestion_control.unwrap_or_default(),
                udp_relay_mode: raw.udp_relay_mode.unwrap_or_default(),
                heartbeat_s: raw.heartbeat_s.unwrap_or(10),
                mux: super::compile::resolve_quic_mux(raw.mux, index)?,
            }),
            RawOutboundProtocol::Vless => Ok(Self::Vless {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                uuid: conversion_uuid_text(
                    raw.uuid.as_deref(),
                    format!("outbounds[{index}].uuid"),
                )?,
                tls: raw.tls.clone(),
                transport: raw.transport.clone(),
                mux: super::compile::resolve_mux(
                    raw.mux,
                    raw.transport
                        .as_ref()
                        .map_or(StreamNetwork::Tcp, |transport| transport.network),
                    MuxCapability::VLESS,
                    index,
                )?,
            }),
            RawOutboundProtocol::Vmess => Ok(Self::Vmess {
                tag: raw.tag.clone(),
                server: conversion_server(raw, index)?,
                uuid: conversion_uuid_text(
                    raw.uuid.as_deref(),
                    format!("outbounds[{index}].uuid"),
                )?,
                tls: raw.tls.clone(),
                transport: raw.transport.clone(),
                mux: super::compile::resolve_mux(
                    raw.mux,
                    raw.transport
                        .as_ref()
                        .map_or(StreamNetwork::Tcp, |transport| transport.network),
                    MuxCapability::VMESS,
                    index,
                )?,
                security: raw.security.unwrap_or_default(),
            }),
        }
    }

    pub(crate) fn to_raw(&self) -> RawOutbound {
        match self {
            Self::Direct { tag } => Self::raw_base(tag, RawOutboundProtocol::Direct),
            Self::Http { tag, server } => Self::server_raw(tag, RawOutboundProtocol::Http, server),
            Self::Selector {
                tag,
                nodes,
                strategy,
                health_check,
            } => Self::selector_raw(tag, nodes, *strategy, health_check.clone()),
            Self::Shadowsocks {
                tag,
                server,
                method,
                password,
            } => {
                let mut raw = Self::server_raw(tag, RawOutboundProtocol::Shadowsocks, server);
                raw.method = Some(method.to_string());
                raw.password = Some(password.expose().to_owned());
                raw
            }
            Self::Trojan {
                tag,
                server,
                password,
                tls,
            } => {
                let mut raw = Self::server_raw(tag, RawOutboundProtocol::Trojan, server);
                raw.password = Some(password.expose().to_owned());
                raw.tls = Some(tls.clone());
                raw
            }
            Self::Hysteria2 {
                tag,
                server,
                password,
                tls,
                congestion,
                bandwidth,
                mux,
                obfs,
            } => {
                let mut raw = Self::server_raw(tag, RawOutboundProtocol::Hysteria2, server);
                raw.password = Some(password.expose().to_owned());
                raw.tls = Some(tls.clone());
                raw.congestion = Some(*congestion);
                raw.bandwidth = Some(*bandwidth);
                raw.mux = Some(*mux);
                raw.obfs = obfs.as_ref().map(Obfs::to_raw);
                raw
            }
            Self::Tuic {
                tag,
                server,
                uuid,
                password,
                tls,
                congestion_control,
                udp_relay_mode,
                heartbeat_s,
                mux,
            } => {
                let mut raw = Self::server_raw(tag, RawOutboundProtocol::Tuic, server);
                raw.uuid = Some(uuid.to_string());
                raw.password = Some(password.expose().to_owned());
                raw.tls = Some(tls.clone());
                raw.congestion_control = Some(*congestion_control);
                raw.udp_relay_mode = Some(*udp_relay_mode);
                raw.heartbeat_s = Some(*heartbeat_s);
                raw.mux = Some(*mux);
                raw
            }
            Self::Vless {
                tag,
                server,
                uuid,
                tls,
                transport,
                mux,
            } => Self::vless_raw(RawCommon {
                tag,
                server,
                uuid,
                tls,
                transport,
                mux: *mux,
            }),
            Self::Vmess {
                tag,
                server,
                uuid,
                tls,
                transport,
                mux,
                security,
            } => Self::vmess_raw(
                RawCommon {
                    tag,
                    server,
                    uuid,
                    tls,
                    transport,
                    mux: *mux,
                },
                *security,
            ),
        }
    }

    fn selector_raw(
        tag: &str, nodes: &[String], strategy: Strategy, health_check: Option<HealthCheck>,
    ) -> RawOutbound {
        let mut raw = Self::raw_base(tag, RawOutboundProtocol::Selector);
        raw.nodes = Some(nodes.to_vec());
        raw.strategy = Some(strategy);
        raw.health_check = health_check;
        raw
    }

    fn vless_raw(common: RawCommon<'_>) -> RawOutbound {
        let RawCommon {
            tag,
            server,
            uuid,
            tls,
            transport,
            mux,
        } = common;
        let mut raw = Self::server_raw(tag, RawOutboundProtocol::Vless, server);
        raw.uuid = Some(uuid.to_string());
        raw.tls = tls.clone();
        raw.transport = transport.clone();
        raw.mux = Some(mux);
        raw
    }

    fn vmess_raw(common: RawCommon<'_>, security: VmessSecurity) -> RawOutbound {
        let RawCommon {
            tag,
            server,
            uuid,
            tls,
            transport,
            mux,
        } = common;
        let mut raw = Self::server_raw(tag, RawOutboundProtocol::Vmess, server);
        raw.uuid = Some(uuid.to_string());
        raw.tls = tls.clone();
        raw.transport = transport.clone();
        raw.mux = Some(mux);
        raw.security = Some(security);
        raw
    }

    fn raw_base(tag: &str, protocol: RawOutboundProtocol) -> RawOutbound {
        RawOutbound {
            tag: tag.into(),
            protocol,
            server: None,
            method: None,
            password: None,
            uuid: None,
            tls: None,
            transport: None,
            mux: None,
            security: None,
            nodes: None,
            strategy: None,
            health_check: None,
            congestion_control: None,
            udp_relay_mode: None,
            auth_timeout_s: None,
            heartbeat_s: None,
            congestion: None,
            bandwidth: None,
            udp: None,
            masquerade: None,
            obfs: None,
        }
    }

    fn server_raw(tag: &str, protocol: RawOutboundProtocol, server: &Endpoint) -> RawOutbound {
        let mut raw = Self::raw_base(tag, protocol);
        raw.server = Some(server.to_string());
        raw
    }
}
