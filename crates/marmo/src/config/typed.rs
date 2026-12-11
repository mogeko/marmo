//! Validated configuration values and their conversion from the raw document.

use marmo_net::Endpoint;
use marmo_proto::shadowsocks::Method as SsMethod;
use marmo_proto::vless::Uuid;

use super::raw::{
    RawConfig, RawInbound, RawInboundProtocol, RawInboundUser, RawObfs, RawOutbound,
    RawOutboundProtocol,
};
use super::secret::SecretString;
use super::{
    Bandwidth, ConfigError, ConfigInner, CongestionControl, HealthCheck, Hysteria2Congestion,
    InboundTls, Masquerade, Mux, ObfsKind, Sniffing, Strategy, StreamNetwork, StreamTransport, Tls,
    UdpRelayMode, VmessSecurity,
};
use crate::mux::capability::MuxCapability;

/// One TUIC inbound credential.
#[derive(Clone, PartialEq)]
pub struct TuicUser {
    /// Client UUID.
    pub uuid: Uuid,
    /// Authentication password; redacted and zeroized.
    pub password: SecretString,
}

/// One Hysteria2 inbound credential.
#[derive(Clone, PartialEq)]
pub struct Hysteria2User {
    /// Authentication ID, matched ASCII case-insensitively.
    pub id: String,
    /// Authentication password; redacted and zeroized.
    pub password: SecretString,
}

/// Hysteria2 inbound authentication.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Hysteria2Auth {
    /// One opaque `Hysteria-Auth` string.
    Password(SecretString),
    /// `id:password` credentials.
    Users(Vec<Hysteria2User>),
}

/// Hysteria2 packet obfuscation.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Obfs {
    /// Salamander key/salt packet wrapper.
    Salamander {
        /// Pre-shared key; redacted and zeroized.
        password: SecretString,
    },
}

impl Obfs {
    fn from_raw(raw: &RawObfs, path: String) -> Result<Self, ConfigError> {
        match raw.kind {
            ObfsKind::Salamander => Ok(Self::Salamander {
                password: conversion_secret_text(Some(&raw.password), path)?,
            }),
        }
    }

    fn to_raw(&self) -> RawObfs {
        match self {
            Self::Salamander { password } => RawObfs {
                kind: ObfsKind::Salamander,
                password: password.expose().to_owned(),
            },
        }
    }

    pub(crate) fn transport_options(&self) -> marmo_transport::quic::ObfsOptions<'_> {
        match self {
            Self::Salamander { password } => marmo_transport::quic::ObfsOptions::Salamander {
                password: password.expose().as_bytes(),
            },
        }
    }
}

/// A validated inbound listener.
///
/// The protocol variant carries exactly the fields that protocol uses; endpoint
/// and UUID parsing has already happened. Construct one through
/// [`super::ConfigBuilder::inbound`].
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

    fn from_raw(raw: &RawInbound, index: usize) -> Result<Self, ConfigError> {
        let tag = raw.tag.clone();
        let listen = conversion_endpoint(&raw.listen, format!("inbounds[{index}].listen"))?;
        let sniffing = raw.sniffing.clone();
        match raw.protocol {
            RawInboundProtocol::Socks5 => Ok(Self::Socks5 {
                tag,
                listen,
                sniffing,
            }),
            RawInboundProtocol::Http => Ok(Self::Http {
                tag,
                listen,
                sniffing,
            }),
            RawInboundProtocol::Shadowsocks => {
                Self::shadowsocks_from_raw(raw, index, tag, listen, sniffing)
            }
            RawInboundProtocol::Trojan => Self::trojan_from_raw(raw, index, tag, listen, sniffing),
            RawInboundProtocol::Tuic => Self::tuic_from_raw(raw, index, tag, listen, sniffing),
            RawInboundProtocol::Hysteria2 => Self::hysteria2_from_raw(raw, index, tag, listen),
            RawInboundProtocol::Vless => Self::vless_from_raw(raw, index, tag, listen, sniffing),
            RawInboundProtocol::Vmess => Ok(Self::Vmess {
                tag,
                listen,
                uuid: conversion_uuid_text(raw.uuid.as_deref(), format!("inbounds[{index}].uuid"))?,
                tls: raw.tls.clone(),
                transport: raw.transport.clone(),
                sniffing,
            }),
        }
    }

    fn shadowsocks_from_raw(
        raw: &RawInbound, index: usize, tag: String, listen: Endpoint, sniffing: Option<Sniffing>,
    ) -> Result<Self, ConfigError> {
        let method =
            conversion_method_text(raw.method.as_deref(), format!("inbounds[{index}].method"))?;
        let password = conversion_secret_text(
            raw.password.as_deref(),
            format!("inbounds[{index}].password"),
        )?;
        Ok(Self::Shadowsocks {
            tag,
            listen,
            method,
            password,
            sniffing,
        })
    }

    fn trojan_from_raw(
        raw: &RawInbound, index: usize, tag: String, listen: Endpoint, sniffing: Option<Sniffing>,
    ) -> Result<Self, ConfigError> {
        let password = conversion_secret_text(
            raw.password.as_deref(),
            format!("inbounds[{index}].password"),
        )?;
        let tls = raw.tls.clone().ok_or_else(|| {
            conversion_error(format!("inbounds[{index}].tls"), "required for trojan")
        })?;
        let fallback = match raw.fallback.as_deref() {
            Some(text) => Some(conversion_endpoint(
                text,
                format!("inbounds[{index}].fallback"),
            )?),
            None => None,
        };
        Ok(Self::Trojan {
            tag,
            listen,
            password,
            tls,
            fallback,
            sniffing,
        })
    }

    fn tuic_from_raw(
        raw: &RawInbound, index: usize, tag: String, listen: Endpoint, sniffing: Option<Sniffing>,
    ) -> Result<Self, ConfigError> {
        let users = match raw.users.as_deref() {
            Some(users) => users
                .iter()
                .enumerate()
                .map(|(user_index, user)| {
                    let path = format!("inbounds[{index}].users[{user_index}]");
                    Ok::<_, ConfigError>(TuicUser {
                        uuid: conversion_uuid_text(user.uuid.as_deref(), format!("{path}.uuid"))?,
                        password: conversion_secret_text(
                            Some(&user.password),
                            format!("{path}.password"),
                        )?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => vec![TuicUser {
                uuid: conversion_uuid_text(raw.uuid.as_deref(), format!("inbounds[{index}].uuid"))?,
                password: conversion_secret_text(
                    raw.password.as_deref(),
                    format!("inbounds[{index}].password"),
                )?,
            }],
        };
        let tls = raw.tls.clone().ok_or_else(|| {
            conversion_error(format!("inbounds[{index}].tls"), "required for tuic")
        })?;
        Ok(Self::Tuic {
            tag,
            listen,
            users,
            tls,
            congestion_control: raw.congestion_control.unwrap_or_default(),
            auth_timeout_s: raw.auth_timeout_s.unwrap_or(3),
            sniffing,
        })
    }

    fn hysteria2_from_raw(
        raw: &RawInbound, index: usize, tag: String, listen: Endpoint,
    ) -> Result<Self, ConfigError> {
        let auth = match (raw.password.as_deref(), raw.users.as_deref()) {
            (Some(_), Some(_)) => {
                return Err(conversion_error(
                    format!("inbounds[{index}].users"),
                    "must not be combined with password",
                ));
            }
            (Some(password), None) => Hysteria2Auth::Password(conversion_secret_text(
                Some(password),
                format!("inbounds[{index}].password"),
            )?),
            (None, Some(users)) => Hysteria2Auth::Users(
                users
                    .iter()
                    .enumerate()
                    .map(|(user_index, user)| {
                        let path = format!("inbounds[{index}].users[{user_index}]");
                        let id = user
                            .id
                            .as_deref()
                            .ok_or_else(|| conversion_error(format!("{path}.id"), "required"))?;
                        Ok::<_, ConfigError>(Hysteria2User {
                            id: id.to_owned(),
                            password: conversion_secret_text(
                                Some(&user.password),
                                format!("{path}.password"),
                            )?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            (None, None) => {
                return Err(conversion_error(
                    format!("inbounds[{index}]"),
                    "requires password or users",
                ));
            }
        };
        let tls = raw.tls.clone().ok_or_else(|| {
            conversion_error(format!("inbounds[{index}].tls"), "required for hysteria2")
        })?;
        let obfs = raw
            .obfs
            .as_ref()
            .map(|obfs| Obfs::from_raw(obfs, format!("inbounds[{index}].obfs.password")))
            .transpose()?;
        Ok(Self::Hysteria2 {
            tag,
            listen,
            auth,
            tls,
            congestion: raw.congestion.unwrap_or_default(),
            udp: raw.udp.unwrap_or(true),
            masquerade: raw.masquerade.clone(),
            obfs,
        })
    }

    fn vless_from_raw(
        raw: &RawInbound, index: usize, tag: String, listen: Endpoint, sniffing: Option<Sniffing>,
    ) -> Result<Self, ConfigError> {
        let uuid = conversion_uuid_text(raw.uuid.as_deref(), format!("inbounds[{index}].uuid"))?;
        let tls = raw.tls.clone().ok_or_else(|| {
            conversion_error(format!("inbounds[{index}].tls"), "required for vless")
        })?;
        Ok(Self::Vless {
            tag,
            listen,
            uuid,
            tls,
            transport: raw.transport.clone(),
            sniffing,
        })
    }

    pub(super) fn to_raw(&self) -> RawInbound {
        let mut raw = RawInbound {
            tag: self.tag().into(),
            protocol: RawInboundProtocol::Socks5,
            listen: self.listen().to_string(),
            method: None,
            password: None,
            uuid: None,
            users: None,
            tls: None,
            transport: None,
            fallback: None,
            sniffing: self.sniffing().cloned(),
            congestion_control: None,
            udp_relay_mode: None,
            auth_timeout_s: None,
            heartbeat_s: None,
            congestion: None,
            bandwidth: None,
            udp: None,
            masquerade: None,
            obfs: None,
        };
        match self {
            Self::Socks5 { .. } => raw.protocol = RawInboundProtocol::Socks5,
            Self::Http { .. } => raw.protocol = RawInboundProtocol::Http,
            Self::Shadowsocks {
                method, password, ..
            } => {
                raw.protocol = RawInboundProtocol::Shadowsocks;
                raw.method = Some(method.to_string());
                raw.password = Some(password.expose().to_owned());
            }
            Self::Trojan {
                password,
                tls,
                fallback,
                ..
            } => {
                raw.protocol = RawInboundProtocol::Trojan;
                raw.password = Some(password.expose().to_owned());
                raw.tls = Some(tls.clone());
                raw.fallback = fallback.as_ref().map(ToString::to_string);
            }
            Self::Tuic {
                users,
                tls,
                congestion_control,
                auth_timeout_s,
                ..
            } => {
                raw.protocol = RawInboundProtocol::Tuic;
                raw.users = Some(
                    users
                        .iter()
                        .map(|user| RawInboundUser {
                            uuid: Some(user.uuid.to_string()),
                            id: None,
                            password: user.password.expose().to_owned(),
                        })
                        .collect(),
                );
                raw.tls = Some(tls.clone());
                raw.congestion_control = Some(*congestion_control);
                raw.auth_timeout_s = Some(*auth_timeout_s);
            }
            Self::Hysteria2 {
                auth,
                tls,
                congestion,
                udp,
                masquerade,
                obfs,
                ..
            } => {
                raw.protocol = RawInboundProtocol::Hysteria2;
                match auth {
                    Hysteria2Auth::Password(password) => {
                        raw.password = Some(password.expose().to_owned());
                    }
                    Hysteria2Auth::Users(users) => {
                        raw.users = Some(
                            users
                                .iter()
                                .map(|user| RawInboundUser {
                                    uuid: None,
                                    id: Some(user.id.clone()),
                                    password: user.password.expose().to_owned(),
                                })
                                .collect(),
                        );
                    }
                }
                raw.tls = Some(tls.clone());
                raw.congestion = Some(*congestion);
                raw.udp = Some(*udp);
                raw.masquerade = masquerade.clone();
                raw.obfs = obfs.as_ref().map(Obfs::to_raw);
            }
            Self::Vless {
                uuid,
                tls,
                transport,
                ..
            } => {
                raw.protocol = RawInboundProtocol::Vless;
                raw.uuid = Some(uuid.to_string());
                raw.tls = Some(tls.clone());
                raw.transport = transport.clone();
            }
            Self::Vmess {
                uuid,
                tls,
                transport,
                ..
            } => {
                raw.protocol = RawInboundProtocol::Vmess;
                raw.uuid = Some(uuid.to_string());
                raw.tls = tls.clone();
                raw.transport = transport.clone();
            }
        }
        raw
    }
}

/// A validated outbound or selector.
///
/// Construct one through [`super::ConfigBuilder::outbound`].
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

    fn from_raw(raw: &RawOutbound, index: usize) -> Result<Self, ConfigError> {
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
                mux: crate::validate::resolve_quic_mux(raw.mux, index)?,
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
                mux: crate::validate::resolve_quic_mux(raw.mux, index)?,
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
                mux: crate::validate::resolve_mux(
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
                mux: crate::validate::resolve_mux(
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

    pub(super) fn to_raw(&self) -> RawOutbound {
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
            } => Self::vless_raw(tag, server, uuid, tls, transport, *mux),
            Self::Vmess {
                tag,
                server,
                uuid,
                tls,
                transport,
                mux,
                security,
            } => Self::vmess_raw(tag, server, uuid, tls, transport, *mux, *security),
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

    fn vless_raw(
        tag: &str, server: &Endpoint, uuid: &Uuid, tls: &Option<Tls>,
        transport: &Option<StreamTransport>, mux: Mux,
    ) -> RawOutbound {
        let mut raw = Self::server_raw(tag, RawOutboundProtocol::Vless, server);
        raw.uuid = Some(uuid.to_string());
        raw.tls = tls.clone();
        raw.transport = transport.clone();
        raw.mux = Some(mux);
        raw
    }

    fn vmess_raw(
        tag: &str, server: &Endpoint, uuid: &Uuid, tls: &Option<Tls>,
        transport: &Option<StreamTransport>, mux: Mux, security: VmessSecurity,
    ) -> RawOutbound {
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

impl ConfigInner {
    pub(super) fn from_raw(raw: &RawConfig) -> Result<Self, ConfigError> {
        let mut inbounds = Vec::with_capacity(raw.inbounds.len());
        for (index, inbound) in raw.inbounds.iter().enumerate() {
            inbounds.push(Inbound::from_raw(inbound, index)?);
        }
        let mut outbounds = Vec::with_capacity(raw.outbounds.len());
        for (index, outbound) in raw.outbounds.iter().enumerate() {
            outbounds.push(Outbound::from_raw(outbound, index)?);
        }
        Ok(Self {
            version: raw.version,
            limits: raw.limits.clone(),
            process: raw.process.clone(),
            dns: raw.dns.clone(),
            inbounds,
            outbounds,
            route: raw.route.clone(),
        })
    }
}

fn conversion_error(path: String, message: impl Into<String>) -> ConfigError {
    ConfigError::Validate {
        path,
        message: message.into(),
    }
}

fn conversion_endpoint(text: &str, path: String) -> Result<Endpoint, ConfigError> {
    Endpoint::parse(text).map_err(|_| conversion_error(path, format!("invalid endpoint '{text}'")))
}

fn conversion_server(raw: &RawOutbound, index: usize) -> Result<Endpoint, ConfigError> {
    let text = raw
        .server
        .as_deref()
        .ok_or_else(|| conversion_error(format!("outbounds[{index}].server"), "required"))?;
    conversion_endpoint(text, format!("outbounds[{index}].server"))
}

fn conversion_method_text(method: Option<&str>, path: String) -> Result<SsMethod, ConfigError> {
    method
        .and_then(SsMethod::parse)
        .ok_or_else(|| conversion_error(path, "required or unsupported shadowsocks method"))
}

fn conversion_secret_text(value: Option<&str>, path: String) -> Result<SecretString, ConfigError> {
    value
        .map(|text| SecretString::new(text.to_owned()))
        .ok_or_else(|| conversion_error(path, "required"))
}

fn conversion_uuid_text(text: Option<&str>, path: String) -> Result<Uuid, ConfigError> {
    text.and_then(|value| Uuid::parse(value).ok())
        .ok_or_else(|| conversion_error(path, "required or invalid UUID"))
}
