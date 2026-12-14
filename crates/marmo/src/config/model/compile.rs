//! Raw-to-typed configuration conversion.

use marmo_net::Endpoint;
use marmo_proto::shadowsocks::Method as SsMethod;
use marmo_proto::vless::Uuid;

use super::super::raw::{RawConfig, RawOutbound};
use super::super::secret::SecretString;
use super::super::{ConfigError, ConfigInner, Mux, MuxMode, MuxUdp, StreamNetwork};
use super::inbound::Inbound;
use super::outbound::Outbound;
use crate::capability::MuxCapability;

impl ConfigInner {
    pub(crate) fn from_raw(raw: &RawConfig) -> Result<Self, ConfigError> {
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

pub(super) fn conversion_error(path: String, message: impl Into<String>) -> ConfigError {
    ConfigError::Validate {
        path,
        message: message.into(),
    }
}

pub(super) fn conversion_endpoint(text: &str, path: String) -> Result<Endpoint, ConfigError> {
    Endpoint::parse(text).map_err(|_| conversion_error(path, format!("invalid endpoint '{text}'")))
}

pub(super) fn conversion_server(raw: &RawOutbound, index: usize) -> Result<Endpoint, ConfigError> {
    let text = raw
        .server
        .as_deref()
        .ok_or_else(|| conversion_error(format!("outbounds[{index}].server"), "required"))?;
    conversion_endpoint(text, format!("outbounds[{index}].server"))
}

pub(super) fn conversion_method_text(
    method: Option<&str>, path: String,
) -> Result<SsMethod, ConfigError> {
    method
        .and_then(SsMethod::parse)
        .ok_or_else(|| conversion_error(path, "required or unsupported shadowsocks method"))
}

pub(super) fn conversion_secret_text(
    value: Option<&str>, path: String,
) -> Result<SecretString, ConfigError> {
    value
        .map(|text| SecretString::new(text.to_owned()))
        .ok_or_else(|| conversion_error(path, "required"))
}

pub(super) fn conversion_uuid_text(text: Option<&str>, path: String) -> Result<Uuid, ConfigError> {
    text.and_then(|value| Uuid::parse(value).ok())
        .ok_or_else(|| conversion_error(path, "required or invalid UUID"))
}

/// Resolves the `mux` object for a QUIC-only protocol.
pub(crate) fn resolve_quic_mux(raw: Option<Mux>, index: usize) -> Result<Mux, ConfigError> {
    let path = format!("outbounds[{index}].mux");
    let Some(raw) = raw else {
        return Ok(Mux {
            mode: MuxMode::Off,
            udp: MuxUdp::Auto,
        });
    };
    if raw.udp != MuxUdp::Auto {
        return Err(conversion_error(
            format!("{path}.udp"),
            "udp carriage is protocol-specific for this outbound",
        ));
    }
    let mode = match raw.mode {
        MuxMode::Off => MuxMode::Off,
        MuxMode::Auto | MuxMode::Transport => MuxMode::Transport,
        MuxMode::Protocol => {
            return Err(conversion_error(
                format!("{path}.mode"),
                "protocol mux is not supported by this protocol",
            ));
        }
    };
    Ok(Mux {
        mode,
        udp: MuxUdp::Auto,
    })
}

/// Resolves the `mux` object to concrete carrier and UDP policies.
pub(crate) fn resolve_mux(
    raw: Option<Mux>, network: StreamNetwork, capability: MuxCapability, index: usize,
) -> Result<Mux, ConfigError> {
    let path = format!("outbounds[{index}].mux");
    let Some(raw) = raw else {
        return Ok(Mux {
            mode: MuxMode::Off,
            udp: MuxUdp::Stream,
        });
    };

    let h2_carrier = matches!(network, StreamNetwork::H2 | StreamNetwork::Grpc);
    if raw.udp == MuxUdp::Xudp {
        if !capability.xudp {
            return Err(conversion_error(
                format!("{path}.udp"),
                "xudp is only supported by vless",
            ));
        }
        if network == StreamNetwork::Xhttp {
            return Err(conversion_error(
                format!("{path}.udp"),
                "xudp is not supported over xhttp",
            ));
        }
    }

    let mode = match raw.mode {
        MuxMode::Off => MuxMode::Off,
        MuxMode::Protocol => MuxMode::Protocol,
        MuxMode::Transport => {
            if !h2_carrier {
                return Err(conversion_error(
                    format!("{path}.mode"),
                    "transport reuse requires h2 or grpc",
                ));
            }
            MuxMode::Transport
        }
        MuxMode::Auto => {
            if raw.udp == MuxUdp::Mux {
                MuxMode::Protocol
            } else if raw.udp == MuxUdp::Xudp {
                if h2_carrier {
                    MuxMode::Transport
                } else {
                    MuxMode::Off
                }
            } else if h2_carrier {
                MuxMode::Transport
            } else if network == StreamNetwork::Xhttp || !capability.protocol {
                MuxMode::Off
            } else {
                MuxMode::Protocol
            }
        }
    };

    if mode == MuxMode::Protocol && !capability.protocol {
        return Err(conversion_error(
            format!("{path}.mode"),
            "protocol mux is not supported by this protocol",
        ));
    }
    if mode == MuxMode::Protocol && network == StreamNetwork::Xhttp {
        return Err(conversion_error(
            format!("{path}.mode"),
            "Mux.Cool is not supported over xhttp",
        ));
    }

    let udp = match raw.udp {
        MuxUdp::Auto => {
            if mode == MuxMode::Protocol {
                MuxUdp::Mux
            } else {
                MuxUdp::Stream
            }
        }
        MuxUdp::Stream => MuxUdp::Stream,
        MuxUdp::Xudp => {
            if mode == MuxMode::Protocol {
                return Err(conversion_error(
                    format!("{path}.udp"),
                    "xudp cannot be combined with protocol mux",
                ));
            }
            MuxUdp::Xudp
        }
        MuxUdp::Mux => {
            if mode != MuxMode::Protocol {
                return Err(conversion_error(
                    format!("{path}.udp"),
                    "udp mux requires protocol mode",
                ));
            }
            MuxUdp::Mux
        }
    };

    Ok(Mux { mode, udp })
}
