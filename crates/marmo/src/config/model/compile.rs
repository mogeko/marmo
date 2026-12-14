//! Raw-to-typed configuration conversion.

use marmo_net::Endpoint;
use marmo_proto::shadowsocks::Method as SsMethod;
use marmo_proto::vless::Uuid;

use super::super::raw::{RawConfig, RawOutbound};
use super::super::secret::SecretString;
use super::super::{ConfigError, ConfigInner};
use super::inbound::Inbound;
use super::outbound::Outbound;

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
