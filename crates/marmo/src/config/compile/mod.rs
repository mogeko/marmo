//! Single-pass semantic validation and raw-to-typed compilation for [`Config`].
//!
//! Parsing rejects unknown fields and malformed JSON. This module validates
//! cross-field constraints and converts each section in declaration order:
//! version, limits, process, dns, inbounds, outbounds, and route. Paths match
//! the JSON field layout.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use marmo_net::{Cidr, Endpoint};
use zeroize::Zeroize as _;

use std::collections::HashSet;
use std::net::SocketAddr;

use crate::config::{
    ClientAuth, ConfigError, Dns as ConfigDns, DnsProtocol, DnsServer, Limits as ConfigLimits,
    MAX_HYSTERIA2_USERS, MAX_TUIC_USERS, ObfsKind, Process as ConfigProcess, RawConfig, RawInbound,
    RawInboundProtocol, RawObfs, RawOutbound, RawOutboundProtocol, Route, Rule, Sniffing,
    StreamNetwork, StreamTransport, Tls, XhttpMode, Xmux, XmuxRange,
};
use marmo_proto::id::Uuid;
use marmo_proto::shadowsocks::Method as SsMethod;

use super::ConfigInner;
use super::model::auth::Obfs;
use super::model::{Inbound, Outbound};
use super::secret::SecretString;

mod capability;
mod dns;
mod inbound;
mod outbound;
mod route;
mod transport;

use dns::validate_dns;
use inbound::validate_inbound;
use outbound::validate_outbound;
use route::validate_route;

/// Compiles one raw document into validated typed state in one traversal.
pub(crate) fn config(raw: &RawConfig) -> Result<ConfigInner, ConfigError> {
    if raw.version != 3 {
        let message = match raw.version {
            1 => "version 1 is not supported by the Rust schema; version 2 carries inline PEM TLS credentials (ADR-0023)"
                .to_owned(),
            2 => "version 2 is not supported; version 3 replaces the mux/xudp booleans with the mux object (ADR-0044)"
                .to_owned(),
            other => format!("unsupported version {other}"),
        };
        return Err(fail("version", message));
    }
    validate_limits(&raw.limits)?;
    validate_process(&raw.process)?;
    capability::check_dns(raw.dns.as_ref())?;
    if let Some(dns) = raw.dns.as_ref() {
        validate_dns(dns)?;
    }
    let mut inbounds = Vec::with_capacity(raw.inbounds.len());
    for (index, inbound) in raw.inbounds.iter().enumerate() {
        capability::check_inbound(inbound, index)?;
        validate_inbound(inbound, index, &raw.inbounds[..index])?;
        inbounds.push(Inbound::from_raw(inbound, index)?);
    }
    let mut outbounds = Vec::with_capacity(raw.outbounds.len());
    for (index, outbound) in raw.outbounds.iter().enumerate() {
        capability::check_outbound(outbound, index)?;
        validate_outbound(outbound, index, &raw.outbounds)?;
        outbounds.push(Outbound::from_raw(outbound, index)?);
    }
    validate_route(&raw.route, &raw.outbounds, &raw.inbounds)?;
    Ok(ConfigInner {
        version: raw.version,
        limits: raw.limits.clone(),
        process: raw.process.clone(),
        dns: raw.dns.clone(),
        inbounds,
        outbounds,
        route: raw.route.clone(),
    })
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

impl Obfs {
    pub(super) fn from_raw(raw: &RawObfs, path: String) -> Result<Self, ConfigError> {
        match raw.kind {
            ObfsKind::Salamander => Ok(Self::Salamander {
                password: conversion_secret_text(Some(&raw.password), path)?,
            }),
        }
    }
}

pub(crate) fn validate_typed(inner: &mut ConfigInner) -> Result<(), ConfigError> {
    validate_limits(&inner.limits)?;
    validate_process(&inner.process)?;
    capability::check_dns(inner.dns.as_ref())?;
    if let Some(dns) = inner.dns.as_ref() {
        validate_dns(dns)?;
    }
    inbound::validate_typed_inbounds(&inner.inbounds)?;
    outbound::validate_typed_outbounds(&mut inner.outbounds)?;
    route::validate_typed_route(&inner.route, &inner.outbounds, &inner.inbounds)?;
    Ok(())
}

fn validate_limits(limits: &ConfigLimits) -> Result<(), ConfigError> {
    if limits.max_connections > 65_535 {
        return Err(fail("limits.max_connections", "must be at most 65535"));
    }
    if !(1..=600).contains(&limits.handshake_timeout_s) {
        return Err(fail("limits.handshake_timeout_s", "must be 1..600"));
    }
    if limits.idle_timeout_s > 86_400 {
        return Err(fail("limits.idle_timeout_s", "must be at most 86400"));
    }
    if limits.uplink_only_s > 86_400 {
        return Err(fail("limits.uplink_only_s", "must be at most 86400"));
    }
    if limits.downlink_only_s > 86_400 {
        return Err(fail("limits.downlink_only_s", "must be at most 86400"));
    }
    if !(4 * 1024 * 1024..=1024 * 1024 * 1024).contains(&limits.session_memory_bytes) {
        return Err(fail(
            "limits.session_memory_bytes",
            "must be between 4194304 and 1073741824",
        ));
    }
    if limits.max_outbound_connections > 65_535 {
        return Err(fail(
            "limits.max_outbound_connections",
            "must be at most 65535",
        ));
    }
    if limits.max_outbound_sessions > 65_535 {
        return Err(fail(
            "limits.max_outbound_sessions",
            "must be at most 65535",
        ));
    }
    Ok(())
}

fn validate_process(process: &ConfigProcess) -> Result<(), ConfigError> {
    if process.cache_ttl_s > 3600 {
        return Err(fail("process.cache_ttl_s", "must be at most 3600"));
    }
    if !(1..=500).contains(&process.lookup_timeout_ms) {
        return Err(fail("process.lookup_timeout_ms", "must be 1..500"));
    }
    if !(1..=1024).contains(&process.max_inflight) {
        return Err(fail("process.max_inflight", "must be 1..1024"));
    }
    Ok(())
}

fn reject_selector_fields(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    if outbound.nodes.is_some() || outbound.strategy.is_some() || outbound.health_check.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "group fields only apply to selector",
        ));
    }
    Ok(())
}

fn reject_vless_fields(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    if outbound.uuid.is_some()
        || outbound.tls.is_some()
        || outbound.mux.is_some()
        || outbound.security.is_some()
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "uuid/mux/security only apply to vless or vmess; tls applies to vless/trojan/vmess",
        ));
    }
    if outbound.transport.is_some() {
        return Err(fail(
            format!("outbounds[{index}].transport"),
            "only applies to vless or vmess",
        ));
    }
    Ok(())
}

fn ss2022_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" => Some(32),
        _ => None,
    }
}

fn valid_ss2022_key(password: &str, expected_len: usize) -> bool {
    let Ok(mut decoded) = STANDARD.decode(password) else {
        return false;
    };
    let valid = decoded.len() == expected_len;
    decoded.zeroize();
    valid
}

fn valid_uuid(text: &str) -> bool {
    match text.len() {
        32 => text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        36 => {
            let bytes = text.as_bytes();
            for (index, byte) in bytes.iter().enumerate() {
                if matches!(index, 8 | 13 | 18 | 23) {
                    if *byte != b'-' {
                        return false;
                    }
                } else if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn is_loopback(endpoint: &Endpoint) -> bool {
    // Only a literal loopback IP is a test server. A name such as `localhost`
    // is resolved later and can be pointed at a non-loopback address by hosts
    // files, search domains, or a custom resolver.
    endpoint.ip().is_some_and(|ip| ip.is_loopback())
}

fn valid_pem(text: &str) -> bool {
    let text = text.trim_start();
    text.starts_with("-----BEGIN ") && text.contains("-----END ")
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 255
        && path.starts_with('/')
        && !path.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 255 && !host.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
}

fn is_http_token(text: &str) -> bool {
    text.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

fn contains(protocols: &[String], wanted: &str) -> bool {
    protocols.iter().any(|protocol| protocol == wanted)
}

fn fail(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Validate {
        path: path.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests;
