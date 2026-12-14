//! Outbound, selector, and transport validation.

use super::super::model::Outbound;
use super::super::model::auth::Obfs;
use super::conversion_error;
use super::conversion_method_text;
use super::conversion_secret_text;
use super::conversion_server;
use super::conversion_uuid_text;
use super::transport::{is_h3_alpn, validate_alpn, validate_transport_shape};
use super::*;
use crate::capability::MuxCapability;
use crate::config::{HealthCheck, Mux, MuxMode, MuxUdp, StreamNetwork};

pub(super) fn validate_outbound(
    outbound: &RawOutbound, index: usize, outbounds: &[RawOutbound],
) -> Result<(), ConfigError> {
    if outbound.tag.is_empty() {
        return Err(fail(format!("outbounds[{index}].tag"), "must not be empty"));
    }
    if outbound.tag == "reject" {
        return Err(fail(
            format!("outbounds[{index}].tag"),
            "'reject' is reserved",
        ));
    }
    if outbound.tag == "direct" && outbound.protocol != RawOutboundProtocol::Direct {
        return Err(fail(
            format!("outbounds[{index}].tag"),
            "'direct' is reserved for direct",
        ));
    }
    for previous in &outbounds[..index] {
        if previous.tag == outbound.tag {
            return Err(fail(
                format!("outbounds[{index}].tag"),
                format!("duplicate '{}'", outbound.tag),
            ));
        }
    }

    if outbound.protocol != RawOutboundProtocol::Tuic
        && (outbound.congestion_control.is_some()
            || outbound.udp_relay_mode.is_some()
            || outbound.auth_timeout_s.is_some()
            || outbound.heartbeat_s.is_some())
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "congestion_control, udp_relay_mode, auth_timeout_s, and heartbeat_s only apply to tuic",
        ));
    }
    if outbound.protocol != RawOutboundProtocol::Hysteria2
        && (outbound.congestion.is_some()
            || outbound.bandwidth.is_some()
            || outbound.udp.is_some()
            || outbound.masquerade.is_some()
            || outbound.obfs.is_some())
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "congestion, bandwidth, udp, masquerade, and obfs only apply to hysteria2",
        ));
    }

    match outbound.protocol {
        RawOutboundProtocol::Direct => validate_direct(outbound, index)?,
        RawOutboundProtocol::Http => validate_http(outbound, index)?,
        RawOutboundProtocol::Shadowsocks => {
            validate_shadowsocks_outbound(outbound, index)?;
        }
        RawOutboundProtocol::Selector => {
            validate_selector(outbound, index, outbounds)?;
        }
        RawOutboundProtocol::Trojan => validate_trojan(outbound, index)?,
        RawOutboundProtocol::Tuic => validate_tuic(outbound, index)?,
        RawOutboundProtocol::Hysteria2 => validate_hysteria2(outbound, index)?,
        RawOutboundProtocol::Vless => validate_vless(outbound, index)?,
        RawOutboundProtocol::Vmess => validate_vmess(outbound, index)?,
    }
    Ok(())
}

pub(super) fn validate_direct(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    reject_vless_fields(outbound, index)?;
    if outbound.server.is_some() || outbound.method.is_some() || outbound.password.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "direct does not take server or credentials",
        ));
    }
    Ok(())
}

pub(super) fn validate_http(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    reject_vless_fields(outbound, index)?;
    let server = outbound
        .server
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].server"), "required for http"))?;
    if Endpoint::parse(server).is_err() {
        return Err(fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server}'"),
        ));
    }
    if outbound.method.is_some() || outbound.password.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "http does not take method or password",
        ));
    }
    Ok(())
}

pub(super) fn validate_shadowsocks_outbound(
    outbound: &RawOutbound, index: usize,
) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    reject_vless_fields(outbound, index)?;
    let server = outbound.server.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].server"),
            "required for shadowsocks",
        )
    })?;
    if Endpoint::parse(server).is_err() {
        return Err(fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server}'"),
        ));
    }
    let method = outbound.method.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].method"),
            "required for shadowsocks",
        )
    })?;
    let Some(key_len) = ss2022_key_len(method) else {
        return Err(fail(
            format!("outbounds[{index}].method"),
            format!("unsupported '{method}'"),
        ));
    };
    let password = outbound.password.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].password"),
            "required for shadowsocks",
        )
    })?;
    if !valid_ss2022_key(password, key_len) {
        return Err(fail(
            format!("outbounds[{index}].password"),
            "invalid base64 or key length",
        ));
    }
    Ok(())
}

pub(super) fn validate_selector(
    outbound: &RawOutbound, index: usize, outbounds: &[RawOutbound],
) -> Result<(), ConfigError> {
    reject_vless_fields(outbound, index)?;
    if outbound.server.is_some() || outbound.method.is_some() || outbound.password.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "selector does not take server or credentials",
        ));
    }
    let nodes = outbound
        .nodes
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].nodes"), "required for selector"))?;
    if nodes.is_empty() {
        return Err(fail(
            format!("outbounds[{index}].nodes"),
            "must not be empty",
        ));
    }
    if outbound.strategy.is_none() {
        return Err(fail(
            format!("outbounds[{index}].strategy"),
            "required for selector",
        ));
    }
    if let Some(health) = outbound.health_check.as_ref() {
        if Endpoint::parse(&health.target).is_err() {
            return Err(fail(
                format!("outbounds[{index}].health_check.target"),
                "invalid endpoint",
            ));
        }
        if health.interval_s == 0 || health.timeout_s == 0 {
            return Err(fail(
                format!("outbounds[{index}].health_check"),
                "intervals must be positive",
            ));
        }
        if health.timeout_s > health.interval_s {
            return Err(fail(
                format!("outbounds[{index}].health_check"),
                "timeout exceeds interval",
            ));
        }
    }

    for (node_index, node) in nodes.iter().enumerate() {
        if node.is_empty() {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "empty tag",
            ));
        }
        if node == &outbound.tag {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "refers to itself",
            ));
        }
        let Some(candidate) = outbounds.iter().find(|item| &item.tag == node) else {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                format!("unknown '{node}'"),
            ));
        };
        if candidate.protocol == RawOutboundProtocol::Selector {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "nested selectors are not supported",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_trojan(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    if outbound.method.is_some()
        || outbound.uuid.is_some()
        || outbound.mux.is_some()
        || outbound.security.is_some()
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "trojan does not take method, uuid, mux, or security",
        ));
    }
    if outbound.transport.is_some() {
        return Err(fail(
            format!("outbounds[{index}].transport"),
            "only applies to vless or vmess",
        ));
    }
    let server_text = outbound
        .server
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].server"), "required for trojan"))?;
    let server = Endpoint::parse(server_text).map_err(|_| {
        fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server_text}'"),
        )
    })?;
    let password = outbound.password.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].password"),
            "required for trojan",
        )
    })?;
    if password.is_empty() {
        return Err(fail(
            format!("outbounds[{index}].password"),
            "must not be empty",
        ));
    }
    let tls = outbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("outbounds[{index}].tls"), "required for trojan"))?;
    validate_outbound_tls(tls, &server, index)
}

pub(super) fn validate_tuic(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    if outbound.method.is_some()
        || outbound.transport.is_some()
        || outbound.security.is_some()
        || outbound.auth_timeout_s.is_some()
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "tuic does not take method, transport, security, or auth_timeout_s",
        ));
    }
    let server_text = outbound
        .server
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].server"), "required for tuic"))?;
    let server = Endpoint::parse(server_text).map_err(|_| {
        fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server_text}'"),
        )
    })?;
    let uuid = outbound
        .uuid
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].uuid"), "required for tuic"))?;
    if !valid_uuid(uuid) {
        return Err(fail(format!("outbounds[{index}].uuid"), "invalid UUID"));
    }
    let password = outbound
        .password
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].password"), "required for tuic"))?;
    if password.is_empty() {
        return Err(fail(
            format!("outbounds[{index}].password"),
            "must not be empty",
        ));
    }
    let tls = outbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("outbounds[{index}].tls"), "required for tuic"))?;
    validate_outbound_tls(tls, &server, index)?;
    let base = format!("outbounds[{index}].tls");
    if let Some(alpn) = tls.alpn.as_deref()
        && (alpn.is_empty() || alpn.len() > 8)
    {
        return Err(fail(
            format!("{base}.alpn"),
            "tuic requires 1..8 ALPN protocols",
        ));
    }
    if let Some(heartbeat) = outbound.heartbeat_s
        && heartbeat > 3600
    {
        return Err(fail(
            format!("outbounds[{index}].heartbeat_s"),
            "must be 0..3600",
        ));
    }
    resolve_quic_mux(outbound.mux, index)?;
    Ok(())
}

pub(super) fn validate_hysteria2(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    if outbound.method.is_some()
        || outbound.uuid.is_some()
        || outbound.transport.is_some()
        || outbound.security.is_some()
        || outbound.udp.is_some()
        || outbound.masquerade.is_some()
        || outbound.auth_timeout_s.is_some()
        || outbound.heartbeat_s.is_some()
        || outbound.congestion_control.is_some()
        || outbound.udp_relay_mode.is_some()
    {
        return Err(fail(
            format!("outbounds[{index}]"),
            "hysteria2 does not take method, uuid, transport, security, udp, masquerade, auth_timeout_s, heartbeat_s, congestion_control, or udp_relay_mode",
        ));
    }
    let server_text = outbound.server.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].server"),
            "required for hysteria2",
        )
    })?;
    let server = Endpoint::parse(server_text).map_err(|_| {
        fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server_text}'"),
        )
    })?;
    let password = outbound.password.as_deref().ok_or_else(|| {
        fail(
            format!("outbounds[{index}].password"),
            "required for hysteria2",
        )
    })?;
    if password.is_empty() {
        return Err(fail(
            format!("outbounds[{index}].password"),
            "must not be empty",
        ));
    }
    let tls = outbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("outbounds[{index}].tls"), "required for hysteria2"))?;
    validate_outbound_tls(tls, &server, index)?;
    if let Some(alpn) = tls.alpn.as_deref()
        && (alpn.is_empty() || alpn.len() > 8)
    {
        return Err(fail(
            format!("outbounds[{index}].tls.alpn"),
            "hysteria2 requires 1..8 ALPN protocols",
        ));
    }
    super::inbound::validate_obfs(outbound.obfs.as_ref(), index, "outbounds")?;
    if outbound.congestion == Some(crate::config::Hysteria2Congestion::Brutal)
        && outbound
            .bandwidth
            .as_ref()
            .is_none_or(|bandwidth| bandwidth.up_bps == 0 && bandwidth.down_bps == 0)
    {
        return Err(fail(
            format!("outbounds[{index}].bandwidth"),
            "brutal requires a positive up_bps or down_bps",
        ));
    }
    resolve_quic_mux(outbound.mux, index)?;
    Ok(())
}

pub(super) fn validate_vless(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    if outbound.method.is_some() || outbound.password.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "vless does not take method or password",
        ));
    }
    if outbound.security.is_some() {
        return Err(fail(
            format!("outbounds[{index}].security"),
            "only applies to vmess",
        ));
    }
    let server_text = outbound
        .server
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].server"), "required for vless"))?;
    let server = Endpoint::parse(server_text).map_err(|_| {
        fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server_text}'"),
        )
    })?;
    let uuid = outbound
        .uuid
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].uuid"), "required for vless"))?;
    if !valid_uuid(uuid) {
        return Err(fail(format!("outbounds[{index}].uuid"), "invalid UUID"));
    }
    if let Some(tls) = outbound.tls.as_ref() {
        validate_outbound_tls(tls, &server, index)?;
    }
    validate_outbound_transport(outbound, index)?;
    resolve_mux(
        outbound.mux,
        transport_network(outbound),
        MuxCapability::VLESS,
        index,
    )?;
    Ok(())
}

pub(super) fn validate_vmess(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    reject_selector_fields(outbound, index)?;
    if outbound.method.is_some() || outbound.password.is_some() {
        return Err(fail(
            format!("outbounds[{index}]"),
            "vmess does not take method or password",
        ));
    }
    let server_text = outbound
        .server
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].server"), "required for vmess"))?;
    let server = Endpoint::parse(server_text).map_err(|_| {
        fail(
            format!("outbounds[{index}].server"),
            format!("invalid endpoint '{server_text}'"),
        )
    })?;
    let uuid = outbound
        .uuid
        .as_deref()
        .ok_or_else(|| fail(format!("outbounds[{index}].uuid"), "required for vmess"))?;
    if !valid_uuid(uuid) {
        return Err(fail(format!("outbounds[{index}].uuid"), "invalid UUID"));
    }
    if let Some(tls) = outbound.tls.as_ref() {
        validate_outbound_tls(tls, &server, index)?;
    }
    validate_outbound_transport(outbound, index)?;
    resolve_mux(
        outbound.mux,
        transport_network(outbound),
        MuxCapability::VMESS,
        index,
    )?;
    Ok(())
}

fn transport_network(outbound: &RawOutbound) -> StreamNetwork {
    outbound
        .transport
        .as_ref()
        .map_or(StreamNetwork::Tcp, |transport| transport.network)
}

pub(super) fn validate_outbound_tls(
    tls: &Tls, server: &Endpoint, index: usize,
) -> Result<(), ConfigError> {
    if let Some(sni) = tls.sni.as_deref()
        && sni.is_empty()
    {
        return Err(fail(
            format!("outbounds[{index}].tls.sni"),
            "must not be empty",
        ));
    }
    if !tls.insecure && tls.sni.is_none() && server.is_ip() {
        return Err(fail(
            format!("outbounds[{index}].tls.sni"),
            "required for an IP server",
        ));
    }
    if tls.insecure && !is_loopback(server) {
        return Err(fail(
            format!("outbounds[{index}].tls.insecure"),
            "only allowed for a loopback test server; use a trusted certificate",
        ));
    }
    if !(1..=600).contains(&tls.handshake_timeout_s) {
        return Err(fail(
            format!("outbounds[{index}].tls.handshake_timeout_s"),
            "must be 1..600",
        ));
    }
    let has_certificate = tls.client_certificate.is_some();
    let has_private_key = tls.client_private_key.is_some();
    if has_certificate != has_private_key {
        return Err(fail(
            format!("outbounds[{index}].tls.client_certificate"),
            "requires client_private_key and vice versa",
        ));
    }
    if let Some(value) = tls.client_certificate.as_deref()
        && !valid_pem(value)
    {
        return Err(fail(
            format!("outbounds[{index}].tls.client_certificate"),
            "must be inline PEM (ADR-0023); file paths are not accepted",
        ));
    }
    if let Some(value) = tls.client_private_key.as_deref()
        && !valid_pem(value)
    {
        return Err(fail(
            format!("outbounds[{index}].tls.client_private_key"),
            "must be inline PEM (ADR-0023); file paths are not accepted",
        ));
    }
    validate_alpn(
        tls.alpn.as_deref(),
        tls.required_alpn.as_deref(),
        &format!("outbounds[{index}].tls"),
    )
}

pub(super) fn validate_outbound_transport(
    outbound: &RawOutbound, index: usize,
) -> Result<(), ConfigError> {
    validate_outbound_transport_fields(outbound.transport.as_ref(), outbound.tls.as_ref(), index)
}

pub(super) fn validate_outbound_transport_fields(
    transport: Option<&StreamTransport>, outbound_tls: Option<&Tls>, index: usize,
) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let base = format!("outbounds[{index}].transport");
    validate_transport_shape(transport, &base)?;
    if transport.origins.is_some() {
        return Err(fail(
            format!("{base}.origins"),
            "only applies to a WebSocket inbound",
        ));
    }
    match transport.network {
        StreamNetwork::Ws => {
            if let Some(tls) = outbound_tls
                && let Some(alpn) = tls.alpn.as_deref()
                && !alpn.is_empty()
                && !contains(alpn, "http/1.1")
            {
                return Err(fail(
                    format!("outbounds[{index}].tls.alpn"),
                    "must contain 'http/1.1' for the ws transport",
                ));
            }
        }
        StreamNetwork::H2 | StreamNetwork::Grpc => {
            let tls = outbound_tls.ok_or_else(|| {
                fail(
                    format!("outbounds[{index}].tls"),
                    "required for the h2/grpc transport",
                )
            })?;
            if let Some(alpn) = tls.alpn.as_deref()
                && !contains(alpn, "h2")
            {
                return Err(fail(
                    format!("outbounds[{index}].tls.alpn"),
                    "must contain 'h2' for the h2/grpc transport",
                ));
            }
            if let Some(required) = tls.required_alpn.as_deref()
                && required != "h2"
            {
                return Err(fail(
                    format!("outbounds[{index}].tls.required_alpn"),
                    "must be 'h2' for the h2/grpc transport",
                ));
            }
        }
        StreamNetwork::Xhttp => {
            let tls = outbound_tls.ok_or_else(|| {
                fail(
                    format!("outbounds[{index}].tls"),
                    "required for the xhttp transport",
                )
            })?;
            let alpn = tls.alpn.as_deref();
            let wants_h3 = tls.required_alpn.as_deref() == Some("h3")
                || alpn.is_some_and(|alpn| alpn.iter().any(|protocol| protocol == "h3"));
            if wants_h3 {
                if !alpn.is_some_and(is_h3_alpn) {
                    return Err(fail(
                        format!("outbounds[{index}].tls.alpn"),
                        "h3 must be the only ALPN protocol for xhttp",
                    ));
                }
                if tls.required_alpn.as_deref() != Some("h3") {
                    return Err(fail(
                        format!("outbounds[{index}].tls.required_alpn"),
                        "must be 'h3' for the xhttp h3 transport",
                    ));
                }
            } else {
                if let Some(alpn) = alpn
                    && !contains(alpn, "h2")
                {
                    return Err(fail(
                        format!("outbounds[{index}].tls.alpn"),
                        "must contain 'h2' for the xhttp transport",
                    ));
                }
                if let Some(required) = tls.required_alpn.as_deref()
                    && required != "h2"
                {
                    return Err(fail(
                        format!("outbounds[{index}].tls.required_alpn"),
                        "must be 'h2' for the xhttp transport",
                    ));
                }
            }
        }
        StreamNetwork::Tcp => {}
    }
    Ok(())
}

impl Outbound {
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
                mux: resolve_quic_mux(raw.mux, index)?,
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
                mux: resolve_quic_mux(raw.mux, index)?,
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
                mux: resolve_mux(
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
                mux: resolve_mux(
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

pub(super) fn validate_typed_outbounds(outbounds: &mut [Outbound]) -> Result<(), ConfigError> {
    for (index, outbound) in outbounds.iter_mut().enumerate() {
        normalize_typed_mux(outbound, index)?;
    }
    for (index, outbound) in outbounds.iter().enumerate() {
        super::capability::check_typed_outbound(outbound, index)?;
        validate_typed_outbound(outbound, index, outbounds)?;
    }
    Ok(())
}

fn normalize_typed_mux(outbound: &mut Outbound, index: usize) -> Result<(), ConfigError> {
    match outbound {
        Outbound::Tuic { mux, .. } | Outbound::Hysteria2 { mux, .. } => {
            *mux = resolve_quic_mux(Some(*mux), index)?;
        }
        Outbound::Vless { mux, transport, .. } => {
            let network = transport_network_fields(transport.as_ref());
            *mux = resolve_mux(Some(*mux), network, MuxCapability::VLESS, index)?;
        }
        Outbound::Vmess { mux, transport, .. } => {
            let network = transport_network_fields(transport.as_ref());
            *mux = resolve_mux(Some(*mux), network, MuxCapability::VMESS, index)?;
        }
        _ => {}
    }
    Ok(())
}

fn validate_typed_outbound(
    outbound: &Outbound, index: usize, outbounds: &[Outbound],
) -> Result<(), ConfigError> {
    let tag = outbound.tag();
    if tag.is_empty() {
        return Err(fail(format!("outbounds[{index}].tag"), "must not be empty"));
    }
    if tag == "reject" {
        return Err(fail(
            format!("outbounds[{index}].tag"),
            "'reject' is reserved",
        ));
    }
    if tag == "direct" && !matches!(outbound, Outbound::Direct { .. }) {
        return Err(fail(
            format!("outbounds[{index}].tag"),
            "'direct' is reserved for direct",
        ));
    }
    if outbounds[..index]
        .iter()
        .any(|previous| previous.tag() == tag)
    {
        return Err(fail(
            format!("outbounds[{index}].tag"),
            format!("duplicate '{tag}'"),
        ));
    }
    match outbound {
        Outbound::Direct { .. } | Outbound::Http { .. } => Ok(()),
        Outbound::Selector {
            nodes,
            health_check,
            ..
        } => validate_typed_selector(outbound, nodes, health_check.as_ref(), index, outbounds),
        Outbound::Shadowsocks {
            method, password, ..
        } => {
            if !valid_ss2022_key(password.expose(), method.key_len()) {
                return Err(fail(
                    format!("outbounds[{index}].password"),
                    "invalid base64 or key length",
                ));
            }
            Ok(())
        }
        Outbound::Trojan {
            server,
            password,
            tls,
            ..
        } => {
            if password.expose().is_empty() {
                return Err(fail(
                    format!("outbounds[{index}].password"),
                    "must not be empty",
                ));
            }
            validate_outbound_tls(tls, server, index)
        }
        Outbound::Tuic {
            server,
            password,
            tls,
            heartbeat_s,
            mux,
            ..
        } => {
            if password.expose().is_empty() {
                return Err(fail(
                    format!("outbounds[{index}].password"),
                    "must not be empty",
                ));
            }
            validate_outbound_tls(tls, server, index)?;
            if let Some(alpn) = tls.alpn.as_deref()
                && (alpn.is_empty() || alpn.len() > 8)
            {
                return Err(fail(
                    format!("outbounds[{index}].tls.alpn"),
                    "tuic requires 1..8 ALPN protocols",
                ));
            }
            if *heartbeat_s > 3600 {
                return Err(fail(
                    format!("outbounds[{index}].heartbeat_s"),
                    "must be 0..3600",
                ));
            }
            resolve_quic_mux(Some(*mux), index)?;
            Ok(())
        }
        Outbound::Hysteria2 {
            server,
            password,
            tls,
            congestion,
            bandwidth,
            mux,
            obfs,
            ..
        } => {
            if password.expose().is_empty() {
                return Err(fail(
                    format!("outbounds[{index}].password"),
                    "must not be empty",
                ));
            }
            validate_outbound_tls(tls, server, index)?;
            if let Some(alpn) = tls.alpn.as_deref()
                && (alpn.is_empty() || alpn.len() > 8)
            {
                return Err(fail(
                    format!("outbounds[{index}].tls.alpn"),
                    "hysteria2 requires 1..8 ALPN protocols",
                ));
            }
            if let Some(Obfs::Salamander { password }) = obfs.as_ref() {
                super::inbound::validate_obfs_password(password.expose(), index, "outbounds")?;
            }
            if *congestion == crate::config::Hysteria2Congestion::Brutal
                && bandwidth.up_bps == 0
                && bandwidth.down_bps == 0
            {
                return Err(fail(
                    format!("outbounds[{index}].bandwidth"),
                    "brutal requires a positive up_bps or down_bps",
                ));
            }
            resolve_quic_mux(Some(*mux), index)?;
            Ok(())
        }
        Outbound::Vless {
            server,
            tls,
            transport,
            mux,
            ..
        } => {
            if let Some(tls) = tls.as_ref() {
                validate_outbound_tls(tls, server, index)?;
            }
            validate_outbound_transport_fields(transport.as_ref(), tls.as_ref(), index)?;
            let network = transport_network_fields(transport.as_ref());
            resolve_mux(Some(*mux), network, MuxCapability::VLESS, index)?;
            Ok(())
        }
        Outbound::Vmess {
            server,
            tls,
            transport,
            mux,
            ..
        } => {
            if let Some(tls) = tls.as_ref() {
                validate_outbound_tls(tls, server, index)?;
            }
            validate_outbound_transport_fields(transport.as_ref(), tls.as_ref(), index)?;
            let network = transport_network_fields(transport.as_ref());
            resolve_mux(Some(*mux), network, MuxCapability::VMESS, index)?;
            Ok(())
        }
    }
}

fn validate_typed_selector(
    outbound: &Outbound, nodes: &[String], health: Option<&HealthCheck>, index: usize,
    outbounds: &[Outbound],
) -> Result<(), ConfigError> {
    if nodes.is_empty() {
        return Err(fail(
            format!("outbounds[{index}].nodes"),
            "must not be empty",
        ));
    }
    if let Some(health) = health {
        if Endpoint::parse(&health.target).is_err() {
            return Err(fail(
                format!("outbounds[{index}].health_check.target"),
                "invalid endpoint",
            ));
        }
        if health.interval_s == 0 || health.timeout_s == 0 {
            return Err(fail(
                format!("outbounds[{index}].health_check"),
                "intervals must be positive",
            ));
        }
        if health.timeout_s > health.interval_s {
            return Err(fail(
                format!("outbounds[{index}].health_check"),
                "timeout exceeds interval",
            ));
        }
    }
    for (node_index, node) in nodes.iter().enumerate() {
        if node.is_empty() {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "empty tag",
            ));
        }
        if node == outbound.tag() {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "refers to itself",
            ));
        }
        let Some(candidate) = outbounds.iter().find(|item| item.tag() == node) else {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                format!("unknown '{node}'"),
            ));
        };
        if matches!(candidate, Outbound::Selector { .. }) {
            return Err(fail(
                format!("outbounds[{index}].nodes[{node_index}]"),
                "nested selectors are not supported",
            ));
        }
    }
    Ok(())
}

fn transport_network_fields(transport: Option<&StreamTransport>) -> StreamNetwork {
    transport.map_or(StreamNetwork::Tcp, |transport| transport.network)
}
