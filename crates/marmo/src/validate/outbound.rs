//! Outbound, selector, and transport validation.

use super::transport::{is_h3_alpn, validate_alpn, validate_transport_shape};
use super::*;
use crate::mux::capability::MuxCapability;

pub(super) fn validate_outbounds(outbounds: &[RawOutbound]) -> Result<(), ConfigError> {
    for (index, outbound) in outbounds.iter().enumerate() {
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
        return Err(fail(
            format!("{path}.udp"),
            "udp carriage is protocol-specific for this outbound",
        ));
    }
    let mode = match raw.mode {
        MuxMode::Off => MuxMode::Off,
        MuxMode::Auto | MuxMode::Transport => MuxMode::Transport,
        MuxMode::Protocol => {
            return Err(fail(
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
            return Err(fail(
                format!("{path}.udp"),
                "xudp is only supported by vless",
            ));
        }
        if network == StreamNetwork::Xhttp {
            return Err(fail(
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
                return Err(fail(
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
        return Err(fail(
            format!("{path}.mode"),
            "protocol mux is not supported by this protocol",
        ));
    }
    if mode == MuxMode::Protocol && network == StreamNetwork::Xhttp {
        return Err(fail(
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
                return Err(fail(
                    format!("{path}.udp"),
                    "xudp cannot be combined with protocol mux",
                ));
            }
            MuxUdp::Xudp
        }
        MuxUdp::Mux => {
            if mode != MuxMode::Protocol {
                return Err(fail(
                    format!("{path}.udp"),
                    "udp mux requires protocol mode",
                ));
            }
            MuxUdp::Mux
        }
    };

    Ok(Mux { mode, udp })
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
    let Some(transport) = outbound.transport.as_ref() else {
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
            if let Some(tls) = outbound.tls.as_ref()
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
            let tls = outbound.tls.as_ref().ok_or_else(|| {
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
            let tls = outbound.tls.as_ref().ok_or_else(|| {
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
