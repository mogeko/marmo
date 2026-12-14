//! Inbound protocol and transport validation.

use super::super::model::Inbound;
use super::super::model::auth::Obfs;
use super::super::model::auth::{Hysteria2Auth, Hysteria2User, TuicUser};
use super::conversion_endpoint;
use super::conversion_error;
use super::conversion_method_text;
use super::conversion_secret_text;
use super::conversion_uuid_text;
use super::transport::{is_h3_alpn, validate_alpn, validate_transport_shape};
use super::*;

pub(super) fn validate_inbound(
    inbound: &RawInbound, index: usize, previous: &[RawInbound],
) -> Result<(), ConfigError> {
    if inbound.tag.is_empty() {
        return Err(fail(format!("inbounds[{index}].tag"), "must not be empty"));
    }
    for previous in previous {
        if previous.tag == inbound.tag {
            return Err(fail(
                format!("inbounds[{index}].tag"),
                format!("duplicate '{}'", inbound.tag),
            ));
        }
    }

    let endpoint = Endpoint::parse(&inbound.listen).map_err(|_| {
        fail(
            format!("inbounds[{index}].listen"),
            format!("invalid endpoint '{}'", inbound.listen),
        )
    })?;
    if !endpoint.is_ip() {
        return Err(fail(
            format!("inbounds[{index}].listen"),
            "must be an IP endpoint",
        ));
    }

    validate_sniffing(inbound.sniffing.as_ref(), index)?;
    if inbound.users.is_some()
        && !matches!(
            inbound.protocol,
            RawInboundProtocol::Tuic | RawInboundProtocol::Hysteria2
        )
    {
        return Err(fail(
            format!("inbounds[{index}].users"),
            "only applies to tuic and hysteria2",
        ));
    }
    if inbound.protocol != RawInboundProtocol::Tuic
        && (inbound.congestion_control.is_some()
            || inbound.udp_relay_mode.is_some()
            || inbound.auth_timeout_s.is_some()
            || inbound.heartbeat_s.is_some())
    {
        return Err(fail(
            format!("inbounds[{index}]"),
            "congestion_control, udp_relay_mode, auth_timeout_s, and heartbeat_s only apply to tuic",
        ));
    }
    if inbound.protocol != RawInboundProtocol::Hysteria2
        && (inbound.congestion.is_some()
            || inbound.bandwidth.is_some()
            || inbound.udp.is_some()
            || inbound.masquerade.is_some()
            || inbound.obfs.is_some())
    {
        return Err(fail(
            format!("inbounds[{index}]"),
            "congestion, bandwidth, udp, masquerade, and obfs only apply to hysteria2",
        ));
    }

    match inbound.protocol {
        RawInboundProtocol::Socks5 | RawInboundProtocol::Http => {
            if inbound.method.is_some()
                || inbound.password.is_some()
                || inbound.uuid.is_some()
                || inbound.tls.is_some()
                || inbound.transport.is_some()
                || inbound.fallback.is_some()
            {
                return Err(fail(
                    format!("inbounds[{index}]"),
                    "socks5/http do not take credentials, TLS, or fallback",
                ));
            }
        }
        RawInboundProtocol::Shadowsocks => validate_shadowsocks_inbound(inbound, index)?,
        RawInboundProtocol::Trojan => validate_trojan_inbound(inbound, index)?,
        RawInboundProtocol::Tuic => validate_tuic_inbound(inbound, index)?,
        RawInboundProtocol::Hysteria2 => validate_hysteria2_inbound(inbound, index)?,
        RawInboundProtocol::Vless => validate_vless_inbound(inbound, index)?,
        RawInboundProtocol::Vmess => validate_vmess_inbound(inbound, index)?,
    }
    Ok(())
}

pub(super) fn validate_sniffing(
    sniffing: Option<&Sniffing>, index: usize,
) -> Result<(), ConfigError> {
    let Some(sniffing) = sniffing else {
        return Ok(());
    };
    let Some(protocols) = sniffing.protocols.as_deref() else {
        return Ok(());
    };
    if !sniffing.enabled {
        return Err(fail(
            format!("inbounds[{index}].sniffing.protocols"),
            "requires enabled",
        ));
    }
    if protocols.is_empty() {
        return Err(fail(
            format!("inbounds[{index}].sniffing.protocols"),
            "must not be empty",
        ));
    }
    for (protocol_index, protocol) in protocols.iter().enumerate() {
        if protocols[..protocol_index].contains(protocol) {
            return Err(fail(
                format!("inbounds[{index}].sniffing.protocols[{protocol_index}]"),
                "duplicate value",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_shadowsocks_inbound(
    inbound: &RawInbound, index: usize,
) -> Result<(), ConfigError> {
    if inbound.uuid.is_some()
        || inbound.tls.is_some()
        || inbound.transport.is_some()
        || inbound.fallback.is_some()
    {
        return Err(fail(
            format!("inbounds[{index}]"),
            "uuid/tls/transport/fallback do not apply to shadowsocks",
        ));
    }
    let method = inbound.method.as_deref().ok_or_else(|| {
        fail(
            format!("inbounds[{index}].method"),
            "required for shadowsocks",
        )
    })?;
    let Some(key_len) = ss2022_key_len(method) else {
        return Err(fail(
            format!("inbounds[{index}].method"),
            format!("unsupported '{method}'"),
        ));
    };
    let password = inbound.password.as_deref().ok_or_else(|| {
        fail(
            format!("inbounds[{index}].password"),
            "required for shadowsocks",
        )
    })?;
    if !valid_ss2022_key(password, key_len) {
        return Err(fail(
            format!("inbounds[{index}].password"),
            "invalid base64 or key length",
        ));
    }
    Ok(())
}

pub(super) fn validate_trojan_inbound(
    inbound: &RawInbound, index: usize,
) -> Result<(), ConfigError> {
    if inbound.method.is_some() || inbound.uuid.is_some() {
        return Err(fail(
            format!("inbounds[{index}]"),
            "trojan does not take method or uuid",
        ));
    }
    if inbound.transport.is_some() {
        return Err(fail(
            format!("inbounds[{index}].transport"),
            "only applies to vless",
        ));
    }
    let password = inbound
        .password
        .as_deref()
        .ok_or_else(|| fail(format!("inbounds[{index}].password"), "required for trojan"))?;
    if password.is_empty() {
        return Err(fail(
            format!("inbounds[{index}].password"),
            "must not be empty",
        ));
    }
    let tls = inbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("inbounds[{index}].tls"), "required for trojan"))?;
    validate_inbound_tls(tls, index)?;
    validate_inbound_tls_auth(tls, index)?;

    if let Some(fallback) = inbound.fallback.as_deref() {
        if fallback.is_empty() {
            return Err(fail(
                format!("inbounds[{index}].fallback"),
                "must not be empty",
            ));
        }
        if Endpoint::parse(fallback).is_err() {
            return Err(fail(
                format!("inbounds[{index}].fallback"),
                format!("invalid endpoint '{fallback}'"),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_tuic_inbound(inbound: &RawInbound, index: usize) -> Result<(), ConfigError> {
    if inbound.method.is_some()
        || inbound.transport.is_some()
        || inbound.fallback.is_some()
        || inbound.udp_relay_mode.is_some()
        || inbound.heartbeat_s.is_some()
    {
        return Err(fail(
            format!("inbounds[{index}]"),
            "tuic does not take method, transport, fallback, udp_relay_mode, or heartbeat_s",
        ));
    }
    if let Some(users) = inbound.users.as_deref() {
        if inbound.uuid.is_some() || inbound.password.is_some() {
            return Err(fail(
                format!("inbounds[{index}].users"),
                "must not be combined with uuid or password",
            ));
        }
        if users.is_empty() {
            return Err(fail(
                format!("inbounds[{index}].users"),
                "must not be empty",
            ));
        }
        if users.len() > MAX_TUIC_USERS {
            return Err(fail(
                format!("inbounds[{index}].users"),
                format!("must contain at most {MAX_TUIC_USERS} entries"),
            ));
        }
        let mut seen = HashSet::with_capacity(users.len());
        for (user_index, user) in users.iter().enumerate() {
            let path = format!("inbounds[{index}].users[{user_index}]");
            if user.id.is_some() {
                return Err(fail(format!("{path}.id"), "does not apply to tuic"));
            }
            let uuid = user
                .uuid
                .as_deref()
                .ok_or_else(|| fail(format!("{path}.uuid"), "required for tuic"))?;
            let uuid =
                Uuid::parse(uuid).map_err(|_| fail(format!("{path}.uuid"), "invalid UUID"))?;
            if user.password.is_empty() {
                return Err(fail(format!("{path}.password"), "must not be empty"));
            }
            if !seen.insert(uuid) {
                return Err(fail(format!("{path}.uuid"), "duplicate UUID"));
            }
        }
    } else {
        let uuid = inbound
            .uuid
            .as_deref()
            .ok_or_else(|| fail(format!("inbounds[{index}].uuid"), "required for tuic"))?;
        if !valid_uuid(uuid) {
            return Err(fail(format!("inbounds[{index}].uuid"), "invalid UUID"));
        }
        let password = inbound
            .password
            .as_deref()
            .ok_or_else(|| fail(format!("inbounds[{index}].password"), "required for tuic"))?;
        if password.is_empty() {
            return Err(fail(
                format!("inbounds[{index}].password"),
                "must not be empty",
            ));
        }
    }
    let tls = inbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("inbounds[{index}].tls"), "required for tuic"))?;
    validate_inbound_tls(tls, index)?;
    validate_inbound_tls_auth(tls, index)?;
    validate_tuic_alpn(tls, index)?;
    if let Some(timeout) = inbound.auth_timeout_s
        && !(1..=60).contains(&timeout)
    {
        return Err(fail(
            format!("inbounds[{index}].auth_timeout_s"),
            "must be 1..60",
        ));
    }
    Ok(())
}

fn validate_tuic_alpn(tls: &crate::config::InboundTls, index: usize) -> Result<(), ConfigError> {
    let base = format!("inbounds[{index}].tls");
    validate_alpn(tls.alpn.as_deref(), None, &base)?;
    if let Some(alpn) = tls.alpn.as_deref()
        && (alpn.is_empty() || alpn.len() > 8)
    {
        return Err(fail(
            format!("{base}.alpn"),
            "tuic requires 1..8 ALPN protocols",
        ));
    }
    Ok(())
}

pub(super) fn validate_hysteria2_inbound(
    inbound: &RawInbound, index: usize,
) -> Result<(), ConfigError> {
    if inbound.method.is_some()
        || inbound.uuid.is_some()
        || inbound.transport.is_some()
        || inbound.fallback.is_some()
        || inbound.sniffing.is_some()
        || inbound.bandwidth.is_some()
    {
        return Err(fail(
            format!("inbounds[{index}]"),
            "hysteria2 does not take method, uuid, transport, fallback, sniffing, or bandwidth",
        ));
    }
    match (inbound.password.as_deref(), inbound.users.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(fail(
                format!("inbounds[{index}].users"),
                "must not be combined with password",
            ));
        }
        (Some(password), None) => {
            if password.is_empty() {
                return Err(fail(
                    format!("inbounds[{index}].password"),
                    "must not be empty",
                ));
            }
        }
        (None, Some(users)) => {
            if users.is_empty() {
                return Err(fail(
                    format!("inbounds[{index}].users"),
                    "must not be empty",
                ));
            }
            if users.len() > MAX_HYSTERIA2_USERS {
                return Err(fail(
                    format!("inbounds[{index}].users"),
                    format!("must contain at most {MAX_HYSTERIA2_USERS} entries"),
                ));
            }
            let mut seen = HashSet::with_capacity(users.len());
            for (user_index, user) in users.iter().enumerate() {
                let path = format!("inbounds[{index}].users[{user_index}]");
                if user.uuid.is_some() {
                    return Err(fail(format!("{path}.uuid"), "does not apply to hysteria2"));
                }
                let id = user
                    .id
                    .as_deref()
                    .ok_or_else(|| fail(format!("{path}.id"), "required for hysteria2"))?;
                if id.is_empty() {
                    return Err(fail(format!("{path}.id"), "must not be empty"));
                }
                if !id.is_ascii() {
                    return Err(fail(format!("{path}.id"), "must be ASCII"));
                }
                if id.contains(':') {
                    return Err(fail(format!("{path}.id"), "must not contain ':'"));
                }
                if user.password.is_empty() {
                    return Err(fail(format!("{path}.password"), "must not be empty"));
                }
                if !seen.insert(id.to_ascii_lowercase()) {
                    return Err(fail(format!("{path}.id"), "duplicate ID"));
                }
            }
        }
        (None, None) => {
            return Err(fail(
                format!("inbounds[{index}].password"),
                "required for hysteria2 unless users is set",
            ));
        }
    }
    let tls = inbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("inbounds[{index}].tls"), "required for hysteria2"))?;
    validate_inbound_tls(tls, index)?;
    validate_inbound_tls_auth(tls, index)?;
    validate_hysteria2_alpn(tls, index)?;
    if let Some(masquerade) = inbound.masquerade.as_ref() {
        validate_masquerade(masquerade, &format!("inbounds[{index}].masquerade"))?;
    }
    validate_obfs(inbound.obfs.as_ref(), index, "inbounds")?;
    Ok(())
}

pub(super) fn validate_typed_inbounds(inbounds: &[Inbound]) -> Result<(), ConfigError> {
    let mut tags = HashSet::with_capacity(inbounds.len());
    for (index, inbound) in inbounds.iter().enumerate() {
        super::capability::check_typed_inbound(inbound, index)?;
        let tag = inbound.tag();
        if tag.is_empty() {
            return Err(fail(format!("inbounds[{index}].tag"), "must not be empty"));
        }
        if !tags.insert(tag) {
            return Err(fail(
                format!("inbounds[{index}].tag"),
                format!("duplicate '{tag}'"),
            ));
        }
        if !inbound.listen().is_ip() {
            return Err(fail(
                format!("inbounds[{index}].listen"),
                "must be an IP endpoint",
            ));
        }
        validate_typed_inbound(inbound, index)?;
    }
    Ok(())
}

fn validate_typed_inbound(inbound: &Inbound, index: usize) -> Result<(), ConfigError> {
    match inbound {
        Inbound::Socks5 { sniffing, .. } | Inbound::Http { sniffing, .. } => {
            validate_sniffing(sniffing.as_ref(), index)
        }
        Inbound::Shadowsocks {
            method,
            password,
            sniffing,
            ..
        } => {
            validate_sniffing(sniffing.as_ref(), index)?;
            if !valid_ss2022_key(password.expose(), method.key_len()) {
                return Err(fail(
                    format!("inbounds[{index}].password"),
                    "invalid base64 or key length",
                ));
            }
            Ok(())
        }
        Inbound::Trojan {
            password,
            tls,
            sniffing,
            ..
        } => {
            validate_sniffing(sniffing.as_ref(), index)?;
            if password.expose().is_empty() {
                return Err(fail(
                    format!("inbounds[{index}].password"),
                    "must not be empty",
                ));
            }
            validate_inbound_tls(tls, index)?;
            validate_inbound_tls_auth(tls, index)
        }
        Inbound::Tuic {
            users,
            tls,
            auth_timeout_s,
            sniffing,
            ..
        } => {
            validate_sniffing(sniffing.as_ref(), index)?;
            validate_typed_tuic_users(users, index)?;
            validate_inbound_tls(tls, index)?;
            validate_inbound_tls_auth(tls, index)?;
            validate_tuic_alpn(tls, index)?;
            if !(1..=60).contains(auth_timeout_s) {
                return Err(fail(
                    format!("inbounds[{index}].auth_timeout_s"),
                    "must be 1..60",
                ));
            }
            Ok(())
        }
        Inbound::Hysteria2 {
            auth,
            tls,
            masquerade,
            obfs,
            ..
        } => {
            validate_typed_hysteria2_auth(auth, index)?;
            validate_inbound_tls(tls, index)?;
            validate_inbound_tls_auth(tls, index)?;
            validate_hysteria2_alpn(tls, index)?;
            if let Some(masquerade) = masquerade.as_ref() {
                validate_masquerade(masquerade, &format!("inbounds[{index}].masquerade"))?;
            }
            if let Some(Obfs::Salamander { password }) = obfs.as_ref() {
                validate_obfs_password(password.expose(), index, "inbounds")?;
            }
            Ok(())
        }
        Inbound::Vless {
            tls,
            transport,
            sniffing,
            ..
        } => {
            validate_sniffing(sniffing.as_ref(), index)?;
            validate_inbound_tls(tls, index)?;
            validate_inbound_tls_auth(tls, index)?;
            validate_alpn(tls.alpn.as_deref(), None, &format!("inbounds[{index}].tls"))?;
            validate_inbound_transport_fields(transport.as_ref(), Some(tls), index, true)
        }
        Inbound::Vmess {
            tls,
            transport,
            sniffing,
            ..
        } => {
            validate_sniffing(sniffing.as_ref(), index)?;
            if let Some(tls) = tls.as_ref() {
                validate_inbound_tls(tls, index)?;
                validate_inbound_tls_auth(tls, index)?;
                validate_alpn(tls.alpn.as_deref(), None, &format!("inbounds[{index}].tls"))?;
            }
            validate_inbound_transport_fields(transport.as_ref(), tls.as_ref(), index, false)
        }
    }
}

fn validate_typed_tuic_users(users: &[TuicUser], index: usize) -> Result<(), ConfigError> {
    if users.is_empty() {
        return Err(fail(
            format!("inbounds[{index}].users"),
            "must not be empty",
        ));
    }
    if users.len() > MAX_TUIC_USERS {
        return Err(fail(
            format!("inbounds[{index}].users"),
            format!("must contain at most {MAX_TUIC_USERS} entries"),
        ));
    }
    let mut seen = HashSet::with_capacity(users.len());
    for (user_index, user) in users.iter().enumerate() {
        let path = format!("inbounds[{index}].users[{user_index}]");
        if user.password.expose().is_empty() {
            return Err(fail(format!("{path}.password"), "must not be empty"));
        }
        if !seen.insert(&user.uuid) {
            return Err(fail(format!("{path}.uuid"), "duplicate UUID"));
        }
    }
    Ok(())
}

fn validate_typed_hysteria2_auth(auth: &Hysteria2Auth, index: usize) -> Result<(), ConfigError> {
    match auth {
        Hysteria2Auth::Password(password) => {
            if password.expose().is_empty() {
                return Err(fail(
                    format!("inbounds[{index}].password"),
                    "must not be empty",
                ));
            }
            Ok(())
        }
        Hysteria2Auth::Users(users) => {
            if users.is_empty() {
                return Err(fail(
                    format!("inbounds[{index}].users"),
                    "must not be empty",
                ));
            }
            if users.len() > MAX_HYSTERIA2_USERS {
                return Err(fail(
                    format!("inbounds[{index}].users"),
                    format!("must contain at most {MAX_HYSTERIA2_USERS} entries"),
                ));
            }
            let mut seen = HashSet::with_capacity(users.len());
            for (user_index, user) in users.iter().enumerate() {
                let path = format!("inbounds[{index}].users[{user_index}]");
                if user.id.is_empty() {
                    return Err(fail(format!("{path}.id"), "must not be empty"));
                }
                if !user.id.is_ascii() {
                    return Err(fail(format!("{path}.id"), "must be ASCII"));
                }
                if user.id.contains(':') {
                    return Err(fail(format!("{path}.id"), "must not contain ':'"));
                }
                if user.password.expose().is_empty() {
                    return Err(fail(format!("{path}.password"), "must not be empty"));
                }
                if !seen.insert(user.id.to_ascii_lowercase()) {
                    return Err(fail(format!("{path}.id"), "duplicate ID"));
                }
            }
            Ok(())
        }
    }
}

pub(super) fn validate_hysteria2_alpn(
    tls: &crate::config::InboundTls, index: usize,
) -> Result<(), ConfigError> {
    let base = format!("inbounds[{index}].tls");
    validate_alpn(tls.alpn.as_deref(), None, &base)?;
    if let Some(alpn) = tls.alpn.as_deref()
        && (alpn.is_empty() || alpn.len() > 8)
    {
        return Err(fail(
            format!("{base}.alpn"),
            "hysteria2 requires 1..8 ALPN protocols",
        ));
    }
    Ok(())
}

pub(super) fn validate_obfs(
    obfs: Option<&RawObfs>, index: usize, direction: &str,
) -> Result<(), ConfigError> {
    let Some(obfs) = obfs else {
        return Ok(());
    };
    validate_obfs_password(&obfs.password, index, direction)
}

pub(super) fn validate_obfs_password(
    password: &str, index: usize, direction: &str,
) -> Result<(), ConfigError> {
    let path = format!("{direction}[{index}].obfs.password");
    if !(4..=1024).contains(&password.len()) {
        return Err(fail(path, "must be between 4 and 1024 bytes"));
    }
    Ok(())
}

pub(super) fn validate_masquerade(
    masquerade: &crate::config::Masquerade, base: &str,
) -> Result<(), ConfigError> {
    if matches!(masquerade.kind, crate::config::MasqueradeKind::Provider) {
        if !masquerade.content.is_empty() {
            return Err(fail(
                format!("{base}.content"),
                "must be empty for provider",
            ));
        }
        if !masquerade.headers.is_empty() {
            return Err(fail(
                format!("{base}.headers"),
                "must be empty for provider",
            ));
        }
        if masquerade.status_code != 200 {
            return Err(fail(
                format!("{base}.status_code"),
                "must be 200 for provider",
            ));
        }
        return Ok(());
    }
    if masquerade.content.len() > 64 * 1024 {
        return Err(fail(format!("{base}.content"), "must be at most 64 KiB"));
    }
    if !(100..=599).contains(&masquerade.status_code) {
        return Err(fail(format!("{base}.status_code"), "must be 100..599"));
    }
    if masquerade.headers.len() > 16 {
        return Err(fail(format!("{base}.headers"), "too many headers"));
    }
    for (name, value) in &masquerade.headers {
        if name.len() > 64 || !is_http_token(name) {
            return Err(fail(
                format!("{base}.headers.{name}"),
                "invalid header name",
            ));
        }
        if value.len() > 1024
            || value
                .bytes()
                .any(|byte| byte != b'\t' && !(0x20..=0x7e).contains(&byte))
        {
            return Err(fail(
                format!("{base}.headers.{name}"),
                "invalid header value",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_vless_inbound(
    inbound: &RawInbound, index: usize,
) -> Result<(), ConfigError> {
    if inbound.method.is_some() || inbound.password.is_some() || inbound.fallback.is_some() {
        return Err(fail(
            format!("inbounds[{index}]"),
            "vless does not take method, password, or fallback",
        ));
    }
    let uuid = inbound
        .uuid
        .as_deref()
        .ok_or_else(|| fail(format!("inbounds[{index}].uuid"), "required for vless"))?;
    if !valid_uuid(uuid) {
        return Err(fail(format!("inbounds[{index}].uuid"), "invalid UUID"));
    }
    let tls = inbound
        .tls
        .as_ref()
        .ok_or_else(|| fail(format!("inbounds[{index}].tls"), "required for vless"))?;
    validate_inbound_tls(tls, index)?;
    validate_inbound_tls_auth(tls, index)?;
    validate_alpn(tls.alpn.as_deref(), None, &format!("inbounds[{index}].tls"))?;
    validate_inbound_transport(inbound, index, true)
}

pub(super) fn validate_vmess_inbound(
    inbound: &RawInbound, index: usize,
) -> Result<(), ConfigError> {
    if inbound.method.is_some() || inbound.password.is_some() || inbound.fallback.is_some() {
        return Err(fail(
            format!("inbounds[{index}]"),
            "vmess does not take method, password, or fallback",
        ));
    }
    let uuid = inbound
        .uuid
        .as_deref()
        .ok_or_else(|| fail(format!("inbounds[{index}].uuid"), "required for vmess"))?;
    if !valid_uuid(uuid) {
        return Err(fail(format!("inbounds[{index}].uuid"), "invalid UUID"));
    }
    if let Some(tls) = inbound.tls.as_ref() {
        validate_inbound_tls(tls, index)?;
        validate_inbound_tls_auth(tls, index)?;
        validate_alpn(tls.alpn.as_deref(), None, &format!("inbounds[{index}].tls"))?;
    }
    validate_inbound_transport(inbound, index, false)
}

pub(super) fn validate_inbound_tls(
    tls: &crate::config::InboundTls, index: usize,
) -> Result<(), ConfigError> {
    if !valid_pem(&tls.certificate) {
        return Err(fail(
            format!("inbounds[{index}].tls.certificate"),
            "must be inline PEM (ADR-0023); file paths are not accepted",
        ));
    }
    if !valid_pem(&tls.private_key) {
        return Err(fail(
            format!("inbounds[{index}].tls.private_key"),
            "must be inline PEM (ADR-0023); file paths are not accepted",
        ));
    }
    if !(1..=600).contains(&tls.handshake_timeout_s) {
        return Err(fail(
            format!("inbounds[{index}].tls.handshake_timeout_s"),
            "must be 1..600",
        ));
    }
    Ok(())
}

pub(super) fn validate_inbound_tls_auth(
    tls: &crate::config::InboundTls, index: usize,
) -> Result<(), ConfigError> {
    match (tls.client_auth, tls.client_ca.as_deref()) {
        (ClientAuth::None, None) => Ok(()),
        (ClientAuth::None, Some("")) => Err(fail(
            format!("inbounds[{index}].tls.client_ca"),
            "must not be empty",
        )),
        (ClientAuth::None, Some(_)) => Err(fail(
            format!("inbounds[{index}].tls.client_ca"),
            "requires client_auth",
        )),
        (_, None) => Err(fail(
            format!("inbounds[{index}].tls.client_ca"),
            "required when client_auth is enabled",
        )),
        (_, Some(value)) if !valid_pem(value) => Err(fail(
            format!("inbounds[{index}].tls.client_ca"),
            "must be inline PEM (ADR-0023); file paths are not accepted",
        )),
        (_, Some(_)) => Ok(()),
    }
}

pub(super) fn validate_inbound_transport(
    inbound: &RawInbound, index: usize, tls_required: bool,
) -> Result<(), ConfigError> {
    validate_inbound_transport_fields(
        inbound.transport.as_ref(),
        inbound.tls.as_ref(),
        index,
        tls_required,
    )
}

pub(super) fn validate_inbound_transport_fields(
    transport: Option<&StreamTransport>, inbound_tls: Option<&crate::config::InboundTls>,
    index: usize, tls_required: bool,
) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let base = format!("inbounds[{index}].transport");
    validate_transport_shape(transport, &base)?;
    if transport.xmux.is_some() {
        return Err(fail(
            format!("{base}.xmux"),
            "only applies to an xhttp outbound",
        ));
    }
    if !tls_required && transport.network == StreamNetwork::Tcp {
        return Ok(());
    }

    let tls = inbound_tls.ok_or_else(|| {
        fail(
            format!("inbounds[{index}].tls"),
            "required for the ws/h2/grpc/xhttp transport",
        )
    })?;
    match transport.network {
        StreamNetwork::H2 | StreamNetwork::Grpc => {
            if let Some(alpn) = tls.alpn.as_deref()
                && !contains(alpn, "h2")
            {
                return Err(fail(
                    format!("inbounds[{index}].tls.alpn"),
                    "must contain 'h2' for the h2/grpc transport",
                ));
            }
        }
        StreamNetwork::Xhttp => {
            if let Some(alpn) = tls.alpn.as_deref()
                && alpn.iter().any(|protocol| protocol == "h3")
                && !is_h3_alpn(alpn)
            {
                return Err(fail(
                    format!("inbounds[{index}].tls.alpn"),
                    "h3 must be the only ALPN protocol for xhttp",
                ));
            }
            if let Some(alpn) = tls.alpn.as_deref()
                && !alpn.iter().any(|protocol| protocol == "h3")
                && !contains(alpn, "h2")
            {
                return Err(fail(
                    format!("inbounds[{index}].tls.alpn"),
                    "must contain 'h2' for the xhttp transport",
                ));
            }
        }
        StreamNetwork::Ws => {
            if let Some(alpn) = tls.alpn.as_deref()
                && !alpn.is_empty()
                && !contains(alpn, "http/1.1")
            {
                return Err(fail(
                    format!("inbounds[{index}].tls.alpn"),
                    "must contain 'http/1.1' for the ws transport",
                ));
            }
        }
        StreamNetwork::Tcp => {}
    }
    Ok(())
}

impl Inbound {
    pub(crate) fn from_raw(raw: &RawInbound, index: usize) -> Result<Self, ConfigError> {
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
}
