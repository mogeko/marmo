//! Shared transport shape and ALPN validation.

use super::*;

const MAX_XMUX_CONNECTIONS: u32 = 16;
const MAX_XMUX_CONCURRENCY: u32 = 64;
const MAX_XMUX_REUSE_TIMES: u32 = 65_535;
const MAX_XMUX_REQUEST_TIMES: u32 = 1_000_000;
const MAX_XMUX_REUSABLE_SECS: u32 = 86_400;
const MAX_XMUX_KEEPALIVE_SECS: i32 = 3_600;

pub(super) fn validate_transport_shape(
    transport: &StreamTransport, base: &str,
) -> Result<(), ConfigError> {
    if transport.xmux.is_some() && transport.network != StreamNetwork::Xhttp {
        return Err(fail(format!("{base}.xmux"), "only applies to xhttp"));
    }
    if transport.multi_mode && transport.network != StreamNetwork::Grpc {
        return Err(fail(format!("{base}.multi_mode"), "only applies to grpc"));
    }
    match transport.network {
        StreamNetwork::Tcp => {
            if transport.mode.is_some()
                || transport.path != "/"
                || transport.host.is_some()
                || transport.service_name.is_some()
                || transport.compression
                || transport.subprotocols.is_some()
                || transport.origins.is_some()
            {
                return Err(fail(
                    base.to_string(),
                    "tcp does not take mode, path, host, service_name, compression, \
                     subprotocols, or origins",
                ));
            }
        }
        StreamNetwork::Ws | StreamNetwork::H2 | StreamNetwork::Grpc | StreamNetwork::Xhttp => {
            if !valid_path(&transport.path) {
                return Err(fail(
                    format!("{base}.path"),
                    format!("invalid path '{}'", transport.path),
                ));
            }
            if let Some(host) = transport.host.as_deref()
                && !valid_host(host)
            {
                return Err(fail(format!("{base}.host"), "invalid host"));
            }
            match transport.network {
                StreamNetwork::Grpc => {
                    if transport.mode.is_some() {
                        return Err(fail(format!("{base}.mode"), "only applies to xhttp"));
                    }
                    if transport.path != "/" {
                        return Err(fail(
                            format!("{base}.path"),
                            "grpc derives its method path from service_name; path must be '/'",
                        ));
                    }
                    if transport.compression
                        || transport.subprotocols.is_some()
                        || transport.origins.is_some()
                    {
                        return Err(fail(
                            base.to_string(),
                            "compression, subprotocols, and origins only apply to ws",
                        ));
                    }
                    #[cfg(feature = "http2")]
                    {
                        let service = transport.service_name.as_deref().unwrap_or_default();
                        marmo_transport::grpc::GrpcOptions::new(service)
                            .map(|options| options.with_multi(transport.multi_mode))
                            .map(|_| ())
                            .map_err(|error| {
                                fail(format!("{base}.service_name"), error.to_string())
                            })?;
                    }
                }
                StreamNetwork::H2 => {
                    if transport.mode.is_some() {
                        return Err(fail(format!("{base}.mode"), "only applies to xhttp"));
                    }
                    if transport.service_name.is_some() {
                        return Err(fail(format!("{base}.service_name"), "only applies to grpc"));
                    }
                    if transport.compression
                        || transport.subprotocols.is_some()
                        || transport.origins.is_some()
                    {
                        return Err(fail(
                            base.to_string(),
                            "compression, subprotocols, and origins only apply to ws",
                        ));
                    }
                }
                StreamNetwork::Xhttp => {
                    if transport.service_name.is_some() {
                        return Err(fail(format!("{base}.service_name"), "only applies to grpc"));
                    }
                    if transport.compression
                        || transport.subprotocols.is_some()
                        || transport.origins.is_some()
                    {
                        return Err(fail(
                            base.to_string(),
                            "compression, subprotocols, and origins only apply to ws",
                        ));
                    }
                    let mode = match transport.mode.unwrap_or_default() {
                        XhttpMode::Auto => marmo_transport::xhttp::XhttpMode::Auto,
                        XhttpMode::StreamOne => marmo_transport::xhttp::XhttpMode::StreamOne,
                        XhttpMode::StreamUp => marmo_transport::xhttp::XhttpMode::StreamUp,
                        XhttpMode::PacketUp => marmo_transport::xhttp::XhttpMode::PacketUp,
                    };
                    marmo_transport::xhttp::XhttpOptions::with_mode(transport.path.clone(), mode)
                        .map(|_| ())
                        .map_err(|error| fail(format!("{base}.path"), error.to_string()))?;
                    validate_xmux(transport.xmux, &format!("{base}.xmux"))?;
                }
                StreamNetwork::Ws => {
                    if transport.mode.is_some() {
                        return Err(fail(format!("{base}.mode"), "only applies to xhttp"));
                    }
                    if transport.service_name.is_some() {
                        return Err(fail(format!("{base}.service_name"), "only applies to grpc"));
                    }
                    if let Some(protocols) = transport.subprotocols.as_deref() {
                        validate_subprotocols(protocols, base)?;
                    }
                    #[cfg(feature = "ws")]
                    if let Some(origins) = transport.origins.as_deref() {
                        marmo_transport::ws::validate_origins(origins)
                            .map_err(|message| fail(format!("{base}.origins"), message))?;
                    }
                }
                StreamNetwork::Tcp => {}
            }
        }
    }
    Ok(())
}

pub(super) fn is_h3_alpn(alpn: &[String]) -> bool {
    alpn.len() == 1 && alpn[0] == "h3"
}

fn validate_xmux(xmux: Option<Xmux>, base: &str) -> Result<(), ConfigError> {
    let Some(xmux) = xmux else {
        return Ok(());
    };
    validate_xmux_range(
        xmux.max_connections,
        &format!("{base}.maxConnections"),
        MAX_XMUX_CONNECTIONS,
    )?;
    validate_xmux_range(
        xmux.max_concurrency,
        &format!("{base}.maxConcurrency"),
        MAX_XMUX_CONCURRENCY,
    )?;
    validate_xmux_range(
        xmux.c_max_reuse_times,
        &format!("{base}.cMaxReuseTimes"),
        MAX_XMUX_REUSE_TIMES,
    )?;
    validate_xmux_range(
        xmux.h_max_request_times,
        &format!("{base}.hMaxRequestTimes"),
        MAX_XMUX_REQUEST_TIMES,
    )?;
    validate_xmux_range(
        xmux.h_max_reusable_secs,
        &format!("{base}.hMaxReusableSecs"),
        MAX_XMUX_REUSABLE_SECS,
    )?;
    if let (Some(connections), Some(concurrency)) = (xmux.max_connections, xmux.max_concurrency)
        && connections.to() > 0
        && concurrency.to() > 0
    {
        return Err(fail(
            base.to_string(),
            "maxConnections and maxConcurrency cannot both be set",
        ));
    }
    if let Some(period) = xmux.h_keep_alive_period
        && !(-1..=MAX_XMUX_KEEPALIVE_SECS).contains(&period)
    {
        return Err(fail(
            format!("{base}.hKeepAlivePeriod"),
            format!("must be between -1 and {MAX_XMUX_KEEPALIVE_SECS}"),
        ));
    }
    Ok(())
}

fn validate_xmux_range(range: Option<XmuxRange>, base: &str, max: u32) -> Result<(), ConfigError> {
    let Some(range) = range else {
        return Ok(());
    };
    if range.to() > max {
        return Err(fail(base.to_string(), format!("must not exceed {max}")));
    }
    Ok(())
}

pub(super) fn validate_subprotocols(protocols: &[String], base: &str) -> Result<(), ConfigError> {
    if protocols.len() > 16 {
        return Err(fail(format!("{base}.subprotocols"), "too many values"));
    }
    for (index, protocol) in protocols.iter().enumerate() {
        if protocol.is_empty() || protocol.len() > 64 || !is_http_token(protocol) {
            return Err(fail(
                format!("{base}.subprotocols[{index}]"),
                "invalid token",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_alpn(
    protocols: Option<&[String]>, required: Option<&str>, base: &str,
) -> Result<(), ConfigError> {
    let list = protocols.unwrap_or(&[]);
    if list.is_empty() && required.is_some() {
        return Err(fail(
            format!("{base}.required_alpn"),
            "requires alpn protocols",
        ));
    }
    if list.len() > 32 {
        return Err(fail(format!("{base}.alpn"), "too many protocols"));
    }
    for (index, protocol) in list.iter().enumerate() {
        if protocol.is_empty() || protocol.len() > 255 {
            return Err(fail(
                format!("{base}.alpn[{index}]"),
                "invalid protocol name",
            ));
        }
        for previous in &list[..index] {
            if previous == protocol {
                return Err(fail(
                    format!("{base}.alpn[{index}]"),
                    format!("duplicate '{protocol}'"),
                ));
            }
        }
    }
    if let Some(needed) = required
        && !list.iter().any(|protocol| protocol == needed)
    {
        return Err(fail(format!("{base}.required_alpn"), "not present in alpn"));
    }
    Ok(())
}
