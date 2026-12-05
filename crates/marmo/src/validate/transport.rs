//! Shared transport shape and ALPN validation.

use super::*;

pub(super) fn validate_transport_shape(
    transport: &StreamTransport, base: &str,
) -> Result<(), ConfigError> {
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
                    let service = transport.service_name.as_deref().unwrap_or_default();
                    marmo_transport::grpc::GrpcOptions::new(service)
                        .map(|_| ())
                        .map_err(|error| fail(format!("{base}.service_name"), error.to_string()))?;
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
                    let mode = match transport.mode.unwrap_or(XhttpMode::StreamOne) {
                        XhttpMode::StreamOne => marmo_transport::xhttp::XhttpMode::StreamOne,
                        XhttpMode::StreamUp => marmo_transport::xhttp::XhttpMode::StreamUp,
                        XhttpMode::PacketUp => marmo_transport::xhttp::XhttpMode::PacketUp,
                    };
                    marmo_transport::xhttp::XhttpOptions::with_mode(transport.path.clone(), mode)
                        .map(|_| ())
                        .map_err(|error| fail(format!("{base}.path"), error.to_string()))?;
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
