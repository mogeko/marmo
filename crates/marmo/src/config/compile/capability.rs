//! Capability gate for disabled compile-time transports (ADR-0057).

use super::super::model::{Inbound, Outbound};
use super::super::raw::{RawInbound, RawInboundProtocol, RawOutbound, RawOutboundProtocol};
use super::super::{ConfigError, Dns, StreamNetwork, StreamTransport, Tls};
use super::fail;

fn unsupported(path: String, capability: &str, feature: &str) -> ConfigError {
    fail(
        path,
        format!("{capability} support is not compiled in; enable the `{feature}` feature"),
    )
}

fn ensure(enabled: bool, path: String, capability: &str, feature: &str) -> Result<(), ConfigError> {
    if enabled {
        Ok(())
    } else {
        Err(unsupported(path, capability, feature))
    }
}

pub(super) fn check_dns(dns: Option<&Dns>) -> Result<(), ConfigError> {
    if dns.is_some() && !cfg!(feature = "dns") {
        return Err(fail(
            "dns",
            "dns support is not compiled in; enable the `dns` feature",
        ));
    }
    Ok(())
}

fn h3_alpn(alpn: Option<&[String]>) -> bool {
    alpn.is_some_and(|alpn| alpn.len() == 1 && alpn[0] == "h3")
}

fn check_transport(
    transport: Option<&StreamTransport>, alpn: Option<&[String]>, base: &str,
) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let network = match transport.network {
        StreamNetwork::Ws => {
            ensure(
                cfg!(feature = "ws"),
                format!("{base}.transport.network"),
                "WebSocket",
                "ws",
            )?;
            return Ok(());
        }
        StreamNetwork::H2 | StreamNetwork::Grpc => StreamNetwork::H2,
        StreamNetwork::Xhttp => StreamNetwork::Xhttp,
        StreamNetwork::Tcp => return Ok(()),
    };
    let path = format!("{base}.transport.network");
    if network == StreamNetwork::Xhttp && h3_alpn(alpn) {
        ensure(
            cfg!(feature = "http3"),
            format!("{base}.tls.alpn"),
            "HTTP/3",
            "http3",
        )
    } else {
        ensure(cfg!(feature = "http2"), path, "HTTP/2", "http2")
    }
}

fn check_outbound_tls(
    transport: Option<&StreamTransport>, tls: Option<&Tls>, base: &str,
) -> Result<(), ConfigError> {
    let Some(transport) = transport else {
        return Ok(());
    };
    let network = match transport.network {
        StreamNetwork::Ws => {
            ensure(
                cfg!(feature = "ws"),
                format!("{base}.transport.network"),
                "WebSocket",
                "ws",
            )?;
            return Ok(());
        }
        StreamNetwork::H2 | StreamNetwork::Grpc => StreamNetwork::H2,
        StreamNetwork::Xhttp => StreamNetwork::Xhttp,
        StreamNetwork::Tcp => return Ok(()),
    };
    let alpn = tls.and_then(|tls| tls.alpn.as_deref());
    if network == StreamNetwork::Xhttp && h3_alpn(alpn) {
        ensure(
            cfg!(feature = "http3"),
            format!("{base}.tls.alpn"),
            "HTTP/3",
            "http3",
        )
    } else {
        ensure(
            cfg!(feature = "http2"),
            format!("{base}.transport.network"),
            "HTTP/2",
            "http2",
        )
    }
}

pub(super) fn check_inbound(inbound: &RawInbound, index: usize) -> Result<(), ConfigError> {
    let base = format!("inbounds[{index}]");
    match inbound.protocol {
        RawInboundProtocol::Hysteria2 => {
            ensure(cfg!(feature = "http3"), base.clone(), "HTTP/3", "http3")?;
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        RawInboundProtocol::Tuic => {
            ensure(cfg!(feature = "quic"), base.clone(), "QUIC", "quic")?;
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        RawInboundProtocol::Trojan | RawInboundProtocol::Vless => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        RawInboundProtocol::Vmess if inbound.tls.is_some() => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        _ => {}
    }
    if inbound.tls.is_some() {
        ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
    }
    let alpn = inbound.tls.as_ref().and_then(|tls| tls.alpn.as_deref());
    check_transport(inbound.transport.as_ref(), alpn, &base)
}

pub(super) fn check_outbound(outbound: &RawOutbound, index: usize) -> Result<(), ConfigError> {
    let base = format!("outbounds[{index}]");
    match outbound.protocol {
        RawOutboundProtocol::Trojan => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        RawOutboundProtocol::Tuic => {
            ensure(cfg!(feature = "quic"), base.clone(), "QUIC", "quic")?;
        }
        RawOutboundProtocol::Hysteria2 => {
            ensure(cfg!(feature = "http3"), base.clone(), "HTTP/3", "http3")?;
        }
        RawOutboundProtocol::Vless | RawOutboundProtocol::Vmess if outbound.tls.is_some() => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        _ => {}
    }
    if outbound.tls.is_some() {
        ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
    }
    check_outbound_tls(outbound.transport.as_ref(), outbound.tls.as_ref(), &base)
}

pub(super) fn check_typed_inbound(inbound: &Inbound, index: usize) -> Result<(), ConfigError> {
    let base = format!("inbounds[{index}]");
    match inbound {
        Inbound::Hysteria2 { .. } => {
            ensure(cfg!(feature = "http3"), base.clone(), "HTTP/3", "http3")?;
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        Inbound::Tuic { .. } => {
            ensure(cfg!(feature = "quic"), base.clone(), "QUIC", "quic")?;
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        Inbound::Trojan { .. } | Inbound::Vless { .. } => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        Inbound::Vmess { tls, .. } if tls.is_some() => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        _ => {}
    }
    match inbound {
        Inbound::Vless { tls, transport, .. } => {
            check_transport(transport.as_ref(), tls.alpn.as_deref(), &base)
        }
        Inbound::Vmess { tls, transport, .. } => check_transport(
            transport.as_ref(),
            tls.as_ref().and_then(|tls| tls.alpn.as_deref()),
            &base,
        ),
        _ => Ok(()),
    }
}

pub(super) fn check_typed_outbound(outbound: &Outbound, index: usize) -> Result<(), ConfigError> {
    let base = format!("outbounds[{index}]");
    match outbound {
        Outbound::Trojan { .. } => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        Outbound::Tuic { .. } => {
            ensure(cfg!(feature = "quic"), base.clone(), "QUIC", "quic")?;
        }
        Outbound::Hysteria2 { .. } => {
            ensure(cfg!(feature = "http3"), base.clone(), "HTTP/3", "http3")?;
        }
        Outbound::Vless { tls, .. } | Outbound::Vmess { tls, .. } if tls.is_some() => {
            ensure(cfg!(feature = "tls"), format!("{base}.tls"), "TLS", "tls")?;
        }
        _ => {}
    }
    match outbound {
        Outbound::Vless { tls, transport, .. } | Outbound::Vmess { tls, transport, .. } => {
            check_outbound_tls(transport.as_ref(), tls.as_ref(), &base)
        }
        _ => Ok(()),
    }
}
