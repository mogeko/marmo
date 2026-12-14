//! Compiled inbound and outbound state shared by the lifecycle.

use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::grpc::GrpcOptions;
use marmo_transport::h2::{DEFAULT_MAX_STREAMS, H2ClientOptions, H2Mode, H2ServerOptions};
use marmo_transport::h3::{H3ClientOptions, H3ServerOptions};
use marmo_transport::tls::{TlsClient, TlsClientOptions, TlsServer, TlsServerOptions};
use marmo_transport::ws::{WsClientOptions, WsServerOptions};
use marmo_transport::xhttp::{
    XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable,
};

use super::super::error::{BindError, BuildError};
use crate::config::{StreamNetwork, StreamTransport, XhttpMode as ConfigXhttpMode, XmuxPolicy};
use crate::metrics::{MetricEvent, Metrics};

use super::inbound::InboundTlsConfig;
use super::outbound::OutboundTlsConfig;
pub(super) fn is_h3_alpn(alpn: &[String]) -> bool {
    alpn.len() == 1 && alpn[0] == "h3"
}

pub(super) type ServerTransport = (
    Option<WsServerOptions>,
    Option<H2ServerOptions>,
    Option<H3ServerOptions>,
);

pub(super) type ClientTransport = (
    Option<WsClientOptions>,
    Option<H2ClientOptions>,
    Option<H3ClientOptions>,
    Option<XmuxPolicy>,
);

fn xhttp_mode(mode: Option<ConfigXhttpMode>) -> XhttpMode {
    match mode.unwrap_or_default() {
        ConfigXhttpMode::Auto => XhttpMode::Auto,
        ConfigXhttpMode::StreamOne => XhttpMode::StreamOne,
        ConfigXhttpMode::StreamUp => XhttpMode::StreamUp,
        ConfigXhttpMode::PacketUp => XhttpMode::PacketUp,
    }
}

pub(crate) fn server_transport(
    transport: Option<&StreamTransport>, alpn: &[String], tag: &str,
) -> Result<ServerTransport, BuildError> {
    match transport.map(|transport| transport.network) {
        Some(StreamNetwork::Ws) => {
            let transport = transport.expect("ws transport");
            Ok((
                Some(WsServerOptions {
                    path: transport.path.clone(),
                    subprotocols: transport.subprotocols.clone().unwrap_or_default(),
                    compression: transport.compression,
                    origins: transport.origins.clone().unwrap_or_default(),
                }),
                None,
                None,
            ))
        }
        Some(StreamNetwork::H2) => {
            let transport = transport.expect("h2 transport");
            Ok((
                None,
                Some(H2ServerOptions {
                    path: transport.path.clone(),
                    mode: H2Mode::Tunnel,
                    max_streams: DEFAULT_MAX_STREAMS,
                    sessions: None,
                    packets: None,
                    auto: None,
                }),
                None,
            ))
        }
        Some(StreamNetwork::Grpc) => {
            let transport = transport.expect("grpc transport");
            let service = transport.service_name.as_deref().unwrap_or_default();
            let options = GrpcOptions::new(service)
                .map(|options| options.with_multi(transport.multi_mode))
                .map_err(|error| BuildError::InboundOption {
                    tag: tag.to_owned(),
                    reason: error.to_string(),
                })?;
            Ok((
                None,
                Some(H2ServerOptions {
                    path: transport.path.clone(),
                    mode: H2Mode::Grpc(options),
                    max_streams: DEFAULT_MAX_STREAMS,
                    sessions: None,
                    packets: None,
                    auto: None,
                }),
                None,
            ))
        }
        Some(StreamNetwork::Xhttp) => {
            let transport = transport.expect("xhttp transport");
            let mode = xhttp_mode(transport.mode);
            let options =
                XhttpOptions::with_mode(transport.path.clone(), mode).map_err(|error| {
                    BuildError::InboundOption {
                        tag: tag.to_owned(),
                        reason: error.to_string(),
                    }
                })?;
            let sessions =
                (mode == XhttpMode::StreamUp).then(|| Arc::new(XhttpSessionTable::new()));
            let packets = (mode == XhttpMode::PacketUp).then(|| Arc::new(XhttpPacketTable::new()));
            let auto = (mode == XhttpMode::Auto).then(|| Arc::new(XhttpAutoTable::new()));
            if is_h3_alpn(alpn) {
                return Ok((
                    None,
                    None,
                    Some(H3ServerOptions {
                        xhttp: options,
                        sessions,
                        packets,
                        auto,
                    }),
                ));
            }
            Ok((
                None,
                Some(H2ServerOptions {
                    path: options.path().to_owned(),
                    mode: H2Mode::Xhttp(options),
                    max_streams: 128,
                    sessions,
                    packets,
                    auto,
                }),
                None,
            ))
        }
        Some(StreamNetwork::Tcp) | None => Ok((None, None, None)),
    }
}

pub(crate) fn client_transport(
    transport: Option<&StreamTransport>, tls: Option<&crate::config::Tls>, server: &Endpoint,
    tag: &str,
) -> Result<ClientTransport, BuildError> {
    let Some(transport) = transport else {
        return Ok((None, None, None, None));
    };
    match transport.network {
        StreamNetwork::Tcp => Ok((None, None, None, None)),
        StreamNetwork::Ws => Ok((
            Some(WsClientOptions {
                host: transport_host(transport, tls, server, tag, "ws")?,
                path: transport.path.clone(),
                subprotocols: transport.subprotocols.clone().unwrap_or_default(),
                compression: transport.compression,
            }),
            None,
            None,
            None,
        )),
        StreamNetwork::H2 => Ok((
            None,
            Some(H2ClientOptions {
                host: transport_host(transport, tls, server, tag, "h2")?,
                path: transport.path.clone(),
                tls: tls.is_some(),
                mode: H2Mode::Tunnel,
                keep_alive: None,
            }),
            None,
            None,
        )),
        StreamNetwork::Grpc => {
            let service = transport.service_name.as_deref().unwrap_or_default();
            let options = GrpcOptions::new(service)
                .map(|options| options.with_multi(transport.multi_mode))
                .map_err(|error| BuildError::OutboundOption {
                    tag: tag.to_owned(),
                    reason: error.to_string(),
                })?;
            Ok((
                None,
                Some(H2ClientOptions {
                    host: transport_host(transport, tls, server, tag, "grpc")?,
                    path: transport.path.clone(),
                    tls: tls.is_some(),
                    mode: H2Mode::Grpc(options),
                    keep_alive: None,
                }),
                None,
                None,
            ))
        }
        StreamNetwork::Xhttp => {
            let mode = xhttp_mode(transport.mode);
            let options =
                XhttpOptions::with_mode(transport.path.clone(), mode).map_err(|error| {
                    BuildError::OutboundOption {
                        tag: tag.to_owned(),
                        reason: error.to_string(),
                    }
                })?;
            let host = transport_host(transport, tls, server, tag, "xhttp")?;
            let xmux = XmuxPolicy::resolve(transport.xmux);
            if tls.is_some_and(|tls| tls.alpn.as_deref().is_some_and(is_h3_alpn)) {
                return Ok((
                    None,
                    None,
                    Some(H3ClientOptions {
                        host,
                        xhttp: options,
                    }),
                    Some(xmux),
                ));
            }
            Ok((
                None,
                Some(H2ClientOptions {
                    host,
                    path: options.path().to_owned(),
                    tls: tls.is_some(),
                    mode: H2Mode::Xhttp(options),
                    keep_alive: xmux.h2_keep_alive(),
                }),
                None,
                Some(xmux),
            ))
        }
    }
}

pub(crate) fn transport_default_alpn(
    ws: Option<&WsClientOptions>, h2: Option<&H2ClientOptions>, h3: Option<&H3ClientOptions>,
) -> Option<&'static str> {
    match (ws, h2, h3) {
        (_, _, Some(_)) => Some("h3"),
        (_, Some(_), None) => Some("h2"),
        (Some(_), None, None) => Some("http/1.1"),
        (None, None, None) => None,
    }
}

fn transport_host(
    transport: &crate::config::StreamTransport, tls: Option<&crate::config::Tls>,
    server: &Endpoint, tag: &str, kind: &str,
) -> Result<String, BuildError> {
    transport
        .host
        .clone()
        .or_else(|| tls.and_then(|tls| tls.sni.clone()))
        .or_else(|| server.domain().map(str::to_owned))
        .or_else(|| server.ip().map(host_from_ip))
        .ok_or_else(|| BuildError::OutboundOption {
            tag: tag.to_owned(),
            reason: format!("{kind} host is missing"),
        })
}

fn host_from_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(address) => address.to_string(),
        std::net::IpAddr::V6(address) => format!("[{address}]"),
    }
}

pub(super) fn build_tls_server(
    tls: &InboundTlsConfig, tag: &str, metrics: &Arc<Metrics>,
) -> Result<Arc<TlsServer>, BindError> {
    let options = TlsServerOptions {
        certificate: &tls.certificate,
        private_key: &tls.private_key,
        alpn: &tls.alpn,
        client_ca: tls.client_ca.as_deref(),
        client_auth: transport_client_auth(tls.client_auth),
        handshake_timeout: Some(tls.handshake_timeout),
    };
    let server = TlsServer::new(&options).map_err(|error| BindError::Tls {
        tag: tag.to_owned(),
        reason: error.to_string(),
    })?;
    let metrics = Arc::clone(metrics);
    Ok(Arc::new(server.with_timeout_observer(Arc::new(
        move || {
            metrics.record(MetricEvent::HandshakeTimeout);
        },
    ))))
}

pub(super) fn build_tls_client(
    tls: &OutboundTlsConfig, tag: &str, metrics: &Arc<Metrics>,
) -> Result<Arc<TlsClient>, BindError> {
    let options = TlsClientOptions {
        server_name: &tls.server_name,
        alpn: &tls.alpn,
        required_alpn: tls.required_alpn.as_deref(),
        insecure: tls.insecure,
        client_certificate: tls.client_certificate.as_deref(),
        client_private_key: tls.client_private_key.as_deref(),
        handshake_timeout: Some(tls.handshake_timeout),
    };
    let client = TlsClient::new(&options).map_err(|error| BindError::Tls {
        tag: tag.to_owned(),
        reason: error.to_string(),
    })?;
    let metrics = Arc::clone(metrics);
    Ok(Arc::new(client.with_timeout_observer(Arc::new(
        move || {
            metrics.record(MetricEvent::HandshakeTimeout);
        },
    ))))
}

fn transport_client_auth(auth: crate::config::ClientAuth) -> marmo_transport::tls::ClientAuth {
    match auth {
        crate::config::ClientAuth::None => marmo_transport::tls::ClientAuth::None,
        crate::config::ClientAuth::Optional => marmo_transport::tls::ClientAuth::Optional,
        crate::config::ClientAuth::Required => marmo_transport::tls::ClientAuth::Required,
    }
}
