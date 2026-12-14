//! Config-to-runtime transport stacks and session-pool construction.

use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::grpc::GrpcOptions;
use marmo_transport::h2::{DEFAULT_MAX_STREAMS, H2ClientOptions, H2Mode, H2ServerOptions};
use marmo_transport::h3::{H3ClientOptions, H3ServerOptions};
use marmo_transport::ws::{WsClientOptions, WsServerOptions};
use marmo_transport::xhttp::{
    XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable,
};

use super::super::error::BuildError;
use crate::config::{
    StreamNetwork, StreamTransport, XhttpMode as ConfigXhttpMode, XmuxPolicy, XmuxRange,
};
use crate::connection::pool::{
    Backpressure, ReusePolicy, SampleRange, Selection, SessionPoolConfig,
};

pub(super) fn is_h3_alpn(alpn: &[String]) -> bool {
    alpn.len() == 1 && alpn[0] == "h3"
}

pub(super) type ServerTransport = (
    Option<WsServerOptions>,
    Option<H2ServerOptions>,
    Option<H3ServerOptions>,
);

pub(crate) struct ClientTransport {
    pub(crate) ws: Option<WsClientOptions>,
    pub(crate) h2: Option<H2ClientOptions>,
    pub(crate) h3: Option<H3ClientOptions>,
    pub(crate) h2_pool: SessionPoolConfig,
    pub(crate) h3_pool: SessionPoolConfig,
    pub(crate) h3_keep_alive: Option<std::time::Duration>,
}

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
        return Ok(ClientTransport {
            ws: None,
            h2: None,
            h3: None,
            h2_pool: h2_pool_config(None, false),
            h3_pool: h3_pool_config(None, false),
            h3_keep_alive: None,
        });
    };
    match transport.network {
        StreamNetwork::Tcp => Ok(ClientTransport {
            ws: None,
            h2: None,
            h3: None,
            h2_pool: h2_pool_config(None, false),
            h3_pool: h3_pool_config(None, false),
            h3_keep_alive: None,
        }),
        StreamNetwork::Ws => Ok(ClientTransport {
            ws: Some(WsClientOptions {
                host: transport_host(transport, tls, server, tag, "ws")?,
                path: transport.path.clone(),
                subprotocols: transport.subprotocols.clone().unwrap_or_default(),
                compression: transport.compression,
            }),
            h2: None,
            h3: None,
            h2_pool: h2_pool_config(None, false),
            h3_pool: h3_pool_config(None, false),
            h3_keep_alive: None,
        }),
        StreamNetwork::H2 => {
            let h2 = H2ClientOptions {
                host: transport_host(transport, tls, server, tag, "h2")?,
                path: transport.path.clone(),
                tls: tls.is_some(),
                mode: H2Mode::Tunnel,
                keep_alive: None,
            };
            Ok(ClientTransport {
                ws: None,
                h2_pool: h2_pool_config(None, h2.is_packet_up()),
                h2: Some(h2),
                h3: None,
                h3_pool: h3_pool_config(None, false),
                h3_keep_alive: None,
            })
        }
        StreamNetwork::Grpc => {
            let service = transport.service_name.as_deref().unwrap_or_default();
            let options = GrpcOptions::new(service)
                .map(|options| options.with_multi(transport.multi_mode))
                .map_err(|error| BuildError::OutboundOption {
                    tag: tag.to_owned(),
                    reason: error.to_string(),
                })?;
            let h2 = H2ClientOptions {
                host: transport_host(transport, tls, server, tag, "grpc")?,
                path: transport.path.clone(),
                tls: tls.is_some(),
                mode: H2Mode::Grpc(options),
                keep_alive: None,
            };
            Ok(ClientTransport {
                ws: None,
                h2_pool: h2_pool_config(None, h2.is_packet_up()),
                h2: Some(h2),
                h3: None,
                h3_pool: h3_pool_config(None, false),
                h3_keep_alive: None,
            })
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
                let h3 = H3ClientOptions {
                    host,
                    xhttp: options,
                };
                return Ok(ClientTransport {
                    ws: None,
                    h2: None,
                    h2_pool: h2_pool_config(Some(xmux), false),
                    h3_pool: h3_pool_config(Some(xmux), h3.is_packet_up()),
                    h3_keep_alive: xmux.h3_keep_alive(),
                    h3: Some(h3),
                });
            }
            let h2 = H2ClientOptions {
                host,
                path: options.path().to_owned(),
                tls: tls.is_some(),
                mode: H2Mode::Xhttp(options),
                keep_alive: xmux.h2_keep_alive(),
            };
            Ok(ClientTransport {
                ws: None,
                h2_pool: h2_pool_config(Some(xmux), h2.is_packet_up()),
                h2: Some(h2),
                h3: None,
                h3_pool: h3_pool_config(Some(xmux), false),
                h3_keep_alive: xmux.h3_keep_alive(),
            })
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

/// Physical HTTP/2 connections per outbound.
const MAX_CONNECTIONS: usize = 4;
/// Concurrent streams per HTTP/2 connection.
const MAX_STREAMS: usize = 16;
/// Logical streams in flight per outbound.
const MAX_IN_FLIGHT: usize = MAX_CONNECTIONS * MAX_STREAMS;
/// Safety cap when XMUX leaves the connection target open.
const MAX_XMUX_CONNECTIONS: usize = 16;
/// XMUX per-connection session cap.
const MAX_XMUX_STREAMS: usize = 64;
/// XMUX in-flight cap.
const MAX_XMUX_IN_FLIGHT: usize = 256;

/// HTTP/2 pool bounds, optionally overridden by XMUX.
pub(crate) fn h2_pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: MAX_CONNECTIONS,
            max_streams_per_connection: MAX_STREAMS,
            max_in_flight: MAX_IN_FLIGHT,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
            reuse: ReusePolicy::default(),
        };
    };
    let target = usize::try_from(policy.sample_connections()).unwrap_or(0);
    let concurrency = usize::try_from(policy.sample_concurrency()).unwrap_or(0);
    let max_connections = if target == 0 {
        if concurrency > 0 {
            MAX_XMUX_CONNECTIONS
        } else {
            1
        }
    } else {
        target.min(MAX_XMUX_CONNECTIONS)
    };
    let max_streams = if concurrency == 0 {
        MAX_XMUX_STREAMS
    } else {
        concurrency.min(MAX_XMUX_STREAMS)
    };
    SessionPoolConfig {
        max_connections,
        max_streams_per_connection: max_streams,
        max_in_flight: (max_connections * max_streams).min(MAX_XMUX_IN_FLIGHT),
        max_migrations: if packet { max_connections.min(16) } else { 0 },
        backpressure: Backpressure::Wait,
        selection: Selection::Random,
        reuse: ReusePolicy {
            max_reuse_times: policy.c_max_reuse_times.map(sample_range),
            max_requests: policy.h_max_request_times.map(sample_range),
            max_reusable: policy.h_max_reusable_secs.map(sample_range),
            eager_fill: target > 0,
        },
    }
}

/// One H3 connection when XMUX is absent.
const DEFAULT_CONNECTIONS: usize = 1;
/// QUIC stream budget per connection.
const DEFAULT_STREAMS: usize = 64;

/// H3 pool bounds, optionally overridden by XMUX.
pub(crate) fn h3_pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: DEFAULT_CONNECTIONS,
            max_streams_per_connection: DEFAULT_STREAMS,
            max_in_flight: DEFAULT_CONNECTIONS * DEFAULT_STREAMS,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::LeastLoaded,
            reuse: ReusePolicy::default(),
        };
    };
    let target = usize::try_from(policy.sample_connections()).unwrap_or(0);
    let concurrency = usize::try_from(policy.sample_concurrency()).unwrap_or(0);
    let max_connections = if target == 0 {
        if concurrency > 0 {
            MAX_XMUX_CONNECTIONS
        } else {
            DEFAULT_CONNECTIONS
        }
    } else {
        target.min(MAX_XMUX_CONNECTIONS)
    };
    let max_streams = if concurrency == 0 {
        MAX_XMUX_STREAMS
    } else {
        concurrency.min(MAX_XMUX_STREAMS)
    };
    SessionPoolConfig {
        max_connections,
        max_streams_per_connection: max_streams,
        max_in_flight: (max_connections * max_streams).min(MAX_XMUX_IN_FLIGHT),
        max_migrations: if packet { max_connections.min(16) } else { 0 },
        backpressure: Backpressure::Wait,
        selection: Selection::Random,
        reuse: ReusePolicy {
            max_reuse_times: policy.c_max_reuse_times.map(sample_range),
            max_requests: policy.h_max_request_times.map(sample_range),
            max_reusable: policy.h_max_reusable_secs.map(sample_range),
            eager_fill: target > 0,
        },
    }
}

fn sample_range(range: XmuxRange) -> SampleRange {
    SampleRange::new(range.from(), range.to())
}
