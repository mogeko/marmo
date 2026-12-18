//! Config-to-runtime transport stacks and session-pool construction.

use std::sync::Arc;

use marmo_net::Endpoint;
#[cfg(feature = "http2")]
use marmo_transport::grpc::GrpcOptions;
#[cfg(feature = "http2")]
use marmo_transport::h2::{DEFAULT_MAX_STREAMS, H2ClientOptions, H2Mode, H2ServerOptions};
#[cfg(feature = "http3")]
use marmo_transport::h3::{H3ClientOptions, H3ServerOptions};
use marmo_transport::stream::ByteBudget;
#[cfg(feature = "ws")]
use marmo_transport::ws::{WsClientOptions, WsServerOptions};
use marmo_transport::xhttp::{
    XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable,
};

use super::super::error::BuildError;
#[cfg(any(feature = "http2", feature = "http3"))]
use crate::config::XmuxRange;
use crate::config::{StreamNetwork, StreamTransport, XhttpMode as ConfigXhttpMode, XmuxPolicy};
#[cfg(any(feature = "http2", feature = "http3"))]
use crate::connection::pool::{
    Backpressure, ReusePolicy, SampleRange, Selection, SessionPoolConfig,
};
use crate::metrics::{Metrics, TransportObserverAdapter};

pub(super) fn is_h3_alpn(alpn: &[String]) -> bool {
    alpn.len() == 1 && alpn[0] == "h3"
}

pub(crate) struct ServerTransport {
    #[cfg(feature = "ws")]
    pub(crate) ws: Option<WsServerOptions>,
    #[cfg(feature = "http2")]
    pub(crate) h2: Option<H2ServerOptions>,
    #[cfg(feature = "http3")]
    pub(crate) h3: Option<H3ServerOptions>,
}

pub(crate) struct ClientTransport {
    #[cfg(feature = "ws")]
    pub(crate) ws: Option<WsClientOptions>,
    #[cfg(feature = "http2")]
    pub(crate) h2: Option<H2ClientOptions>,
    #[cfg(feature = "http3")]
    pub(crate) h3: Option<H3ClientOptions>,
    #[cfg(feature = "http2")]
    pub(crate) h2_pool: SessionPoolConfig,
    #[cfg(feature = "http3")]
    pub(crate) h3_pool: SessionPoolConfig,
    #[cfg(feature = "http3")]
    pub(crate) h3_keep_alive: Option<std::time::Duration>,
}

fn empty_server() -> ServerTransport {
    ServerTransport {
        #[cfg(feature = "ws")]
        ws: None,
        #[cfg(feature = "http2")]
        h2: None,
        #[cfg(feature = "http3")]
        h3: None,
    }
}

fn empty_client() -> ClientTransport {
    ClientTransport {
        #[cfg(feature = "ws")]
        ws: None,
        #[cfg(feature = "http2")]
        h2: None,
        #[cfg(feature = "http3")]
        h3: None,
        #[cfg(feature = "http2")]
        h2_pool: h2_pool_config(None, false),
        #[cfg(feature = "http3")]
        h3_pool: h3_pool_config(None, false),
        #[cfg(feature = "http3")]
        h3_keep_alive: None,
    }
}

#[cfg(not(all(feature = "ws", feature = "http2", feature = "http3")))]
fn capacity_error(direction: &str, tag: &str, capability: &str, feature: &str) -> BuildError {
    let reason = format!("{capability} support is not compiled in; enable the `{feature}` feature");
    if direction == "in" {
        BuildError::InboundOption {
            tag: tag.to_owned(),
            reason,
        }
    } else {
        BuildError::OutboundOption {
            tag: tag.to_owned(),
            reason,
        }
    }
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
    transport: Option<&StreamTransport>, alpn: &[String], tag: &str, memory: &ByteBudget,
    metrics: &Arc<Metrics>,
) -> Result<ServerTransport, BuildError> {
    let _ = (metrics, tag);
    match transport.map(|transport| transport.network) {
        Some(StreamNetwork::Tcp) | None => Ok(empty_server()),
        #[cfg(feature = "ws")]
        Some(StreamNetwork::Ws) => {
            let transport = transport.expect("ws transport");
            let mut out = empty_server();
            out.ws = Some(WsServerOptions {
                path: transport.path.clone(),
                subprotocols: transport.subprotocols.clone().unwrap_or_default(),
                compression: transport.compression,
                origins: transport.origins.clone().unwrap_or_default(),
            });
            Ok(out)
        }
        #[cfg(not(feature = "ws"))]
        Some(StreamNetwork::Ws) => Err(capacity_error("in", tag, "WebSocket", "ws")),
        #[cfg(feature = "http2")]
        Some(StreamNetwork::H2) => {
            let transport = transport.expect("h2 transport");
            let mut out = empty_server();
            out.h2 = Some(H2ServerOptions {
                path: transport.path.clone(),
                mode: H2Mode::Tunnel,
                max_streams: DEFAULT_MAX_STREAMS,
                sessions: None,
                packets: None,
                auto: None,
            });
            Ok(out)
        }
        #[cfg(not(feature = "http2"))]
        Some(StreamNetwork::H2) => Err(capacity_error("in", tag, "HTTP/2", "http2")),
        #[cfg(feature = "http2")]
        Some(StreamNetwork::Grpc) => {
            let transport = transport.expect("grpc transport");
            let service = transport.service_name.as_deref().unwrap_or_default();
            let options = GrpcOptions::new(service)
                .map(|options| options.with_multi(transport.multi_mode))
                .map_err(|error| BuildError::InboundOption {
                    tag: tag.to_owned(),
                    reason: error.to_string(),
                })?;
            let mut out = empty_server();
            out.h2 = Some(H2ServerOptions {
                path: transport.path.clone(),
                mode: H2Mode::Grpc(options),
                max_streams: DEFAULT_MAX_STREAMS,
                sessions: None,
                packets: None,
                auto: None,
            });
            Ok(out)
        }
        #[cfg(not(feature = "http2"))]
        Some(StreamNetwork::Grpc) => Err(capacity_error("in", tag, "HTTP/2", "http2")),
        Some(StreamNetwork::Xhttp) => server_xhttp(transport, alpn, tag, memory, metrics),
    }
}

fn server_xhttp(
    transport: Option<&StreamTransport>, alpn: &[String], tag: &str, memory: &ByteBudget,
    metrics: &Arc<Metrics>,
) -> Result<ServerTransport, BuildError> {
    let _ = metrics;
    let observer: Arc<dyn marmo_transport::observe::TransportObserver> = Arc::new(
        TransportObserverAdapter::new(Arc::from(tag), Arc::clone(metrics)),
    );
    let transport = transport.expect("xhttp transport");
    let mode = xhttp_mode(transport.mode);
    let options = XhttpOptions::with_mode(transport.path.clone(), mode).map_err(|error| {
        BuildError::InboundOption {
            tag: tag.to_owned(),
            reason: error.to_string(),
        }
    })?;
    let sessions = (mode == XhttpMode::StreamUp)
        .then(|| Arc::new(XhttpSessionTable::new().with_observer(Arc::clone(&observer))));
    let packets = (mode == XhttpMode::PacketUp).then(|| {
        Arc::new(XhttpPacketTable::with_budget(memory.clone()).with_observer(Arc::clone(&observer)))
    });
    let auto = (mode == XhttpMode::Auto).then(|| {
        Arc::new(XhttpAutoTable::with_budget(memory.clone()).with_observer(Arc::clone(&observer)))
    });
    if is_h3_alpn(alpn) {
        #[cfg(feature = "http3")]
        {
            let mut out = empty_server();
            out.h3 = Some(H3ServerOptions {
                xhttp: options,
                sessions,
                packets,
                auto,
            });
            return Ok(out);
        }
        #[cfg(not(feature = "http3"))]
        return Err(capacity_error("in", tag, "HTTP/3", "http3"));
    }
    #[cfg(feature = "http2")]
    {
        let mut out = empty_server();
        out.h2 = Some(H2ServerOptions {
            path: options.path().to_owned(),
            mode: H2Mode::Xhttp(options),
            max_streams: 256,
            sessions,
            packets,
            auto,
        });
        Ok(out)
    }
    #[cfg(not(feature = "http2"))]
    {
        let _ = (options, sessions, packets, auto);
        Err(capacity_error("in", tag, "HTTP/2", "http2"))
    }
}

pub(crate) fn client_transport(
    transport: Option<&StreamTransport>, tls: Option<&crate::config::Tls>, server: &Endpoint,
    tag: &str,
) -> Result<ClientTransport, BuildError> {
    let Some(transport) = transport else {
        return Ok(empty_client());
    };
    match transport.network {
        StreamNetwork::Tcp => Ok(empty_client()),
        #[cfg(feature = "ws")]
        StreamNetwork::Ws => {
            let mut out = empty_client();
            out.ws = Some(WsClientOptions {
                host: transport_host(transport, tls, server, tag, "ws")?,
                path: transport.path.clone(),
                subprotocols: transport.subprotocols.clone().unwrap_or_default(),
                compression: transport.compression,
            });
            Ok(out)
        }
        #[cfg(not(feature = "ws"))]
        StreamNetwork::Ws => Err(capacity_error("out", tag, "WebSocket", "ws")),
        #[cfg(feature = "http2")]
        StreamNetwork::H2 => {
            let h2 = H2ClientOptions {
                host: transport_host(transport, tls, server, tag, "h2")?,
                path: transport.path.clone(),
                tls: tls.is_some(),
                mode: H2Mode::Tunnel,
                keep_alive: None,
            };
            let mut out = empty_client();
            out.h2_pool = h2_pool_config(None, h2.is_packet_up());
            out.h2 = Some(h2);
            Ok(out)
        }
        #[cfg(not(feature = "http2"))]
        StreamNetwork::H2 => Err(capacity_error("out", tag, "HTTP/2", "http2")),
        #[cfg(feature = "http2")]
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
            let mut out = empty_client();
            out.h2_pool = h2_pool_config(None, h2.is_packet_up());
            out.h2 = Some(h2);
            Ok(out)
        }
        #[cfg(not(feature = "http2"))]
        StreamNetwork::Grpc => Err(capacity_error("out", tag, "HTTP/2", "http2")),
        StreamNetwork::Xhttp => client_xhttp(transport, tls, server, tag),
    }
}

fn client_xhttp(
    transport: &StreamTransport, tls: Option<&crate::config::Tls>, server: &Endpoint, tag: &str,
) -> Result<ClientTransport, BuildError> {
    let mode = xhttp_mode(transport.mode);
    let options = XhttpOptions::with_mode(transport.path.clone(), mode).map_err(|error| {
        BuildError::OutboundOption {
            tag: tag.to_owned(),
            reason: error.to_string(),
        }
    })?;
    let host = transport_host(transport, tls, server, tag, "xhttp")?;
    let xmux = XmuxPolicy::resolve(transport.xmux);
    if tls.is_some_and(|tls| tls.alpn.as_deref().is_some_and(is_h3_alpn)) {
        #[cfg(feature = "http3")]
        {
            let h3 = H3ClientOptions {
                host,
                xhttp: options,
            };
            let mut out = empty_client();
            #[cfg(feature = "http2")]
            {
                out.h2_pool = h2_pool_config(Some(xmux), false);
            }
            out.h3_pool = h3_pool_config(Some(xmux), h3.is_packet_up());
            out.h3_keep_alive = xmux.h3_keep_alive();
            out.h3 = Some(h3);
            return Ok(out);
        }
        #[cfg(not(feature = "http3"))]
        return Err(capacity_error("out", tag, "HTTP/3", "http3"));
    }
    #[cfg(feature = "http2")]
    {
        let h2 = H2ClientOptions {
            host,
            path: options.path().to_owned(),
            tls: tls.is_some(),
            mode: H2Mode::Xhttp(options),
            keep_alive: xmux.h2_keep_alive(),
        };
        let mut out = empty_client();
        out.h2_pool = h2_pool_config(Some(xmux), h2.is_packet_up());
        out.h2 = Some(h2);
        Ok(out)
    }
    #[cfg(not(feature = "http2"))]
    {
        let _ = (host, options, xmux);
        Err(capacity_error("out", tag, "HTTP/2", "http2"))
    }
}

pub(crate) fn transport_required_alpn(transport: &ClientTransport) -> Option<&'static str> {
    #[cfg(feature = "http3")]
    if transport.h3.is_some() {
        return Some("h3");
    }
    #[cfg(feature = "http2")]
    if transport.h2.is_some() {
        return Some("h2");
    }
    let _ = transport;
    None
}

pub(crate) fn transport_default_alpn(transport: &ClientTransport) -> Option<&'static str> {
    #[cfg(feature = "http3")]
    if transport.h3.is_some() {
        return Some("h3");
    }
    #[cfg(feature = "http2")]
    if transport.h2.is_some() {
        return Some("h2");
    }
    #[cfg(feature = "ws")]
    if transport.ws.is_some() {
        return Some("http/1.1");
    }
    let _ = transport;
    None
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
#[cfg(feature = "http2")]
const MAX_CONNECTIONS: usize = 4;
/// Concurrent streams per HTTP/2 connection.
#[cfg(feature = "http2")]
const MAX_STREAMS: usize = 64;
/// Logical streams in flight per outbound.
#[cfg(feature = "http2")]
const MAX_IN_FLIGHT: usize = MAX_CONNECTIONS * MAX_STREAMS;
/// Safety cap when XMUX leaves the connection target open.
#[cfg(any(feature = "http2", feature = "http3"))]
const MAX_XMUX_CONNECTIONS: usize = 16;
/// XMUX per-connection session cap.
#[cfg(any(feature = "http2", feature = "http3"))]
const MAX_XMUX_STREAMS: usize = 64;
/// XMUX in-flight cap.
#[cfg(any(feature = "http2", feature = "http3"))]
const MAX_XMUX_IN_FLIGHT: usize = 256;

/// HTTP/2 pool bounds, optionally overridden by XMUX.
#[cfg(feature = "http2")]
pub(crate) fn h2_pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: MAX_CONNECTIONS,
            max_streams_per_connection: MAX_STREAMS,
            max_operations_per_connection: MAX_STREAMS,
            max_in_flight: MAX_IN_FLIGHT,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
            reuse: ReusePolicy::default(),
            shutdown_grace: std::time::Duration::from_secs(10),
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
        max_operations_per_connection: if packet {
            max_streams.saturating_mul(2).min(128)
        } else {
            max_streams
        },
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
        shutdown_grace: std::time::Duration::from_secs(10),
    }
}

/// One H3 connection when XMUX is absent.
#[cfg(feature = "http3")]
const DEFAULT_CONNECTIONS: usize = 1;
/// QUIC stream budget per connection.
#[cfg(feature = "http3")]
const DEFAULT_STREAMS: usize = 64;

/// H3 pool bounds, optionally overridden by XMUX.
#[cfg(feature = "http3")]
pub(crate) fn h3_pool_config(xmux: Option<XmuxPolicy>, packet: bool) -> SessionPoolConfig {
    let Some(policy) = xmux else {
        return SessionPoolConfig {
            max_connections: DEFAULT_CONNECTIONS,
            max_streams_per_connection: DEFAULT_STREAMS,
            max_operations_per_connection: DEFAULT_STREAMS,
            max_in_flight: DEFAULT_CONNECTIONS * DEFAULT_STREAMS,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::LeastLoaded,
            reuse: ReusePolicy::default(),
            shutdown_grace: std::time::Duration::from_secs(10),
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
        max_operations_per_connection: if packet {
            max_streams.saturating_mul(2).min(128)
        } else {
            max_streams
        },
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
        shutdown_grace: std::time::Duration::from_secs(10),
    }
}

#[cfg(any(feature = "http2", feature = "http3"))]
fn sample_range(range: XmuxRange) -> SampleRange {
    SampleRange::new(range.from(), range.to())
}
