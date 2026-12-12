//! Public facade for marmo.
//!
//! `Config` is the strict version 2 schema and `Instance` is the composition
//! root: build, bind, serve, and shut down. R4 adds the `Outbound` and `Layer`
//! boundaries, selectors and health probes, metrics, and inline TLS
//! credentials.
//!
//! # Example
//!
//! ```no_run
//! use marmo::{Config, Instance};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let config = Config::from_json(r#"{
//!       "inbounds": [
//!         { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:1080" }
//!       ],
//!       "route": { "final": "direct" }
//!     }"#)?;
//!
//!     let instance = Instance::builder(config).build()?;
//!     instance.serve().await?;
//!     Ok(())
//! }
//! ```
#![forbid(unsafe_code)]

mod config;
mod deadline;
mod direct;
pub mod dns;
mod hysteria2;
mod inbound;
mod instance;
mod limits;
pub mod masquerade;
mod metrics;
mod mux;
mod outbound;
pub mod process;
mod routing;
pub mod ruleset;
mod shadowsocks;
mod sniff;
mod supervisor;
mod trojan;
mod validate;
mod vless;
mod vmess;

pub use config::{
    Bandwidth, ClientAuth, Config, ConfigBuilder, ConfigError, CongestionControl, Dns, DnsProtocol,
    DnsServer, DnsTls, HealthCheck, Hysteria2Auth, Hysteria2Congestion, Hysteria2User, Inbound,
    InboundTls, Limits, MAX_CONFIG_BYTES, Masquerade, MasqueradeKind, Mux, MuxMode, MuxUdp,
    Outbound, Process, Route, Rule, SecretString, SniffProtocol, Sniffing, Strategy, StreamNetwork,
    StreamTransport, Tls, TuicUser, UdpRelayMode, VmessSecurity, XhttpMode, Xmux, XmuxRange,
};
pub use instance::{
    BindError, BoundAddr, BoundInstance, BuildError, Instance, InstanceBuilder, InstanceHandle,
    ServeError,
};
pub use limits::RuntimeLimits;
pub use marmo_net::{Cidr, Endpoint, Network};
pub use marmo_proto::shadowsocks::Method as SsMethod;
pub use marmo_proto::vless::Uuid;
pub use masquerade::{
    MasqueradeBody, MasqueradeError, MasqueradeFuture, MasqueradeLimits, MasqueradeProvider,
    MasqueradeRequest, MasqueradeResponse,
};
pub use metrics::{MetricEvent, MetricsSink, MetricsSnapshot};
pub use process::{ProcessInfo, ProcessRequest, ProcessResolver};
pub use routing::{Action, Metadata, OutboundId, RejectReason, Router, RoutingError};
pub use ruleset::{DomainSet, IpSet, RuleSetError, RuleSets};
