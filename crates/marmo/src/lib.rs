//! Public facade for marmo.
//!
//! `Config` is the strict version 3 schema and `Instance` is the composition
//! root: build, bind, serve, and shut down. R4 adds the `Outbound` and `Layer`
//! boundaries, selectors and health probes, metrics, and inline TLS
//! credentials.
//!
//! # Example
//!
//! ```no_run
//! use marmo::config::Config;
//! use marmo::instance::Instance;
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
//!
//! # Cargo features
//!
//! Capabilities are additive features; no feature selects a backend or changes
//! the behavior of another (ADR-0057). The default is
//! `["tls", "ws", "http2", "quic", "http3", "tracing"]`; `dns` and
//! `session-memory` are opt-in and `full` enables all features.
//!
//! | Feature | Enables | Implies |
//! | --- | --- | --- |
//! | `tls` | TLS-terminating inbounds/outbounds, TLS layer | — |
//! | `ws` | WebSocket transport | — |
//! | `http2` | HTTP/2 transport, gRPC, XHTTP over H2, H2 pool | — |
//! | `quic` | TUIC, QUIC carrier | `tls` |
//! | `http3` | Hysteria2, H3 transport, XHTTP over H3 | `quic` |
//! | `dns` | bounded resolver, DoH/DoT | — |
//! | `session-memory` | instance-wide byte budget for dynamic payloads | — |
//! | `tracing` | structured `tracing` diagnostics in `marmo` and `marmo-transport` | — |
//! | `full` | all of the above including `dns` | all |
//!
//! Without `session-memory`, `limits.session_memory_bytes` is validated but
//! not enforced; per-session structural limits still apply.
//!
//! The configuration model stays compiled in every build. A document that
//! requires a disabled capability is rejected at validation with a path-aware
//! error naming the feature, for example
//! ``inbounds[0].tls: TLS support is not compiled in; enable the `tls` feature``.
#![forbid(unsafe_code)]

mod capability;
pub mod config;
mod connection;
pub mod dns;
mod inbound;
pub mod instance;
pub mod metrics;
pub mod net;
mod observability;
mod outbound;
pub mod protocol;
pub mod provider;
pub mod routing;
mod runtime;
mod session;
mod wire;
