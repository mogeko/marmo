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
#![forbid(unsafe_code)]

mod capability;
pub mod config;
mod connection;
pub mod dns;
mod inbound;
pub mod instance;
pub mod metrics;
pub mod net;
mod outbound;
pub mod protocol;
pub mod provider;
pub mod routing;
mod runtime;
mod session;
mod validate;
mod wire;
