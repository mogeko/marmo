//! Stream layers, HTTP/2 connection adapters, and the bidirectional relay.
//!
//! The `AsyncStream` bound and the relay contract are specified in
//! `docs/architecture.md` §8.2 and §9.1. TLS, HTTP/2, and WebSocket come from
//! upstream crates; this crate owns the relay and the adapter boundaries.
#![deny(unsafe_code)]

mod budget;
#[cfg(feature = "http2")]
pub mod grpc;
#[cfg(feature = "http2")]
pub mod h2;
#[cfg(feature = "http3")]
pub mod h3;
#[cfg(any(feature = "http2", feature = "http3", feature = "quic"))]
mod lifecycle;
mod observability;
pub mod observe;
#[cfg(feature = "quic")]
pub mod quic;
pub mod relay;
pub mod stream;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "ws")]
pub mod ws;
pub mod xhttp;
