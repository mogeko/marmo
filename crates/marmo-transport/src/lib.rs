//! Stream layers, HTTP/2 connection adapters, and the bidirectional relay.
//!
//! The `AsyncStream` bound and the relay contract are specified in
//! `docs/architecture.md` §8.2 and §9.1. TLS, HTTP/2, and WebSocket come from
//! upstream crates; this crate owns the relay and the adapter boundaries.
#![deny(unsafe_code)]

pub mod grpc;
pub mod h2;
pub mod h3;
pub mod quic;
pub mod relay;
pub mod stream;
pub mod tls;
pub mod ws;
pub mod xhttp;
