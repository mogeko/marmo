#![allow(dead_code, unused_imports)]

//! Shared helpers for marmo integration tests.
//!
//! The modules here cover instance lifecycle, explicit test-task shutdown,
//! loopback echo/HTTP servers, SOCKS5 clients, repository TLS fixtures, and
//! external reference processes for the ignored interop harnesses. Reference
//! binaries are never committed; each interop test names the binary it needs
//! and accepts a `MARMO_*_BIN` override.

#[allow(dead_code)]
mod fixtures;
#[allow(dead_code)]
mod instance;
#[allow(dead_code)]
mod json;
#[allow(dead_code)]
mod net;
#[allow(dead_code)]
mod reference;
#[allow(dead_code)]
mod socks;
#[allow(dead_code)]
mod task;

pub use fixtures::*;
pub use instance::*;
pub use json::*;
pub use net::*;
pub use reference::*;
pub use socks::*;
pub use task::*;
