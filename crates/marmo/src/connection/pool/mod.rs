//! Transport-neutral outbound session pool for multiplexed connections.
//!
//! The pool owns a small set of carriers and hands each caller one logical
//! stream or datagram. A carrier decides whether the target is encoded by the
//! carrier (Mux.Cool) or by the caller (HTTP/2, QUIC, XHTTP).

mod config;
mod core;
mod datagram;
mod error;
mod packet;
mod slot;
mod stream;
mod traits;

#[cfg(any(feature = "http2", feature = "http3", test))]
pub(crate) use self::config::SampleRange;
pub(crate) use self::config::{Backpressure, ReusePolicy, Selection, SessionPoolConfig};
pub(crate) use self::core::SessionPool;
pub(crate) use self::traits::{SessionConnection, SessionDialer};

#[cfg(test)]
mod tests;
