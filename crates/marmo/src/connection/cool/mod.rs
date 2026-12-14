//! Client-side Mux.Cool pool shared by the VMess and VLESS outbounds.
//!
//! A pool owns up to four physical connections. Each connection has one read
//! driver, one serialized writer, and a bounded session table. TCP sessions use
//! a duplex pipe plus one task; UDP sessions use a bounded datagram queue.

mod config;
mod connection;
mod datagram;
mod dialer;
mod driver;

pub(crate) use self::config::{MuxCoolPool, pool_config};
pub(crate) use self::datagram::MuxDatagram;
pub(crate) use self::dialer::{MuxCoolSessionDialer, MuxDialer};

#[cfg(test)]
mod tests;
