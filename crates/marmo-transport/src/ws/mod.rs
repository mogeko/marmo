//! RFC 6455 WebSocket adapters on the `ws-net` sans-IO engine.
//!
//! The caller drives the socket; this module owns the handshake and the
//! byte-stream pump.

mod client;
mod connection;
mod error;
mod options;
mod server;
mod stream;

pub use self::client::WsClient;
pub use self::connection::WsConnection;
pub use self::error::WsError;
pub use self::options::{WsClientOptions, WsServerOptions, validate_origins};
pub use self::server::WsServer;

#[cfg(test)]
mod tests;
