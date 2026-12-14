//! TLS 1.3 client and server adapters on `rustls` (ADR-0012, ADR-0018).
//!
//! Only TLS 1.3 is configured. Certificates and keys are PEM or DER text from
//! config; test-only certificates live in `tests/fixtures/tls/`.
//!
//! The adapters operate on the erased [`crate::stream::BoxStream`] boundary so the same
//! layer composes with plain TCP, WebSocket, and HTTP/2 (ADR-0004, ADR-0016).

mod client;
mod error;
mod options;
mod pem;
mod server;

pub use self::client::TlsClient;
pub use self::error::TlsError;
pub use self::options::{ClientAuth, TimeoutObserver, TlsClientOptions, TlsServerOptions};
pub use self::server::{AcceptedTls, TlsServer};

#[cfg(feature = "quic")]
pub(crate) use self::client::build_client_config;
#[cfg(feature = "quic")]
pub(crate) use self::server::build_server_config;

#[cfg(test)]
mod tests;
