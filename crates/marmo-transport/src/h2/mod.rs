//! HTTP/2 connection managers, stream framing, and XHTTP/gRPC adapters.

mod client;
mod error;
mod options;
mod server;
mod stream;

pub use self::client::{H2Client, H2ClientConnection};
pub use self::error::H2Error;
pub use self::options::{DEFAULT_MAX_STREAMS, H2ClientOptions, H2Mode, H2ServerOptions};
pub use self::server::{H2Server, H2ServerConnection};

#[cfg(test)]
mod tests;
