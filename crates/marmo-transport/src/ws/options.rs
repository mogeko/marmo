//! WebSocket option types and limits.

use ws_net::{Limits, OriginPolicy};

/// Largest WebSocket message accepted.
const MAX_MESSAGE: u64 = 1024 * 1024;
/// Largest WebSocket frame accepted and emitted.
pub(super) const MAX_FRAME: u64 = 64 * 1024;
/// Largest pending output buffer.
const MAX_OUTPUT: u64 = 1024 * 1024;
/// Largest handshake head.
pub(super) const MAX_HEAD: usize = 8 * 1024;

pub(super) fn connection_limits() -> Limits {
    Limits::new()
        .with_max_message(MAX_MESSAGE)
        .with_max_frame(MAX_FRAME)
        .with_max_output(MAX_OUTPUT)
}

/// Parameters for a WebSocket client.
#[derive(Clone, Debug)]
pub struct WsClientOptions {
    /// `Host`/authority header value.
    pub host: String,
    /// Request path, starting with `/`.
    pub path: String,
    /// Subprotocols offered in preference order.
    pub subprotocols: Vec<String>,
    /// Offer permessage-deflate.
    pub compression: bool,
}

/// Validates a configured WebSocket origin allowlist.
pub fn validate_origins(origins: &[String]) -> Result<(), String> {
    if origins.is_empty() {
        return Err("must not be empty; omit the list to allow any origin".into());
    }
    if origins.len() > 16 {
        return Err("too many origins".into());
    }
    let values: Vec<&str> = origins.iter().map(String::as_str).collect();
    OriginPolicy::allow(&values)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Parameters for a WebSocket server.
#[derive(Clone, Debug)]
pub struct WsServerOptions {
    /// Accepted request path.
    pub path: String,
    /// Subprotocols in server preference order.
    pub subprotocols: Vec<String>,
    /// Accept permessage-deflate.
    pub compression: bool,
    /// Allowed browser origins; empty keeps the compatibility `Any` policy.
    pub origins: Vec<String>,
}
