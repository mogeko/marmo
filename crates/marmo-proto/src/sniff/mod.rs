//! Protocol sniffers for the first bytes of a proxied stream.
//!
//! The sniffer recognises a TLS `ClientHello` server name, an HTTP/1 `Host`
//! header, and the HPACK-encoded `:authority` of the first HTTP/2 request. It
//! is a pure decoder: callers feed it a bounded prefix and decide when to stop
//! reading. Returning [`crate::sniff::SniffError::NeedMore`] means the prefix
//! is still a valid start of the protocol; `Ok(None)` means the input is not a
//! recognised protocol or carries no domain.
//!
//! The HTTP/2 path includes a bounded HPACK decoder (RFC 7541) so plaintext
//! HTTP/2 can be sniffed without terminating the connection.

use std::net::IpAddr;

/// Largest prefix the sniffers inspect.
pub const SNIFF_MAX: usize = 16 * 1024;

mod hpack;
mod http1;
mod http2;
mod tls;

use self::http1::{http_candidate, http_host};
use self::http2::{Prefix, http2_authority, http2_prefix};
use self::tls::tls_server_name;

/// The prefix is a valid start of a protocol, but needs more bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SniffError {
    /// More stream bytes are required to decide.
    NeedMore,
}

/// Which protocol sniffers are enabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SniffPolicy {
    /// Enable TLS `ClientHello` SNI sniffing.
    pub tls: bool,
    /// Enable HTTP/1 `Host` sniffing.
    pub http: bool,
    /// Enable HTTP/2 `:authority` sniffing.
    pub http2: bool,
}

/// Detects the protocol and returns its domain, if any.
///
/// A malformed or unrecognised prefix returns `Ok(None)`; only an incomplete
/// prefix returns [`SniffError::NeedMore`].
pub fn detect(input: &[u8], policy: SniffPolicy) -> Result<Option<String>, SniffError> {
    if input.is_empty() {
        return Err(SniffError::NeedMore);
    }
    if input[0] == 0x16 {
        if !policy.tls {
            return Ok(None);
        }
        return tls_server_name(input);
    }
    if policy.http2 {
        match http2_prefix(input) {
            Prefix::NeedMore => return Err(SniffError::NeedMore),
            Prefix::Matched => return http2_authority(input),
            Prefix::Mismatched => {}
        }
    }
    if policy.http && http_candidate(input) {
        return http_host(input);
    }
    Ok(None)
}

fn normalize_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return None;
    }
    if host.starts_with('.') || host.contains("..") {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests;
