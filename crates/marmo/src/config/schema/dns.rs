//! DNS resolver schema values.

use serde::{Deserialize, Serialize};

/// DNS resolver configuration.
///
/// The DNS subsystem and this configuration are inert unless the `dns` Cargo
/// feature is enabled. With the feature enabled, `None` keeps the system
/// resolver and `Some` installs the configured cache and upstreams.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    /// Preferred upstream servers, tried first.
    pub servers: Vec<DnsServer>,
    /// Servers tried only after every preferred server fails.
    pub fallback: Vec<DnsServer>,
    /// Total deadline for one lookup across both tiers.
    pub timeout_ms: u16,
    /// Maximum concurrent upstream lookups.
    pub max_inflight: u16,
    /// Maximum cache entries; `0` disables the library cache.
    pub cache_capacity: u16,
    /// Lower bound applied to a positive answer's TTL.
    pub min_ttl_s: u32,
    /// Upper bound applied to a positive answer's TTL.
    pub max_ttl_s: u32,
    /// Cache lifetime for NXDOMAIN/NODATA; `0` disables negative caching.
    pub negative_ttl_s: u16,
    /// TLS trust configuration for DoT/DoH servers.
    pub tls: Option<DnsTls>,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            fallback: Vec::new(),
            timeout_ms: 5000,
            max_inflight: 64,
            cache_capacity: 1024,
            min_ttl_s: 0,
            max_ttl_s: 3600,
            negative_ttl_s: 30,
            tls: None,
        }
    }
}

/// One configured DNS upstream.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServer {
    /// Transport protocol.
    pub protocol: DnsProtocol,
    /// Literal `IP:port` address; hostnames are rejected.
    pub address: String,
    /// TLS server name for `tls`/`https`; defaults to the address literal.
    #[serde(default)]
    pub server_name: Option<String>,
    /// HTTP path for `https`; defaults to `/dns-query`.
    #[serde(default)]
    pub path: Option<String>,
}

/// DNS upstream transport.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProtocol {
    /// Plaintext DNS over UDP.
    Udp,
    /// Plaintext DNS over TCP.
    Tcp,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS (HTTP/2).
    Https,
}

/// TLS trust configuration for DNS servers.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTls {
    /// Inline PEM trust anchors; replaces platform roots when present.
    pub ca: Option<String>,
}
