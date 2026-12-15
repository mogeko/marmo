//! Limits and process-resolver schema values.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
/// Global limits as they appear in JSON (seconds and bytes).
pub struct Limits {
    /// Maximum accepted TCP streams; `0` rejects all.
    pub max_connections: u32,
    /// Absolute deadline from accept through the protocol handshake.
    pub handshake_timeout_s: u16,
    /// Activity-based idle timeout; `0` disables it.
    pub idle_timeout_s: u32,
    /// Grace after the client uplink closes; `0` closes immediately.
    pub uplink_only_s: u32,
    /// Grace after the remote downlink closes; `0` closes immediately.
    pub downlink_only_s: u32,
    /// Instance-wide dynamic payload memory budget in bytes.
    pub session_memory_bytes: u32,
    /// Instance-wide outbound physical connection budget; `0` rejects all.
    pub max_outbound_connections: u32,
    /// Instance-wide outbound logical session budget; `0` rejects all.
    pub max_outbound_sessions: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            handshake_timeout_s: 10,
            idle_timeout_s: 300,
            uplink_only_s: 1,
            downlink_only_s: 1,
            session_memory_bytes: 64 * 1024 * 1024,
            max_outbound_connections: 1024,
            max_outbound_sessions: 2048,
        }
    }
}

/// Bounds for the injected process resolver.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Process {
    /// Cache entry lifetime in seconds; `0` disables the library cache.
    pub cache_ttl_s: u16,
    /// Maximum cache entries; `0` disables the library cache.
    pub cache_capacity: u16,
    /// Maximum wait for one resolver call in milliseconds.
    pub lookup_timeout_ms: u16,
    /// Maximum concurrent resolver calls.
    pub max_inflight: u16,
}

impl Default for Process {
    fn default() -> Self {
        Self {
            cache_ttl_s: 5,
            cache_capacity: 1024,
            lookup_timeout_ms: 50,
            max_inflight: 64,
        }
    }
}
