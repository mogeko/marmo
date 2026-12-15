//! Mux.Cool pool bounds.

use std::time::Duration;

use super::super::pool::{Backpressure, ReusePolicy, Selection, SessionPool, SessionPoolConfig};
use super::connection::MuxCoolConnection;

pub(super) const MAX_CONNECTIONS: usize = 4;
/// Concurrent sessions per physical connection.
pub(super) const MAX_SESSIONS: usize = 128;
/// Queued frames per TCP or UDP session.
pub(super) const QUEUE_FRAMES: usize = 16;
/// Queued write commands per connection.
pub(super) const QUEUE_WRITES: usize = 64;
/// TCP pipe size in bytes.
pub(super) const TCP_PIPE: usize = 32 * 1024;
/// Connection-wide in-flight downlink budget (64 KiB frames).
pub(super) const MEMORY_PERMITS: usize = 64;
/// Keep-alive interval while the connection is idle.
pub(super) const KEEPALIVE: Duration = Duration::from_secs(15);
/// Close an idle connection with no sessions.
pub(super) const IDLE: Duration = Duration::from_secs(30);
/// Read buffer for one TCP session.
pub(super) const READ_BUFFER: usize = 32 * 1024;
/// Standalone fallback budget for direct Mux.Cool tests/callers.
#[cfg(test)]
pub(super) const DEFAULT_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// The Mux.Cool outbound pool.
pub(crate) type MuxCoolPool = SessionPool<MuxCoolConnection>;

/// Fixed Mux.Cool pool bounds.
pub(crate) fn pool_config() -> SessionPoolConfig {
    SessionPoolConfig {
        max_connections: MAX_CONNECTIONS,
        max_streams_per_connection: MAX_SESSIONS,
        max_operations_per_connection: MAX_SESSIONS,
        max_in_flight: MAX_CONNECTIONS * MAX_SESSIONS,
        max_migrations: 0,
        backpressure: Backpressure::Reject,
        selection: Selection::RoundRobin,
        reuse: ReusePolicy::default(),
        shutdown_grace: std::time::Duration::from_secs(10),
    }
}
