//! Session pool bounds and policies.

use std::time::Duration;

use crate::config::XmuxRange;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Backpressure {
    /// Wait for capacity. Used by HTTP/2.
    Wait,
    /// Fail fast with `WouldBlock`. Used by Mux.Cool.
    Reject,
}

/// How the pool chooses a connection for a new session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Selection {
    /// Rotate through connections. Used by HTTP/2 and Mux.Cool.
    RoundRobin,
    /// Prefer the connection with the most free session permits.
    LeastLoaded,
    /// Pick uniformly among eligible connections. Used by XHTTP XMUX.
    Random,
}

/// Per-connection retirement policy.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReusePolicy {
    /// Sessions served by one connection before retirement.
    pub(crate) max_reuse_times: Option<XmuxRange>,
    /// HTTP requests carried by one connection before retirement.
    pub(crate) max_requests: Option<XmuxRange>,
    /// Connection age in seconds before retirement.
    pub(crate) max_reusable: Option<XmuxRange>,
    /// Dial a new connection until the connection target is reached.
    pub(crate) eager_fill: bool,
}

/// Fixed pool bounds and policy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionPoolConfig {
    /// Physical connections per outbound.
    pub(crate) max_connections: usize,
    /// Logical sessions per physical connection.
    pub(crate) max_streams_per_connection: usize,
    /// Logical sessions in flight per pool.
    pub(crate) max_in_flight: usize,
    /// POST-only connections available for packet-up migration.
    pub(crate) max_migrations: usize,
    /// Behavior at a limit.
    pub(crate) backpressure: Backpressure,
    /// Connection selection strategy.
    pub(crate) selection: Selection,
    /// Per-connection retirement policy.
    pub(crate) reuse: ReusePolicy,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SlotLimits {
    pub(super) max_uses: Option<u32>,
    pub(super) max_age: Option<Duration>,
    pub(super) max_requests: Option<u32>,
}

impl SlotLimits {
    pub(super) fn sample(policy: &ReusePolicy) -> Self {
        Self {
            max_uses: policy
                .max_reuse_times
                .map(XmuxRange::sample)
                .filter(|value| *value > 0),
            max_age: policy
                .max_reusable
                .map(XmuxRange::sample)
                .filter(|value| *value > 0)
                .map(|value| Duration::from_secs(u64::from(value))),
            max_requests: policy
                .max_requests
                .map(XmuxRange::sample)
                .filter(|value| *value > 0),
        }
    }
}

pub(super) fn random_index(len: usize) -> Option<usize> {
    if len <= 1 {
        return Some(0);
    }
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).ok()?;
    usize::try_from(u32::from_le_bytes(bytes))
        .ok()
        .map(|value| value % len)
}
