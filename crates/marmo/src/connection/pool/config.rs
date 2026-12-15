//! Session pool bounds and policies.

use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Backpressure {
    /// Wait for capacity. Used by HTTP/2.
    #[cfg_attr(
        not(any(feature = "http2", feature = "http3", feature = "quic", test)),
        allow(dead_code)
    )]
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
    #[cfg_attr(not(any(feature = "http3", feature = "quic", test)), allow(dead_code))]
    LeastLoaded,
    /// Pick uniformly among eligible connections. Used by XHTTP XMUX.
    #[cfg_attr(not(any(feature = "http2", feature = "http3", test)), allow(dead_code))]
    Random,
}

/// An inclusive range sampled when a physical connection is created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SampleRange {
    from: u32,
    to: u32,
}

impl SampleRange {
    /// Builds a normalized range.
    #[cfg_attr(not(any(feature = "http2", feature = "http3", test)), allow(dead_code))]
    pub(crate) const fn new(from: u32, to: u32) -> Self {
        if from <= to {
            Self { from, to }
        } else {
            Self { from: to, to: from }
        }
    }

    /// Builds an exact value.
    #[cfg(test)]
    pub(crate) const fn exact(value: u32) -> Self {
        Self::new(value, value)
    }

    /// Samples one value, using an exclusive upper bound unless both are equal.
    fn sample(self) -> u32 {
        if self.from == self.to {
            return self.from;
        }
        let span = self.to - self.from;
        let mut bytes = [0_u8; 4];
        getrandom::fill(&mut bytes)
            .map(|()| self.from + u32::from_le_bytes(bytes) % span)
            .unwrap_or(self.from)
    }
}

/// Per-connection retirement policy.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReusePolicy {
    /// Sessions served by one connection before retirement.
    pub(crate) max_reuse_times: Option<SampleRange>,
    /// HTTP requests carried by one connection before retirement.
    pub(crate) max_requests: Option<SampleRange>,
    /// Connection age in seconds before retirement.
    pub(crate) max_reusable: Option<SampleRange>,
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
    /// Active operation leases (sessions plus packet POSTs) per connection.
    pub(crate) max_operations_per_connection: usize,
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
    /// Maximum wait for active leases to drain before forced abort.
    pub(crate) shutdown_grace: Duration,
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
                .map(SampleRange::sample)
                .filter(|value| *value > 0),
            max_age: policy
                .max_reusable
                .map(SampleRange::sample)
                .filter(|value| *value > 0)
                .map(|value| Duration::from_secs(u64::from(value))),
            max_requests: policy
                .max_requests
                .map(SampleRange::sample)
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
