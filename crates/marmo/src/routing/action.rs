//! Routing actions and outbound identifiers.

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// Index of an outbound in `Config::outbounds`.
pub struct OutboundId(u32);

impl OutboundId {
    /// Builds an id from its index in `Config::outbounds`.
    #[must_use]
    pub const fn from_index(index: u32) -> Self {
        Self(index)
    }

    /// Returns the index in `Config::outbounds`.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0
    }
}

/// Result of routing one connection or UDP session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Action {
    /// Dial this outbound.
    Route(OutboundId),
    /// Dial directly, ignoring configured outbounds.
    Direct,
    /// Reject the connection.
    Reject(RejectReason),
}

/// Why a connection was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RejectReason {
    /// No rule matched and the final action is not a route.
    NoRoute,
    /// An explicit `reject` target matched.
    Rule,
    /// The chosen outbound does not support this network.
    UnsupportedNetwork,
}
