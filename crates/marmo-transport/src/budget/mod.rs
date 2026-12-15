//! Shared byte-denominated buffer budget used by dynamic payload queues.
//!
//! The optional `session-memory` Cargo feature enables instance-wide byte
//! accounting. The shared-budget and local-only implementations live in
//! separate private modules behind this facade, matching the DNS capability
//! pattern: the local module keeps the public API and local byte tracking for
//! per-session bounds while adding no shared atomic budget.

#[cfg(not(feature = "session-memory"))]
mod local;
#[cfg(feature = "session-memory")]
mod shared;

#[cfg(not(feature = "session-memory"))]
pub use self::local::{BufferLease, ByteBudget};
#[cfg(feature = "session-memory")]
pub use self::shared::{BufferLease, ByteBudget};
