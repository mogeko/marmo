//! Shared byte-denominated buffer budget used by dynamic payload queues.
//!
//! The optional `session-memory` Cargo feature enables instance-wide byte
//! accounting. The enabled and disabled implementations live in separate
//! private modules behind this facade, matching the DNS capability pattern:
//! the disabled module keeps the public API and local byte tracking for
//! per-session bounds while adding no shared atomic budget.

#[cfg(not(feature = "session-memory"))]
mod disabled;
#[cfg(feature = "session-memory")]
mod enabled;

#[cfg(not(feature = "session-memory"))]
pub use self::disabled::{BufferLease, ByteBudget};
#[cfg(feature = "session-memory")]
pub use self::enabled::{BufferLease, ByteBudget};
