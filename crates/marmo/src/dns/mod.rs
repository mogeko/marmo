//! DNS resolution, cache, and the public resolver override.
//!
//! The subsystem is compiled only with the `dns` Cargo feature. Without it a
//! zero-sized stub keeps the instance and dialer types unchanged while the
//! configuration validator rejects any `dns` block.

#[cfg(not(feature = "dns"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct DnsRuntime;

#[cfg(feature = "dns")]
mod api;
#[cfg(feature = "dns")]
mod hickory;
#[cfg(feature = "dns")]
mod runtime;

#[cfg(feature = "dns")]
pub(crate) use self::api::DnsBuildError;
#[cfg(feature = "dns")]
pub use self::api::{DnsAnswer, DnsError, DnsFuture, DnsResolver};
#[cfg(feature = "dns")]
pub(crate) use self::runtime::DnsRuntime;
