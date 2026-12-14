//! Rule compilation and allocation-free matching.
//!
//! Rules are compiled once from [`crate::config::Config`] and evaluated in order; the first
//! match wins. `OutboundId` is the index into `Config::outbounds`, so an
//! `Instance` must build its outbound table in the same order.

mod action;
mod compile;
mod metadata;
mod rule;

pub use self::action::{Action, OutboundId, RejectReason};
pub use self::compile::{Router, RoutingError};
pub use self::metadata::Metadata;

#[cfg(test)]
mod tests;
