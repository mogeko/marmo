//! Validated configuration values and their conversion from the raw document.

mod auth;
mod compile;
mod inbound;
mod outbound;

pub use self::auth::{Hysteria2Auth, Hysteria2User, Obfs, TuicUser};
pub(crate) use self::compile::{resolve_mux, resolve_quic_mux};
pub use self::inbound::Inbound;
pub use self::outbound::Outbound;
