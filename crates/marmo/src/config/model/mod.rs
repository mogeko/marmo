//! Validated configuration values and their conversion from the raw document.

pub(crate) mod auth;
mod inbound;
mod outbound;

pub use self::auth::{Hysteria2Auth, Hysteria2User, Obfs, TuicUser};
pub use self::inbound::Inbound;
pub use self::outbound::Outbound;
