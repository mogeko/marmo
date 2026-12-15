//! Execution support shared by adapters.

mod context;
mod datagram;
mod deadline;
mod dial;
mod limits;
mod supervisor;

pub(crate) use self::context::Context;
pub(crate) use self::datagram::DirectDatagram;
pub(crate) use self::deadline::{Deadline, wait_for_activity};
pub(crate) use self::dial::Dialer;
pub use self::limits::RuntimeLimits;
pub(crate) use self::supervisor::{OutboundBudget, Supervisor};
