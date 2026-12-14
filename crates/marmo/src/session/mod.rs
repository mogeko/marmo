//! The logical session boundary shared by outbound adapters and listeners.

mod connected;
mod datagram;

pub(crate) use self::connected::Connected;
pub(crate) use self::datagram::{BoxDatagram, Datagram, DatagramError};
