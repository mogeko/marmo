//! Pool error helpers and wakeups.

use std::io;

use tokio::sync::watch;

pub(super) fn notify_capacity(capacity: &watch::Sender<u64>) {
    capacity.send_modify(|value| *value = value.wrapping_add(1));
}

pub(super) fn shutdown() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "session pool is shut down")
}

pub(super) fn would_block() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "session pool is full")
}

pub(super) fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}
