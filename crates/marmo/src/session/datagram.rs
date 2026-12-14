//! The datagram boundary shared by every UDP outbound (ADR-0033).

use std::io;

use marmo_net::Endpoint;
use marmo_transport::stream::BoxFuture;
use thiserror::Error;

/// One datagram association.
pub(crate) trait Datagram: Send {
    /// Sends one payload to `target`.
    fn send_to<'a>(
        &'a mut self, target: &'a Endpoint, payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DatagramError>>;

    /// Receives one payload and its source.
    fn recv_from<'a>(
        &'a mut self, buffer: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, Endpoint), DatagramError>>;

    /// Largest payload this implementation accepts; never exceeds `65_535`.
    fn max_datagram_size(&self) -> usize;
}

/// A boxed datagram association, mirroring the stream `BoxStream` boundary.
pub(crate) type BoxDatagram = Box<dyn Datagram>;

/// A per-datagram failure.
#[derive(Debug, Error)]
pub(crate) enum DatagramError {
    /// The association failed or the underlying socket reported an error.
    #[error(transparent)]
    Io(#[from] io::Error),

    /// Every received packet came from a source this association has not
    /// contacted. This is not an association-fatal condition.
    #[error("no valid datagram reply")]
    NoReply,
}
