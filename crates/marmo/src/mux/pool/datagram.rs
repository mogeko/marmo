//! Pooled logical datagram association.

use marmo_net::Endpoint;
use marmo_transport::BoxFuture;
use tokio::sync::{OwnedSemaphorePermit, watch};

use super::error::notify_capacity;
use crate::outbound::datagram::{BoxDatagram, Datagram, DatagramError};

pub(super) struct PooledDatagram {
    pub(super) inner: BoxDatagram,
    pub(super) _pool_permit: Option<OwnedSemaphorePermit>,
    pub(super) _stream_permit: Option<OwnedSemaphorePermit>,
    pub(super) capacity: watch::Sender<u64>,
}

impl Drop for PooledDatagram {
    fn drop(&mut self) {
        self._pool_permit.take();
        self._stream_permit.take();
        notify_capacity(&self.capacity);
    }
}

impl Datagram for PooledDatagram {
    fn send_to<'a>(
        &'a mut self, target: &'a Endpoint, payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DatagramError>> {
        self.inner.send_to(target, payload)
    }

    fn recv_from<'a>(
        &'a mut self, buffer: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, Endpoint), DatagramError>> {
        self.inner.recv_from(buffer)
    }

    fn max_datagram_size(&self) -> usize {
        self.inner.max_datagram_size()
    }
}
