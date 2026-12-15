//! Pooled logical datagram association.

use marmo_net::Endpoint;
use marmo_transport::stream::BoxFuture;
use tokio::sync::{OwnedSemaphorePermit, watch};

use super::error::notify_capacity;
use super::slot::OperationLease;
use super::traits::SessionConnection;
use crate::session::{BoxDatagram, Datagram, DatagramError};

pub(super) struct PooledDatagram<C: SessionConnection> {
    pub(super) inner: BoxDatagram,
    pub(super) _pool_permit: Option<OwnedSemaphorePermit>,
    pub(super) _outbound_session: Option<OwnedSemaphorePermit>,
    pub(super) _lease: OperationLease<C>,
    pub(super) capacity: watch::Sender<u64>,
}

impl<C: SessionConnection> Drop for PooledDatagram<C> {
    fn drop(&mut self) {
        self._pool_permit.take();
        notify_capacity(&self.capacity);
    }
}

impl<C: SessionConnection> Datagram for PooledDatagram<C> {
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
