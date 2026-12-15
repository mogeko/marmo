//! One pooled carrier slot and its operation leases.

use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::core::SessionPool;
use super::traits::SessionConnection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotState {
    Active = 0,
    Retired = 1,
    Draining = 2,
    Closed = 3,
}

impl SlotState {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Active,
            1 => Self::Retired,
            2 => Self::Draining,
            _ => Self::Closed,
        }
    }
}

pub(super) struct Slot<C> {
    pub(super) connection: C,
    pub(super) streams: Arc<Semaphore>,
    pub(super) stream_capacity: usize,
    pub(super) operations: Arc<Semaphore>,
    pub(super) operation_capacity: usize,
    pub(super) state: AtomicU8,
    pub(super) created: Instant,
    pub(super) uses: AtomicU32,
    pub(super) max_uses: Option<u32>,
    pub(super) max_age: Option<Duration>,
    pub(super) max_requests: Option<u32>,
    pub(super) migration: bool,
    pub(super) _connection_permit: OwnedSemaphorePermit,
    pub(super) _outbound_connection_permit: Option<OwnedSemaphorePermit>,
}

impl<C> Slot<C> {
    pub(super) fn state(&self) -> SlotState {
        SlotState::from_u8(self.state.load(Ordering::Acquire))
    }

    pub(super) fn is_active(&self) -> bool {
        self.state() == SlotState::Active
    }

    pub(super) fn retire(&self) -> bool {
        self.state
            .compare_exchange(
                SlotState::Active as u8,
                SlotState::Retired as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(super) fn begin_drain(&self) -> bool {
        self.state
            .compare_exchange(
                SlotState::Retired as u8,
                SlotState::Draining as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(super) fn mark_closed(&self) {
        self.state.store(SlotState::Closed as u8, Ordering::Release);
    }

    pub(super) fn idle(&self) -> bool {
        self.streams.available_permits() == self.stream_capacity
            && self.operations.available_permits() == self.operation_capacity
    }
}

/// Keeps one logical operation alive on a physical slot.
pub(super) struct OperationLease<C: SessionConnection> {
    slot: Arc<Slot<C>>,
    operation: Option<OwnedSemaphorePermit>,
    session: Option<OwnedSemaphorePermit>,
    pool: Weak<SessionPool<C>>,
}

impl<C: SessionConnection> OperationLease<C> {
    pub(super) fn new(
        pool: &Arc<SessionPool<C>>, slot: &Arc<Slot<C>>, operation: OwnedSemaphorePermit,
        session: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            slot: Arc::clone(slot),
            operation: Some(operation),
            session,
            pool: Arc::downgrade(pool),
        }
    }
}

impl<C: SessionConnection> Drop for OperationLease<C> {
    fn drop(&mut self) {
        drop(self.operation.take());
        drop(self.session.take());
        if let Some(pool) = self.pool.upgrade() {
            pool.lease_released(&self.slot);
        }
    }
}
