//! One pooled carrier slot.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) struct Slot<C> {
    pub(super) connection: C,
    pub(super) streams: Arc<Semaphore>,
    pub(super) closed: AtomicBool,
    pub(super) created: Instant,
    pub(super) uses: AtomicU32,
    pub(super) max_uses: Option<u32>,
    pub(super) max_age: Option<Duration>,
    pub(super) max_requests: Option<u32>,
    pub(super) migration: bool,
    pub(super) posts: AtomicU32,
    pub(super) _connection_permit: OwnedSemaphorePermit,
}

pub(super) struct PostGuard<C> {
    slot: Arc<Slot<C>>,
}

impl<C> PostGuard<C> {
    pub(super) fn new(slot: &Arc<Slot<C>>) -> Self {
        slot.posts.fetch_add(1, Ordering::AcqRel);
        Self {
            slot: Arc::clone(slot),
        }
    }
}

impl<C> Drop for PostGuard<C> {
    fn drop(&mut self) {
        self.slot.posts.fetch_sub(1, Ordering::AcqRel);
    }
}
