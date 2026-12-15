//! Connection activity leases and graceful close tracking.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

const STATE_SHIFT: u32 = usize::BITS - 2;
const RETIRED: usize = 1usize << STATE_SHIFT;
const CLOSED: usize = 2usize << STATE_SHIFT;
const STATE_MASK: usize = 3usize << STATE_SHIFT;
const MAX_ACTIVE: usize = !STATE_MASK;

pub(crate) struct Lifecycle {
    /// Active lease count in the low bits and lifecycle state in the top two.
    state: AtomicUsize,
    drained: Notify,
    closed: Notify,
}

impl Lifecycle {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: AtomicUsize::new(0),
            drained: Notify::new(),
            closed: Notify::new(),
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & STATE_MASK == CLOSED
    }

    pub(crate) fn active(&self) -> usize {
        self.state.load(Ordering::Acquire) & !STATE_MASK
    }

    pub(crate) fn retire(&self) {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            if current & STATE_MASK != 0 {
                return;
            }
            match self.state.compare_exchange_weak(
                current,
                current | RETIRED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn close(&self) {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            let next = (current & !STATE_MASK) | CLOSED;
            if current == next {
                return;
            }
            match self.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.drained.notify_waiters();
        self.closed.notify_waiters();
    }

    #[cfg(feature = "http2")]
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<ActivityGuard> {
        self.acquire_with(None)
    }

    pub(crate) fn try_acquire_keeping(
        self: &Arc<Self>, keepalive: Arc<dyn Any + Send + Sync>,
    ) -> Option<ActivityGuard> {
        self.acquire_with(Some(keepalive))
    }

    fn acquire_with(
        self: &Arc<Self>, keepalive: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Option<ActivityGuard> {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            if current & STATE_MASK != 0 {
                return None;
            }
            let active = current & !STATE_MASK;
            if active >= MAX_ACTIVE {
                return None;
            }
            match self.state.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ActivityGuard {
                        lifecycle: Arc::clone(self),
                        _keepalive: keepalive,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) async fn wait_drained(self: &Arc<Self>) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active() == 0 {
                return;
            }
            notified.await;
        }
    }

    #[cfg(any(feature = "http2", feature = "http3"))]
    pub(crate) async fn wait_closed(&self) {
        loop {
            let notified = self.closed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

pub(crate) struct ActivityGuard {
    lifecycle: Arc<Lifecycle>,
    _keepalive: Option<Arc<dyn Any + Send + Sync>>,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let previous = self.lifecycle.state.fetch_sub(1, Ordering::AcqRel);
        if previous & !STATE_MASK == 1 {
            self.lifecycle.drained.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retire_rejects_new_leases_while_active_lease_drains() {
        let lifecycle = Lifecycle::new();
        let guard = lifecycle.try_acquire_keeping(Arc::new(())).expect("lease");
        assert_eq!(lifecycle.active(), 1);
        lifecycle.retire();
        assert!(lifecycle.try_acquire_keeping(Arc::new(())).is_none());
        let drained = lifecycle.drained.notified();
        tokio::pin!(drained);
        drained.as_mut().enable();
        drop(guard);
        assert_eq!(lifecycle.active(), 0);
        drained.await;
    }

    #[cfg(any(feature = "http2", feature = "http3"))]
    #[tokio::test]
    async fn close_wakes_wait_closed() {
        let lifecycle = Lifecycle::new();
        let waiting = tokio::spawn({
            let lifecycle = Arc::clone(&lifecycle);
            async move { lifecycle.wait_closed().await }
        });
        tokio::task::yield_now().await;
        lifecycle.close();
        waiting.await.expect("wait_closed");
        assert!(lifecycle.is_closed());
    }
}
