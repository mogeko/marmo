//! Connection activity leases and graceful close tracking.

use std::any::Any;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

const ACTIVE: u8 = 0;
const RETIRED: u8 = 1;
const CLOSED: u8 = 2;

struct Inner {
    state: u8,
    active: usize,
}

pub(crate) struct Lifecycle {
    inner: Mutex<Inner>,
    drained: Notify,
    closed: Notify,
}

impl Lifecycle {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                state: ACTIVE,
                active: 0,
            }),
            drained: Notify::new(),
            closed: Notify::new(),
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.lock().expect("lifecycle lock").state == CLOSED
    }

    pub(crate) fn active(&self) -> usize {
        self.inner.lock().expect("lifecycle lock").active
    }

    pub(crate) fn retire(&self) {
        let mut inner = self.inner.lock().expect("lifecycle lock");
        if inner.state == ACTIVE {
            inner.state = RETIRED;
        }
        drop(inner);
        self.drained.notify_waiters();
        self.closed.notify_waiters();
    }

    pub(crate) fn close(&self) {
        let mut inner = self.inner.lock().expect("lifecycle lock");
        inner.state = CLOSED;
        drop(inner);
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
        let mut inner = self.inner.lock().expect("lifecycle lock");
        if inner.state != ACTIVE {
            return None;
        }
        inner.active += 1;
        drop(inner);
        Some(ActivityGuard {
            lifecycle: Arc::clone(self),
            _keepalive: keepalive,
        })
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
        let mut inner = self.lifecycle.inner.lock().expect("lifecycle lock");
        inner.active = inner.active.saturating_sub(1);
        drop(inner);
        self.lifecycle.drained.notify_waiters();
    }
}
