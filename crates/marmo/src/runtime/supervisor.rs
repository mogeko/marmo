//! Cancellation and admission control shared by listeners.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// One session frame is at most 64 KiB; 1,024 permits cap queued session
/// frames at roughly 64 MiB per instance.
const SESSION_MEMORY_PERMITS: usize = 1_024;

/// Owns the cancellation token and the admission budgets for one listener.
pub(crate) struct Supervisor {
    token: CancellationToken,
    permits: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    session_memory: Arc<Semaphore>,
}

impl Supervisor {
    pub(crate) fn new(max_connections: u32) -> Self {
        let permits = (max_connections as usize).min(Semaphore::MAX_PERMITS);
        Self {
            token: CancellationToken::new(),
            permits: Arc::new(Semaphore::new(permits)),
            // Logical sessions have their own budget so one accepted physical
            // connection cannot consume the connection limit from its
            // sessions. Every carrier uses the same budget.
            sessions: Arc::new(Semaphore::new(permits)),
            // Aggregate in-flight session memory, independent of the
            // per-session queue bound.
            session_memory: Arc::new(Semaphore::new(SESSION_MEMORY_PERMITS)),
        }
    }

    pub(crate) fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    pub(crate) fn cancel(&self) {
        self.token.cancel();
    }

    /// Returns `None` when the instance is at its connection limit.
    pub(crate) fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }

    /// Returns `None` when the instance is at its logical session limit.
    pub(crate) fn try_acquire_session(&self) -> Option<OwnedSemaphorePermit> {
        self.sessions.clone().try_acquire_owned().ok()
    }

    /// Returns `None` when the instance session memory budget is full.
    pub(crate) fn try_acquire_session_memory(&self) -> Option<OwnedSemaphorePermit> {
        self.session_memory.clone().try_acquire_owned().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_are_separate_and_bounded() {
        let supervisor = Supervisor::new(2);
        let first = supervisor.try_acquire_session().expect("first session");
        let second = supervisor.try_acquire_session().expect("second session");
        assert!(supervisor.try_acquire_session().is_none());
        assert!(supervisor.try_acquire().is_some());
        assert!(supervisor.try_acquire_session_memory().is_some());
        drop(first);
        drop(second);
        assert!(supervisor.try_acquire_session().is_some());
    }
}
