//! Cancellation and admission control shared by listeners.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use marmo_transport::stream::ByteBudget;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// Instance-wide outbound physical and logical-session budgets.
#[derive(Clone)]
pub(crate) struct OutboundBudget {
    connections: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    connection_rejections: Arc<AtomicU64>,
    session_rejections: Arc<AtomicU64>,
}

impl OutboundBudget {
    pub(crate) fn try_connection(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.connections.clone().try_acquire_owned().ok();
        if permit.is_none() {
            self.connection_rejections.fetch_add(1, Ordering::Relaxed);
        }
        permit
    }

    pub(crate) fn try_session(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.sessions.clone().try_acquire_owned().ok();
        if permit.is_none() {
            self.session_rejections.fetch_add(1, Ordering::Relaxed);
        }
        permit
    }

    pub(crate) async fn acquire_connection(
        &self, token: &CancellationToken,
    ) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            _ = token.cancelled() => None,
            permit = self.connections.clone().acquire_owned() => permit.ok(),
        }
    }

    pub(crate) async fn acquire_session(
        &self, token: &CancellationToken,
    ) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            _ = token.cancelled() => None,
            permit = self.sessions.clone().acquire_owned() => permit.ok(),
        }
    }
}

/// Owns the cancellation token and the admission budgets for one instance.
pub(crate) struct Supervisor {
    token: CancellationToken,
    permits: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    session_memory: ByteBudget,
    outbound_connections: Arc<Semaphore>,
    outbound_sessions: Arc<Semaphore>,
    outbound_connection_rejections: Arc<AtomicU64>,
    outbound_session_rejections: Arc<AtomicU64>,
}

impl Supervisor {
    pub(crate) fn new(
        max_connections: u32, session_memory_bytes: usize, max_outbound_connections: u32,
        max_outbound_sessions: u32,
    ) -> Self {
        let permits = (max_connections as usize).min(Semaphore::MAX_PERMITS);
        Self {
            token: CancellationToken::new(),
            permits: Arc::new(Semaphore::new(permits)),
            // Logical sessions have their own budget so one accepted physical
            // connection cannot consume the connection limit from its
            // sessions. Every carrier uses the same budget.
            sessions: Arc::new(Semaphore::new(permits)),
            // Aggregate in-flight dynamic payload memory, independent of the
            // per-session structural bounds.
            session_memory: ByteBudget::new(session_memory_bytes),
            outbound_connections: Arc::new(Semaphore::new(
                (max_outbound_connections as usize).min(Semaphore::MAX_PERMITS),
            )),
            outbound_sessions: Arc::new(Semaphore::new(
                (max_outbound_sessions as usize).min(Semaphore::MAX_PERMITS),
            )),
            outbound_connection_rejections: Arc::new(AtomicU64::new(0)),
            outbound_session_rejections: Arc::new(AtomicU64::new(0)),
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

    pub(crate) fn session_memory(&self) -> ByteBudget {
        self.session_memory.clone()
    }

    pub(crate) fn outbound_budget(&self) -> OutboundBudget {
        OutboundBudget {
            connections: Arc::clone(&self.outbound_connections),
            sessions: Arc::clone(&self.outbound_sessions),
            connection_rejections: Arc::clone(&self.outbound_connection_rejections),
            session_rejections: Arc::clone(&self.outbound_session_rejections),
        }
    }

    pub(crate) fn outbound_rejections(&self) -> (u64, u64) {
        (
            self.outbound_connection_rejections.load(Ordering::Relaxed),
            self.outbound_session_rejections.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn session_memory_denials(&self) -> u64 {
        self.session_memory.denials()
    }

    pub(crate) fn fill_budget_metrics(&self, snapshot: &mut crate::metrics::MetricsSnapshot) {
        let (connections, sessions) = self.outbound_rejections();
        snapshot.session_memory_rejections = self.session_memory_denials();
        snapshot.outbound_connection_rejections = connections;
        snapshot.outbound_session_rejections = sessions;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_are_separate_and_bounded() {
        let supervisor = Supervisor::new(2, 1024, 2, 4);
        let first = supervisor.try_acquire_session().expect("first session");
        let second = supervisor.try_acquire_session().expect("second session");
        assert!(supervisor.try_acquire_session().is_none());
        assert!(supervisor.try_acquire().is_some());
        let lease = supervisor.session_memory().try_reserve(512).expect("bytes");
        assert_eq!(lease.bytes(), 512);
        let outbound = supervisor.outbound_budget();
        assert!(outbound.try_connection().is_some());
        assert!(outbound.try_session().is_some());
        drop(first);
        drop(second);
        assert!(supervisor.try_acquire_session().is_some());
    }
}
