//! The session pool itself.

use std::io;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use marmo_net::Endpoint;
use marmo_transport::stream::BoxStream;
use marmo_transport::xhttp::PacketPoster;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::config::{Backpressure, Selection, SessionPoolConfig, SlotLimits, random_index};
use super::datagram::PooledDatagram;
use super::error::{notify_capacity, shutdown, would_block};
use super::packet::PacketSession;
use super::slot::{OperationLease, Slot, SlotState};
use super::stream::PooledStream;
use super::traits::{SessionConnection, SessionDialer};
use crate::runtime::OutboundBudget;
use crate::session::BoxDatagram;

pub(crate) struct SessionPool<C> {
    runtime: Handle,
    token: CancellationToken,
    dialer: Arc<dyn SessionDialer<C>>,
    config: SessionPoolConfig,
    budgets: Option<OutboundBudget>,
    slots: Mutex<Vec<Arc<Slot<C>>>>,
    permits: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    migrations: Arc<Semaphore>,
    capacity: watch::Sender<u64>,
    cursor: AtomicUsize,
}

impl<C> Drop for SessionPool<C> {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl<C: SessionConnection> SessionPool<C> {
    /// Builds an empty pool; no connection is dialed until an open.
    #[cfg(test)]
    pub(crate) fn new(
        runtime: Handle, token: CancellationToken, dialer: Arc<dyn SessionDialer<C>>,
        config: SessionPoolConfig,
    ) -> Arc<Self> {
        Self::new_with_budgets(runtime, token, dialer, config, None)
    }

    pub(crate) fn new_with_budgets(
        runtime: Handle, token: CancellationToken, dialer: Arc<dyn SessionDialer<C>>,
        config: SessionPoolConfig, budgets: Option<OutboundBudget>,
    ) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            token: token.child_token(),
            dialer,
            config,
            budgets,
            slots: Mutex::new(Vec::new()),
            permits: Arc::new(Semaphore::new(config.max_in_flight)),
            connections: Arc::new(Semaphore::new(config.max_connections)),
            migrations: Arc::new(Semaphore::new(config.max_migrations)),
            capacity: watch::channel(0).0,
            cursor: AtomicUsize::new(0),
        })
    }

    async fn acquire_outbound_connection(&self) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some(budgets) = self.budgets.as_ref() else {
            return Ok(None);
        };
        match self.config.backpressure {
            Backpressure::Wait => budgets
                .acquire_connection(&self.token)
                .await
                .map(Some)
                .ok_or_else(shutdown),
            Backpressure::Reject => budgets.try_connection().map(Some).ok_or_else(would_block),
        }
    }

    async fn acquire_outbound_session(&self) -> io::Result<Option<OwnedSemaphorePermit>> {
        let Some(budgets) = self.budgets.as_ref() else {
            return Ok(None);
        };
        match self.config.backpressure {
            Backpressure::Wait => budgets
                .acquire_session(&self.token)
                .await
                .map(Some)
                .ok_or_else(shutdown),
            Backpressure::Reject => budgets.try_session().map(Some).ok_or_else(would_block),
        }
    }

    /// Spawns the task that retires, drains, and closes connections on shutdown.
    pub(crate) fn supervisor(self: &Arc<Self>) -> JoinHandle<()> {
        let pool = Arc::clone(self);
        self.runtime.spawn(async move {
            pool.token.cancelled().await;
            pool.shutdown().await;
        })
    }

    /// Opens one logical stream, waiting while the pool is at its limit.
    pub(crate) async fn open_stream(
        self: &Arc<Self>, target: Option<&Endpoint>,
    ) -> io::Result<BoxStream> {
        let pool_permit = self.acquire_in_flight().await?;
        let outbound_session = self.acquire_outbound_session().await?;
        let mut capacity = self.capacity.subscribe();
        let mut failed_streams = 0_u8;
        let mut filled = false;
        let mut preferred = None;
        loop {
            if self.token.is_cancelled() {
                return Err(shutdown());
            }
            self.prune();
            if !filled
                && self.should_fill()
                && let Ok(connection_permit) = self.connections.clone().try_acquire_owned()
            {
                filled = true;
                preferred = Some(self.dial_slot(connection_permit).await?);
            }
            if let Some((slot, lease)) = self.select(preferred.take()) {
                let opened = if slot.connection.is_packet() {
                    let session = Arc::new(PacketSession {
                        pool: Arc::clone(self),
                        current: Mutex::new(Arc::clone(&slot)),
                    });
                    let poster: Arc<dyn PacketPoster> = session;
                    slot.connection.open_packet(poster).await
                } else {
                    slot.connection.open_stream(target).await
                };
                match opened {
                    Ok(stream) => {
                        return Ok(Box::new(PooledStream {
                            inner: stream,
                            _pool_permit: Some(pool_permit),
                            _outbound_session: outbound_session,
                            _lease: lease,
                            capacity: self.capacity.clone(),
                        }));
                    }
                    Err(error) => {
                        drop(lease);
                        if error.kind() == io::ErrorKind::WouldBlock {
                            if self.config.backpressure == Backpressure::Reject {
                                return Err(error);
                            }
                            self.wait_capacity(&mut capacity).await?;
                            continue;
                        }
                        self.remove(&slot);
                        failed_streams += 1;
                        if failed_streams > 1 {
                            return Err(error);
                        }
                        continue;
                    }
                }
            }
            if let Ok(connection_permit) = self.connections.clone().try_acquire_owned() {
                preferred = Some(self.dial_slot(connection_permit).await?);
                continue;
            }
            if self.config.backpressure == Backpressure::Reject {
                return Err(would_block());
            }
            self.wait_capacity(&mut capacity).await?;
        }
    }

    /// Opens one logical datagram session, or returns `None` when unsupported.
    pub(crate) async fn open_datagram(
        self: &Arc<Self>, target: Option<&Endpoint>,
    ) -> io::Result<Option<BoxDatagram>> {
        let pool_permit = self.acquire_in_flight().await?;
        let outbound_session = self.acquire_outbound_session().await?;
        let mut capacity = self.capacity.subscribe();
        let mut failed_streams = 0_u8;
        let mut filled = false;
        let mut preferred = None;
        loop {
            if self.token.is_cancelled() {
                return Err(shutdown());
            }
            self.prune();
            if !filled
                && self.should_fill()
                && let Ok(connection_permit) = self.connections.clone().try_acquire_owned()
            {
                filled = true;
                preferred = Some(self.dial_slot(connection_permit).await?);
            }
            if let Some((slot, lease)) = self.select(preferred.take()) {
                match slot.connection.open_datagram(target).await {
                    Ok(Some(datagram)) => {
                        return Ok(Some(Box::new(PooledDatagram {
                            inner: datagram,
                            _pool_permit: Some(pool_permit),
                            _outbound_session: outbound_session,
                            _lease: lease,
                            capacity: self.capacity.clone(),
                        })));
                    }
                    Ok(None) => return Ok(None),
                    Err(error) => {
                        drop(lease);
                        if error.kind() == io::ErrorKind::WouldBlock {
                            if self.config.backpressure == Backpressure::Reject {
                                return Err(error);
                            }
                            self.wait_capacity(&mut capacity).await?;
                            continue;
                        }
                        self.remove(&slot);
                        failed_streams += 1;
                        if failed_streams > 1 {
                            return Err(error);
                        }
                        continue;
                    }
                }
            }
            if let Ok(connection_permit) = self.connections.clone().try_acquire_owned() {
                preferred = Some(self.dial_slot(connection_permit).await?);
                continue;
            }
            if self.config.backpressure == Backpressure::Reject {
                return Err(would_block());
            }
            self.wait_capacity(&mut capacity).await?;
        }
    }

    async fn acquire_in_flight(&self) -> io::Result<OwnedSemaphorePermit> {
        match self.config.backpressure {
            Backpressure::Wait => tokio::select! {
                _ = self.token.cancelled() => Err(shutdown()),
                permit = self.permits.clone().acquire_owned() => permit.map_err(|_| shutdown()),
            },
            Backpressure::Reject => self
                .permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| would_block()),
        }
    }

    async fn wait_capacity(&self, capacity: &mut watch::Receiver<u64>) -> io::Result<()> {
        tokio::select! {
            _ = self.token.cancelled() => Err(shutdown()),
            result = capacity.changed() => result.map_err(|_| shutdown()),
        }
    }

    fn active_connection_count(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|slot| !slot.migration && slot.state() != SlotState::Closed)
            .count()
    }

    fn should_fill(&self) -> bool {
        self.config.reuse.eager_fill
            && self.config.max_connections > 0
            && self.active_connection_count() < self.config.max_connections
    }

    async fn dial_slot(self: &Arc<Self>, permit: OwnedSemaphorePermit) -> io::Result<Arc<Slot<C>>> {
        let guard = CapacityGuard::new(permit, self.capacity.clone());
        let outbound_connection = self.acquire_outbound_connection().await?;
        let connection = self.dialer.dial().await?;
        let permit = guard.take();
        let slot = self.push_slot(connection, permit, outbound_connection, false);
        if self.token.is_cancelled() {
            self.remove(&slot);
            return Err(shutdown());
        }
        Ok(slot)
    }

    fn push_slot(
        &self, connection: C, permit: OwnedSemaphorePermit,
        outbound_connection: Option<OwnedSemaphorePermit>, migration: bool,
    ) -> Arc<Slot<C>> {
        let limits = SlotLimits::sample(&self.config.reuse);
        let slot = Arc::new(Slot {
            connection,
            streams: Arc::new(Semaphore::new(self.config.max_streams_per_connection)),
            stream_capacity: self.config.max_streams_per_connection,
            operations: Arc::new(Semaphore::new(self.config.max_operations_per_connection)),
            operation_capacity: self.config.max_operations_per_connection,
            state: AtomicU8::new(SlotState::Active as u8),
            created: Instant::now(),
            uses: AtomicU32::new(0),
            max_uses: limits.max_uses,
            max_age: limits.max_age,
            max_requests: limits.max_requests,
            migration,
            _connection_permit: permit,
            _outbound_connection_permit: outbound_connection,
        });
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(&slot));
        notify_capacity(&self.capacity);
        slot
    }

    fn budgets_exhausted(&self, slot: &Slot<C>) -> bool {
        if let Some(max) = slot.max_uses
            && slot.uses.load(Ordering::Acquire) >= max
        {
            return true;
        }
        if let Some(age) = slot.max_age
            && slot.created.elapsed() >= age
        {
            return true;
        }
        if let Some(max) = slot.max_requests
            && slot.connection.requests() >= max
        {
            return true;
        }
        false
    }

    pub(super) fn request_ready(&self, slot: &Slot<C>) -> bool {
        slot.is_active() && !slot.connection.is_closed() && !self.budgets_exhausted(slot)
    }

    pub(super) fn try_lease(
        self: &Arc<Self>, slot: &Arc<Slot<C>>, require_ready: bool,
    ) -> Option<OperationLease<C>> {
        self.try_lease_inner(slot, require_ready, false)
    }

    fn try_session_lease(
        self: &Arc<Self>, slot: &Arc<Slot<C>>, require_ready: bool,
    ) -> Option<OperationLease<C>> {
        self.try_lease_inner(slot, require_ready, true)
    }

    fn try_lease_inner(
        self: &Arc<Self>, slot: &Arc<Slot<C>>, require_ready: bool, session: bool,
    ) -> Option<OperationLease<C>> {
        if !slot.is_active() || slot.connection.is_closed() {
            return None;
        }
        if require_ready && !self.request_ready(slot) {
            return None;
        }
        let operation = slot.operations.clone().try_acquire_owned().ok()?;
        let session_permit = if session {
            Some(slot.streams.clone().try_acquire_owned().ok()?)
        } else {
            None
        };
        if !slot.is_active()
            || slot.connection.is_closed()
            || (require_ready && !self.request_ready(slot))
        {
            return None;
        }
        Some(OperationLease::new(self, slot, operation, session_permit))
    }

    pub(super) async fn migration_slot(
        self: &Arc<Self>,
    ) -> Option<(Arc<Slot<C>>, OperationLease<C>)> {
        self.prune();
        let eligible = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots
                .iter()
                .filter(|slot| {
                    slot.migration
                        && self.request_ready(slot)
                        && slot.operations.available_permits() > 0
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        if !eligible.is_empty() {
            let start = random_index(eligible.len()).unwrap_or(0);
            for offset in 0..eligible.len() {
                let slot = &eligible[(start + offset) % eligible.len()];
                if let Some(lease) = self.try_lease(slot, true) {
                    return Some((Arc::clone(slot), lease));
                }
            }
        }
        let permit = self.migrations.clone().try_acquire_owned().ok()?;
        let guard = CapacityGuard::new(permit, self.capacity.clone());
        let outbound_connection = self.acquire_outbound_connection().await.ok()?;
        let connection = self.dialer.dial().await.ok()?;
        let permit = guard.take();
        let slot = self.push_slot(connection, permit, outbound_connection, true);
        if self.token.is_cancelled() {
            self.remove(&slot);
            return None;
        }
        let lease = self.try_lease(&slot, true)?;
        Some((slot, lease))
    }

    fn select(
        self: &Arc<Self>, preferred: Option<Arc<Slot<C>>>,
    ) -> Option<(Arc<Slot<C>>, OperationLease<C>)> {
        if let Some(slot) = preferred
            && let Some(lease) = self.reserve(&slot)
        {
            return Some((slot, lease));
        }
        let eligible = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots
                .iter()
                .filter(|slot| {
                    !slot.migration
                        && !self.exhausted(slot)
                        && slot.streams.available_permits() > 0
                        && slot.operations.available_permits() > 0
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        if eligible.is_empty() {
            return None;
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        match self.config.selection {
            Selection::RoundRobin => {
                for offset in 0..eligible.len() {
                    let slot = &eligible[(start + offset) % eligible.len()];
                    if let Some(lease) = self.reserve(slot) {
                        return Some((Arc::clone(slot), lease));
                    }
                }
            }
            Selection::Random => {
                let index = random_index(eligible.len()).unwrap_or(start % eligible.len());
                for offset in 0..eligible.len() {
                    let slot = &eligible[(index + offset) % eligible.len()];
                    if let Some(lease) = self.reserve(slot) {
                        return Some((Arc::clone(slot), lease));
                    }
                }
            }
            Selection::LeastLoaded => {
                let mut best = None;
                for offset in 0..eligible.len() {
                    let slot = &eligible[(start + offset) % eligible.len()];
                    let free = slot.streams.available_permits();
                    if free > 0 && best.is_none_or(|(best_free, _)| free > best_free) {
                        best = Some((free, slot));
                    }
                }
                if let Some((_, slot)) = best
                    && let Some(lease) = self.reserve(slot)
                {
                    return Some((Arc::clone(slot), lease));
                }
                for slot in &eligible {
                    if let Some(lease) = self.reserve(slot) {
                        return Some((Arc::clone(slot), lease));
                    }
                }
            }
        }
        None
    }

    fn reserve(self: &Arc<Self>, slot: &Arc<Slot<C>>) -> Option<OperationLease<C>> {
        if self.exhausted(slot) {
            return None;
        }
        let lease = self.try_session_lease(slot, true)?;
        if !self.record_use(slot) {
            return None;
        }
        Some(lease)
    }

    fn exhausted(&self, slot: &Slot<C>) -> bool {
        !slot.is_active() || slot.connection.is_closed() || self.budgets_exhausted(slot)
    }

    fn record_use(&self, slot: &Slot<C>) -> bool {
        match slot.max_uses {
            Some(max) => {
                let mut current = slot.uses.load(Ordering::Acquire);
                loop {
                    if current >= max {
                        return false;
                    }
                    match slot.uses.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(next) => current = next,
                    }
                }
            }
            None => {
                slot.uses.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    fn prune(self: &Arc<Self>) {
        let candidates = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for slot in slots.iter() {
                let dead = slot.connection.is_closed();
                let exhausted_idle = !slot.migration && slot.idle() && self.budgets_exhausted(slot);
                if slot.is_active() && (dead || exhausted_idle) && slot.retire() {
                    slot.connection.retire();
                }
            }
            slots
                .iter()
                .filter(|slot| slot.state() == SlotState::Retired && slot.idle())
                .cloned()
                .collect::<Vec<_>>()
        };
        for slot in candidates {
            self.start_drain_if_idle(&slot);
        }
    }

    fn remove(self: &Arc<Self>, slot: &Arc<Slot<C>>) {
        if slot.retire() {
            slot.connection.retire();
        }
        self.start_drain_if_idle(slot);
        notify_capacity(&self.capacity);
    }

    pub(super) fn lease_released(self: &Arc<Self>, slot: &Arc<Slot<C>>) {
        if slot.is_active()
            && !slot.migration
            && slot.idle()
            && self.budgets_exhausted(slot)
            && slot.retire()
        {
            slot.connection.retire();
        }
        self.start_drain_if_idle(slot);
        notify_capacity(&self.capacity);
    }

    fn start_drain_if_idle(self: &Arc<Self>, slot: &Arc<Slot<C>>) {
        if !slot.idle() || !slot.begin_drain() {
            return;
        }
        let pool = Arc::clone(self);
        let slot = Arc::clone(slot);
        self.runtime.spawn(async move {
            slot.connection.close();
            slot.connection.wait_closed().await;
            pool.finish_slot(slot);
        });
    }

    fn finish_slot(&self, slot: Arc<Slot<C>>) {
        slot.mark_closed();
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.retain(|candidate| !Arc::ptr_eq(candidate, &slot));
        }
        drop(slot);
        notify_capacity(&self.capacity);
    }

    fn retire_all(self: &Arc<Self>) -> Vec<Arc<Slot<C>>> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slot in slots.iter() {
            if slot.retire() {
                slot.connection.retire();
            }
        }
        slots.clone()
    }

    async fn shutdown(self: &Arc<Self>) {
        let mut capacity = self.capacity.subscribe();
        let deadline = tokio::time::sleep(self.config.shutdown_grace);
        tokio::pin!(deadline);
        let drained = loop {
            let slots = self.retire_all();
            if slots.iter().all(|slot| slot.idle()) {
                break true;
            }
            tokio::select! {
                _ = &mut deadline => break false,
                changed = capacity.changed() => {
                    if changed.is_err() {
                        break false;
                    }
                }
            }
        };
        loop {
            let slots = self.retire_all();
            if slots.is_empty() {
                break;
            }
            if drained {
                for slot in &slots {
                    self.start_drain_if_idle(slot);
                }
            } else {
                for slot in &slots {
                    if slot.begin_drain() {
                        let pool = Arc::clone(self);
                        let slot = Arc::clone(slot);
                        self.runtime.spawn(async move {
                            slot.connection.abort();
                            slot.connection.wait_closed().await;
                            pool.finish_slot(slot);
                        });
                    } else if slot.state() == SlotState::Draining {
                        slot.connection.abort();
                    }
                }
            }
            if capacity.changed().await.is_err() {
                break;
            }
        }
        notify_capacity(&self.capacity);
    }
}

/// Releases a permit before waking capacity waiters, including on cancellation.
struct CapacityGuard {
    permit: Option<OwnedSemaphorePermit>,
    capacity: watch::Sender<u64>,
}

impl CapacityGuard {
    fn new(permit: OwnedSemaphorePermit, capacity: watch::Sender<u64>) -> Self {
        Self {
            permit: Some(permit),
            capacity,
        }
    }

    fn take(mut self) -> OwnedSemaphorePermit {
        self.permit.take().expect("capacity guard owns a permit")
    }
}

impl Drop for CapacityGuard {
    fn drop(&mut self) {
        drop(self.permit.take());
        notify_capacity(&self.capacity);
    }
}
