//! The session pool itself.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use marmo_net::Endpoint;
use marmo_transport::BoxStream;
use marmo_transport::xhttp::PacketPoster;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::config::{Backpressure, Selection, SessionPoolConfig, SlotLimits, random_index};
use super::datagram::PooledDatagram;
use super::error::{notify_capacity, shutdown, would_block};
use super::packet::PacketSession;
use super::slot::Slot;
use super::stream::PooledStream;
use super::traits::{SessionConnection, SessionDialer};
use crate::outbound::datagram::BoxDatagram;

pub(crate) struct SessionPool<C> {
    runtime: Handle,
    token: CancellationToken,
    dialer: Arc<dyn SessionDialer<C>>,
    config: SessionPoolConfig,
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
    pub(crate) fn new(
        runtime: Handle, token: CancellationToken, dialer: Arc<dyn SessionDialer<C>>,
        config: SessionPoolConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            token: token.child_token(),
            dialer,
            config,
            slots: Mutex::new(Vec::new()),
            permits: Arc::new(Semaphore::new(config.max_in_flight)),
            connections: Arc::new(Semaphore::new(config.max_connections)),
            migrations: Arc::new(Semaphore::new(config.max_migrations)),
            capacity: watch::channel(0).0,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Spawns the task that closes connections and wakes waiters on shutdown.
    pub(crate) fn supervisor(self: &Arc<Self>) -> JoinHandle<()> {
        let pool = Arc::clone(self);
        self.runtime.spawn(async move {
            pool.token.cancelled().await;
            let slots = {
                let mut slots = pool
                    .slots
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                slots.drain(..).collect::<Vec<_>>()
            };
            for slot in &slots {
                slot.connection.close();
            }
            for slot in &slots {
                slot.connection.wait_closed().await;
            }
            notify_capacity(&pool.capacity);
        })
    }

    /// Opens one logical stream, waiting while the pool is at its limit.
    pub(crate) async fn open_stream(
        self: &Arc<Self>, target: Option<&Endpoint>,
    ) -> io::Result<BoxStream> {
        let pool_permit = self.acquire_in_flight().await?;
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
            if let Some((slot, stream_permit)) = self.select(preferred.take()) {
                let guard = CapacityGuard::new(stream_permit, self.capacity.clone());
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
                            _stream_permit: Some(guard.take()),
                            capacity: self.capacity.clone(),
                        }));
                    }
                    Err(error) => {
                        drop(guard);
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
        &self, target: Option<&Endpoint>,
    ) -> io::Result<Option<BoxDatagram>> {
        let pool_permit = self.acquire_in_flight().await?;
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
            if let Some((slot, stream_permit)) = self.select(preferred.take()) {
                let guard = CapacityGuard::new(stream_permit, self.capacity.clone());
                match slot.connection.open_datagram(target).await {
                    Ok(Some(datagram)) => {
                        return Ok(Some(Box::new(PooledDatagram {
                            inner: datagram,
                            _pool_permit: Some(pool_permit),
                            _stream_permit: Some(guard.take()),
                            capacity: self.capacity.clone(),
                        })));
                    }
                    Ok(None) => return Ok(None),
                    Err(error) => {
                        drop(guard);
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
            .filter(|slot| !slot.migration)
            .count()
    }

    fn should_fill(&self) -> bool {
        self.config.reuse.eager_fill
            && self.config.max_connections > 0
            && self.active_connection_count() < self.config.max_connections
    }

    async fn dial_slot(&self, permit: OwnedSemaphorePermit) -> io::Result<Arc<Slot<C>>> {
        let guard = CapacityGuard::new(permit, self.capacity.clone());
        let connection = self.dialer.dial().await?;
        let permit = guard.take();
        Ok(self.push_slot(connection, permit, false))
    }

    fn push_slot(
        &self, connection: C, permit: OwnedSemaphorePermit, migration: bool,
    ) -> Arc<Slot<C>> {
        let limits = SlotLimits::sample(&self.config.reuse);
        let slot = Arc::new(Slot {
            connection,
            streams: Arc::new(Semaphore::new(self.config.max_streams_per_connection)),
            closed: AtomicBool::new(false),
            created: Instant::now(),
            uses: AtomicU32::new(0),
            max_uses: limits.max_uses,
            max_age: limits.max_age,
            max_requests: limits.max_requests,
            migration,
            posts: AtomicU32::new(0),
            _connection_permit: permit,
        });
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::clone(&slot));
        notify_capacity(&self.capacity);
        slot
    }

    pub(super) fn request_ready(&self, slot: &Slot<C>) -> bool {
        if slot.closed.load(Ordering::Acquire) || slot.connection.is_closed() {
            return false;
        }
        if let Some(age) = slot.max_age
            && slot.created.elapsed() >= age
        {
            return false;
        }
        if let Some(max) = slot.max_requests
            && slot.connection.requests() >= max
        {
            return false;
        }
        true
    }

    pub(super) async fn migration_slot(self: &Arc<Self>) -> Option<Arc<Slot<C>>> {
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
                        && slot.posts.load(Ordering::Acquire)
                            < self.config.max_streams_per_connection as u32
                        && self.request_ready(slot)
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        if let Some(slot) = eligible
            .get(random_index(eligible.len()).unwrap_or(0))
            .cloned()
        {
            return Some(slot);
        }
        let permit = self.migrations.clone().try_acquire_owned().ok()?;
        let connection = self.dialer.dial().await.ok()?;
        Some(self.push_slot(connection, permit, true))
    }

    fn select(
        &self, preferred: Option<Arc<Slot<C>>>,
    ) -> Option<(Arc<Slot<C>>, OwnedSemaphorePermit)> {
        if let Some(slot) = preferred
            && let Some(permit) = self.reserve(&slot)
        {
            return Some((slot, permit));
        }
        let eligible = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots
                .iter()
                .filter(|slot| {
                    !slot.migration && !self.exhausted(slot) && slot.streams.available_permits() > 0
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
                    if let Some(permit) = self.reserve(slot) {
                        return Some((Arc::clone(slot), permit));
                    }
                }
            }
            Selection::Random => {
                let index = random_index(eligible.len()).unwrap_or(start % eligible.len());
                for offset in 0..eligible.len() {
                    let slot = &eligible[(index + offset) % eligible.len()];
                    if let Some(permit) = self.reserve(slot) {
                        return Some((Arc::clone(slot), permit));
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
                    && let Some(permit) = self.reserve(slot)
                {
                    return Some((Arc::clone(slot), permit));
                }
                for slot in &eligible {
                    if let Some(permit) = self.reserve(slot) {
                        return Some((Arc::clone(slot), permit));
                    }
                }
            }
        }
        None
    }

    fn reserve(&self, slot: &Arc<Slot<C>>) -> Option<OwnedSemaphorePermit> {
        if self.exhausted(slot) {
            return None;
        }
        let permit = slot.streams.clone().try_acquire_owned().ok()?;
        if !self.record_use(slot) {
            return None;
        }
        Some(permit)
    }

    fn exhausted(&self, slot: &Slot<C>) -> bool {
        if slot.closed.load(Ordering::Acquire) || slot.connection.is_closed() {
            return true;
        }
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

    fn prune(&self) {
        let mut removed = false;
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.retain(|slot| {
                let dead = slot.closed.load(Ordering::Acquire) || slot.connection.is_closed();
                let idle = slot.streams.available_permits()
                    == self.config.max_streams_per_connection
                    && slot.posts.load(Ordering::Acquire) == 0;
                let retire = dead || (idle && self.exhausted(slot));
                if retire {
                    slot.closed.store(true, Ordering::Release);
                    slot.connection.close();
                    removed = true;
                }
                !retire
            });
        }
        if removed {
            notify_capacity(&self.capacity);
        }
    }

    fn remove(&self, slot: &Arc<Slot<C>>) {
        slot.closed.store(true, Ordering::Release);
        slot.connection.close();
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.retain(|candidate| !Arc::ptr_eq(candidate, slot));
        drop(slots);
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
