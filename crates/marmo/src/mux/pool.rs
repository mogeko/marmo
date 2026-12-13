//! Transport-neutral outbound session pool for multiplexed connections.
//!
//! The pool owns a small set of carriers and hands each caller one logical
//! stream or datagram. A carrier decides whether the target is encoded by the
//! carrier (Mux.Cool) or by the caller (HTTP/2, QUIC, XHTTP).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use marmo_net::Endpoint;
use marmo_transport::xhttp::PacketPoster;
use marmo_transport::{BoxFuture, BoxStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::XmuxRange;
use crate::outbound::datagram::{BoxDatagram, Datagram, DatagramError};

/// One connection that can open independent logical sessions.
pub(crate) trait SessionConnection: Send + Sync + 'static {
    /// Opens one stream, or fails when the connection is gone.
    ///
    /// `target` is `Some` for a target-carrying carrier (Mux.Cool) and `None`
    /// for a transport carrier whose caller writes the protocol request.
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>>;

    /// Opens one datagram session, or returns `None` when the carrier has none.
    fn open_datagram<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        let _ = target;
        Box::pin(async { Ok(None) })
    }

    /// Reports a carrier that closed itself, such as a failed Mux.Cool driver.
    fn is_closed(&self) -> bool {
        false
    }

    /// HTTP requests started on this carrier; `0` for carriers without one.
    fn requests(&self) -> u32 {
        0
    }

    /// Whether this carrier opens packet-up sessions with a POST poster.
    fn is_packet(&self) -> bool {
        false
    }

    /// Opens one packet-up GET and routes POSTs through `poster`.
    fn open_packet<'a>(
        &'a self, poster: Arc<dyn PacketPoster>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        let _ = poster;
        Box::pin(async { Err(unsupported("packet upload is not supported")) })
    }

    /// Sends one packet-up POST on this carrier.
    fn send_packet_post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>> {
        let _ = (session_path, sequence, data);
        Box::pin(async { Err(unsupported("packet upload is not supported")) })
    }

    /// Starts cooperative shutdown without waiting.
    fn close(&self) {}

    /// Waits for carrier-owned tasks after `close`.
    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Creates a physical connection when the pool has room.
pub(crate) trait SessionDialer<C>: Send + Sync + 'static {
    /// Dials and handshakes one connection.
    fn dial(&self) -> BoxFuture<'_, io::Result<C>>;
}

/// What the pool does when it is at a limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Backpressure {
    /// Wait for capacity. Used by HTTP/2.
    Wait,
    /// Fail fast with `WouldBlock`. Used by Mux.Cool.
    Reject,
}

/// How the pool chooses a connection for a new session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Selection {
    /// Rotate through connections. Used by HTTP/2 and Mux.Cool.
    RoundRobin,
    /// Prefer the connection with the most free session permits.
    LeastLoaded,
    /// Pick uniformly among eligible connections. Used by XHTTP XMUX.
    Random,
}

/// Per-connection retirement policy.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReusePolicy {
    /// Sessions served by one connection before retirement.
    pub(crate) max_reuse_times: Option<XmuxRange>,
    /// HTTP requests carried by one connection before retirement.
    pub(crate) max_requests: Option<XmuxRange>,
    /// Connection age in seconds before retirement.
    pub(crate) max_reusable: Option<XmuxRange>,
    /// Dial a new connection until the connection target is reached.
    pub(crate) eager_fill: bool,
}

/// Fixed pool bounds and policy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionPoolConfig {
    /// Physical connections per outbound.
    pub(crate) max_connections: usize,
    /// Logical sessions per physical connection.
    pub(crate) max_streams_per_connection: usize,
    /// Logical sessions in flight per pool.
    pub(crate) max_in_flight: usize,
    /// POST-only connections available for packet-up migration.
    pub(crate) max_migrations: usize,
    /// Behavior at a limit.
    pub(crate) backpressure: Backpressure,
    /// Connection selection strategy.
    pub(crate) selection: Selection,
    /// Per-connection retirement policy.
    pub(crate) reuse: ReusePolicy,
}

#[derive(Clone, Copy, Debug)]
struct SlotLimits {
    max_uses: Option<u32>,
    max_age: Option<Duration>,
    max_requests: Option<u32>,
}

impl SlotLimits {
    fn sample(policy: &ReusePolicy) -> Self {
        Self {
            max_uses: policy
                .max_reuse_times
                .map(XmuxRange::sample)
                .filter(|value| *value > 0),
            max_age: policy
                .max_reusable
                .map(XmuxRange::sample)
                .filter(|value| *value > 0)
                .map(|value| Duration::from_secs(u64::from(value))),
            max_requests: policy
                .max_requests
                .map(XmuxRange::sample)
                .filter(|value| *value > 0),
        }
    }
}

fn random_index(len: usize) -> Option<usize> {
    if len <= 1 {
        return Some(0);
    }
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).ok()?;
    usize::try_from(u32::from_le_bytes(bytes))
        .ok()
        .map(|value| value % len)
}

struct Slot<C> {
    connection: C,
    streams: Arc<Semaphore>,
    closed: AtomicBool,
    created: Instant,
    uses: AtomicU32,
    max_uses: Option<u32>,
    max_age: Option<Duration>,
    max_requests: Option<u32>,
    migration: bool,
    posts: AtomicU32,
    _connection_permit: OwnedSemaphorePermit,
}

struct PostGuard<C> {
    slot: Arc<Slot<C>>,
}

impl<C> PostGuard<C> {
    fn new(slot: &Arc<Slot<C>>) -> Self {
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

struct PacketSession<C> {
    pool: Arc<SessionPool<C>>,
    current: Mutex<Arc<Slot<C>>>,
}

impl<C: SessionConnection> PacketPoster for PacketSession<C> {
    fn post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let current = {
                let guard = self
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(&guard)
            };
            if self.pool.request_ready(&current) {
                let _guard = PostGuard::new(&current);
                return current
                    .connection
                    .send_packet_post(session_path, sequence, data)
                    .await;
            }
            if let Some(slot) = self.pool.migration_slot().await {
                *self
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&slot);
                let _guard = PostGuard::new(&slot);
                return slot
                    .connection
                    .send_packet_post(session_path, sequence, data)
                    .await;
            }
            let _guard = PostGuard::new(&current);
            current
                .connection
                .send_packet_post(session_path, sequence, data)
                .await
        })
    }
}

/// A bounded pool of multiplexed connections.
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

    fn request_ready(&self, slot: &Slot<C>) -> bool {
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

    async fn migration_slot(self: &Arc<Self>) -> Option<Arc<Slot<C>>> {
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

struct PooledStream {
    inner: BoxStream,
    _pool_permit: Option<OwnedSemaphorePermit>,
    _stream_permit: Option<OwnedSemaphorePermit>,
    capacity: watch::Sender<u64>,
}

impl Drop for PooledStream {
    fn drop(&mut self) {
        self._pool_permit.take();
        self._stream_permit.take();
        notify_capacity(&self.capacity);
    }
}

impl AsyncRead for PooledStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PooledStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct PooledDatagram {
    inner: BoxDatagram,
    _pool_permit: Option<OwnedSemaphorePermit>,
    _stream_permit: Option<OwnedSemaphorePermit>,
    capacity: watch::Sender<u64>,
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

fn notify_capacity(capacity: &watch::Sender<u64>) {
    capacity.send_modify(|value| *value = value.wrapping_add(1));
}

fn shutdown() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "session pool is shut down")
}

fn would_block() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "session pool is full")
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::runtime::Handle;
    use tokio::time::{Duration, timeout};

    struct MockConnection;

    impl SessionConnection for MockConnection {
        fn open_stream<'a>(
            &'a self, _target: Option<&'a Endpoint>,
        ) -> BoxFuture<'a, io::Result<BoxStream>> {
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream) as BoxStream)
            })
        }
    }

    struct MockDialer {
        dials: AtomicUsize,
    }

    impl SessionDialer<MockConnection> for MockDialer {
        fn dial(&self) -> BoxFuture<'_, io::Result<MockConnection>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(MockConnection) })
        }
    }

    fn config(connections: usize, streams: usize) -> SessionPoolConfig {
        SessionPoolConfig {
            max_connections: connections,
            max_streams_per_connection: streams,
            max_in_flight: connections * streams,
            max_migrations: 0,
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
            reuse: ReusePolicy::default(),
        }
    }

    fn pool(
        token: CancellationToken, dialer: Arc<MockDialer>, config: SessionPoolConfig,
    ) -> Arc<SessionPool<MockConnection>> {
        SessionPool::new(
            Handle::current(),
            token,
            dialer as Arc<dyn SessionDialer<MockConnection>>,
            config,
        )
    }

    struct CountingConnection {
        opens: Arc<AtomicUsize>,
    }

    impl SessionConnection for CountingConnection {
        fn open_stream<'a>(
            &'a self, _target: Option<&'a Endpoint>,
        ) -> BoxFuture<'a, io::Result<BoxStream>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream) as BoxStream)
            })
        }
    }

    struct CountingDialer {
        counters: Arc<Mutex<Vec<Arc<AtomicUsize>>>>,
    }

    impl SessionDialer<CountingConnection> for CountingDialer {
        fn dial(&self) -> BoxFuture<'_, io::Result<CountingConnection>> {
            let opens = Arc::new(AtomicUsize::new(0));
            self.counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Arc::clone(&opens));
            Box::pin(async move { Ok(CountingConnection { opens }) })
        }
    }

    #[tokio::test]
    async fn least_loaded_prefers_the_connection_with_more_capacity() {
        let counters = Arc::new(Mutex::new(Vec::new()));
        let dialer = Arc::new(CountingDialer {
            counters: Arc::clone(&counters),
        });
        let mut cfg = config(2, 3);
        cfg.selection = Selection::LeastLoaded;
        let pool = SessionPool::new(
            Handle::current(),
            CancellationToken::new(),
            dialer as Arc<dyn SessionDialer<CountingConnection>>,
            cfg,
        );

        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(pool.open_stream(None).await.expect("open"));
        }
        {
            let counters = counters
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(counters.len(), 2);
            assert_eq!(counters[0].load(Ordering::SeqCst), 3);
            assert_eq!(counters[1].load(Ordering::SeqCst), 1);
        }

        // Free one slot on the full connection; the fifth open must prefer the
        // other connection, which has more free session permits.
        drop(streams.remove(0));
        let _fifth = pool.open_stream(None).await.expect("open");
        let counters = counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(counters[0].load(Ordering::SeqCst), 3);
        assert_eq!(counters[1].load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn reuses_one_connection_for_several_streams() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), config(4, 4));

        let _first = pool.open_stream(None).await.expect("first stream");
        let _second = pool.open_stream(None).await.expect("second stream");
        let _third = pool.open_stream(None).await.expect("third stream");

        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn opens_another_connection_when_the_stream_cap_is_full() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), config(2, 1));

        let _first = pool.open_stream(None).await.expect("first stream");
        let _second = pool.open_stream(None).await.expect("second stream");

        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn waits_for_a_stream_permit() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), config(1, 1));

        let first = pool.open_stream(None).await.expect("first stream");
        let waiting = Arc::clone(&pool);
        let task = tokio::spawn(async move { waiting.open_stream(None).await });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());

        drop(first);
        let second = timeout(Duration::from_secs(1), task)
            .await
            .expect("permit wait timed out")
            .expect("join")
            .expect("second stream");
        drop(second);
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancellation_wakes_a_waiting_open() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let token = CancellationToken::new();
        let pool = pool(token.clone(), dialer, config(1, 1));

        let first = pool.open_stream(None).await.expect("first stream");
        let waiting = Arc::clone(&pool);
        let task = tokio::spawn(async move { waiting.open_stream(None).await });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());

        token.cancel();
        let result = timeout(Duration::from_secs(1), task)
            .await
            .expect("cancel wait timed out")
            .expect("join");
        assert!(result.is_err());
        drop(first);
    }

    #[tokio::test]
    async fn rejects_when_full_under_reject_backpressure() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let mut cfg = config(1, 1);
        cfg.backpressure = Backpressure::Reject;
        let pool = pool(CancellationToken::new(), dialer, cfg);

        let _first = pool.open_stream(None).await.expect("first stream");
        let error = match pool.open_stream(None).await {
            Ok(_) => panic!("pool is full"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn eager_fill_reaches_the_connection_target() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let mut cfg = config(2, 4);
        cfg.reuse.eager_fill = true;
        cfg.selection = Selection::Random;
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), cfg);

        let _first = pool.open_stream(None).await.expect("first stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        let _second = pool.open_stream(None).await.expect("second stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
        let _third = pool.open_stream(None).await.expect("third stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn retires_a_connection_after_the_reuse_limit() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let mut cfg = config(2, 4);
        cfg.reuse.max_reuse_times = Some(XmuxRange::exact(2));
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), cfg);

        let first = pool.open_stream(None).await.expect("first stream");
        let second = pool.open_stream(None).await.expect("second stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        drop(first);
        drop(second);

        let _third = pool.open_stream(None).await.expect("third stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
    }

    struct RequestConnection {
        requests: Arc<AtomicU32>,
    }

    impl SessionConnection for RequestConnection {
        fn open_stream<'a>(
            &'a self, _target: Option<&'a Endpoint>,
        ) -> BoxFuture<'a, io::Result<BoxStream>> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream) as BoxStream)
            })
        }

        fn requests(&self) -> u32 {
            self.requests.load(Ordering::SeqCst)
        }
    }

    struct RequestDialer {
        dials: AtomicUsize,
        requests: Mutex<Vec<Arc<AtomicU32>>>,
    }

    impl SessionDialer<RequestConnection> for RequestDialer {
        fn dial(&self) -> BoxFuture<'_, io::Result<RequestConnection>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            let requests = Arc::new(AtomicU32::new(0));
            self.requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Arc::clone(&requests));
            Box::pin(async move { Ok(RequestConnection { requests }) })
        }
    }

    #[tokio::test]
    async fn retires_a_connection_at_the_request_budget() {
        let dialer = Arc::new(RequestDialer {
            dials: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        });
        let mut cfg = config(2, 4);
        cfg.reuse.max_requests = Some(XmuxRange::exact(2));
        let pool = SessionPool::new(
            Handle::current(),
            CancellationToken::new(),
            Arc::clone(&dialer) as Arc<dyn SessionDialer<RequestConnection>>,
            cfg,
        );

        let first = pool.open_stream(None).await.expect("first stream");
        let second = pool.open_stream(None).await.expect("second stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        assert_eq!(dialer.requests.lock().unwrap()[0].load(Ordering::SeqCst), 2);

        // The first connection is at its request budget but still has active
        // sessions; a new connection handles the next open.
        let _third = pool.open_stream(None).await.expect("third stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
        drop(first);
        drop(second);
    }

    struct PacketConnection {
        id: usize,
        requests: AtomicU32,
        posts: Arc<Mutex<Vec<(usize, u64)>>>,
        poster: Arc<Mutex<Option<Arc<dyn PacketPoster>>>>,
    }

    impl SessionConnection for PacketConnection {
        fn open_stream<'a>(
            &'a self, _target: Option<&'a Endpoint>,
        ) -> BoxFuture<'a, io::Result<BoxStream>> {
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream) as BoxStream)
            })
        }

        fn requests(&self) -> u32 {
            self.requests.load(Ordering::Acquire)
        }

        fn is_packet(&self) -> bool {
            true
        }

        fn open_packet<'a>(
            &'a self, poster: Arc<dyn PacketPoster>,
        ) -> BoxFuture<'a, io::Result<BoxStream>> {
            *self.poster.lock().unwrap() = Some(poster);
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(64);
                Ok(Box::new(stream) as BoxStream)
            })
        }

        fn send_packet_post<'a>(
            &'a self, _session_path: &'a str, sequence: u64, _data: &'a [u8],
        ) -> BoxFuture<'a, io::Result<()>> {
            self.requests.fetch_add(1, Ordering::AcqRel);
            self.posts.lock().unwrap().push((self.id, sequence));
            Box::pin(async { Ok(()) })
        }
    }

    struct PacketDialer {
        next: AtomicUsize,
        dials: AtomicUsize,
        posts: Arc<Mutex<Vec<(usize, u64)>>>,
        poster: Arc<Mutex<Option<Arc<dyn PacketPoster>>>>,
    }

    impl PacketDialer {
        fn new() -> Self {
            Self {
                next: AtomicUsize::new(1),
                dials: AtomicUsize::new(0),
                posts: Arc::new(Mutex::new(Vec::new())),
                poster: Arc::new(Mutex::new(None)),
            }
        }
    }

    impl SessionDialer<PacketConnection> for PacketDialer {
        fn dial(&self) -> BoxFuture<'_, io::Result<PacketConnection>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            let posts = Arc::clone(&self.posts);
            let poster = Arc::clone(&self.poster);
            Box::pin(async move {
                Ok(PacketConnection {
                    id,
                    requests: AtomicU32::new(0),
                    posts,
                    poster,
                })
            })
        }
    }

    fn packet_config(connections: usize, migrations: usize, requests: u32) -> SessionPoolConfig {
        SessionPoolConfig {
            max_connections: connections,
            max_streams_per_connection: 4,
            max_in_flight: 8,
            max_migrations: migrations,
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
            reuse: ReusePolicy {
                max_requests: Some(XmuxRange::exact(requests)),
                ..ReusePolicy::default()
            },
        }
    }

    async fn packet_pool(
        dialer: Arc<PacketDialer>, config: SessionPoolConfig,
    ) -> Arc<SessionPool<PacketConnection>> {
        SessionPool::new(
            Handle::current(),
            CancellationToken::new(),
            dialer as Arc<dyn SessionDialer<PacketConnection>>,
            config,
        )
    }

    #[tokio::test]
    async fn packet_session_migrates_posts_after_the_request_budget() {
        let dialer = Arc::new(PacketDialer::new());
        let pool = packet_pool(Arc::clone(&dialer), packet_config(1, 1, 1)).await;
        let _stream = pool.open_stream(None).await.expect("packet stream");
        let poster = dialer
            .poster
            .lock()
            .unwrap()
            .clone()
            .expect("packet poster");

        poster.post("session", 0, b"a").await.expect("post 0");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        poster.post("session", 1, b"b").await.expect("post 1");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
        assert_eq!(&*dialer.posts.lock().unwrap(), &[(1, 0), (2, 1)]);
    }

    #[tokio::test]
    async fn packet_session_migrates_posts_after_the_age_limit() {
        let dialer = Arc::new(PacketDialer::new());
        let mut config = packet_config(1, 1, 0);
        config.reuse.max_requests = None;
        config.reuse.max_reusable = Some(XmuxRange::exact(1));
        let pool = packet_pool(Arc::clone(&dialer), config).await;
        let _stream = pool.open_stream(None).await.expect("packet stream");
        let poster = dialer
            .poster
            .lock()
            .unwrap()
            .clone()
            .expect("packet poster");
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        poster.post("session", 0, b"a").await.expect("post 0");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
        assert_eq!(&*dialer.posts.lock().unwrap(), &[(2, 0)]);
    }

    #[tokio::test]
    async fn packet_session_falls_back_when_migration_capacity_is_zero() {
        let dialer = Arc::new(PacketDialer::new());
        let pool = packet_pool(Arc::clone(&dialer), packet_config(1, 0, 1)).await;
        let _stream = pool.open_stream(None).await.expect("packet stream");
        let poster = dialer
            .poster
            .lock()
            .unwrap()
            .clone()
            .expect("packet poster");

        poster.post("session", 0, b"a").await.expect("post 0");
        poster.post("session", 1, b"b").await.expect("post 1");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        assert_eq!(&*dialer.posts.lock().unwrap(), &[(1, 0), (1, 1)]);
    }

    #[tokio::test]
    async fn retires_an_idle_connection_at_the_age_limit() {
        let dialer = Arc::new(MockDialer {
            dials: AtomicUsize::new(0),
        });
        let mut cfg = config(2, 4);
        cfg.reuse.max_reusable = Some(XmuxRange::exact(1));
        let pool = pool(CancellationToken::new(), Arc::clone(&dialer), cfg);

        let first = pool.open_stream(None).await.expect("first stream");
        drop(first);
        tokio::time::sleep(Duration::from_millis(1_100)).await;

        let _second = pool.open_stream(None).await.expect("second stream");
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
    }
}
