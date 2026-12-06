//! Transport-neutral outbound session pool for multiplexed connections.
//!
//! The pool owns a small set of carriers and hands each caller one logical
//! stream or datagram. A carrier decides whether the target is encoded by the
//! carrier (Mux.Cool) or by the caller (HTTP/2, QUIC, XHTTP).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};

use marmo_net::Endpoint;
use marmo_transport::{BoxFuture, BoxStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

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
    /// Behavior at a limit.
    pub(crate) backpressure: Backpressure,
    /// Connection selection strategy.
    pub(crate) selection: Selection,
}

struct Slot<C> {
    connection: C,
    streams: Arc<Semaphore>,
    closed: AtomicBool,
    _connection_permit: OwnedSemaphorePermit,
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
    pub(crate) async fn open_stream(&self, target: Option<&Endpoint>) -> io::Result<BoxStream> {
        let pool_permit = self.acquire_in_flight().await?;
        let mut capacity = self.capacity.subscribe();
        let mut failed_streams = 0_u8;
        loop {
            if self.token.is_cancelled() {
                return Err(shutdown());
            }
            self.prune();
            if let Some((slot, stream_permit)) = self.select() {
                let guard = CapacityGuard::new(stream_permit, self.capacity.clone());
                match slot.connection.open_stream(target).await {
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
                let guard = CapacityGuard::new(connection_permit, self.capacity.clone());
                let connection = self.dialer.dial().await?;
                let connection_permit = guard.take();
                self.push_slot(connection, connection_permit);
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
        loop {
            if self.token.is_cancelled() {
                return Err(shutdown());
            }
            self.prune();
            if let Some((slot, stream_permit)) = self.select() {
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
                let guard = CapacityGuard::new(connection_permit, self.capacity.clone());
                let connection = self.dialer.dial().await?;
                let connection_permit = guard.take();
                self.push_slot(connection, connection_permit);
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

    fn push_slot(&self, connection: C, permit: OwnedSemaphorePermit) {
        let slot = Arc::new(Slot {
            connection,
            streams: Arc::new(Semaphore::new(self.config.max_streams_per_connection)),
            closed: AtomicBool::new(false),
            _connection_permit: permit,
        });
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(slot);
        notify_capacity(&self.capacity);
    }

    fn select(&self) -> Option<(Arc<Slot<C>>, OwnedSemaphorePermit)> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slots.is_empty() {
            return None;
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % slots.len();
        match self.config.selection {
            Selection::RoundRobin => {
                for offset in 0..slots.len() {
                    let slot = &slots[(start + offset) % slots.len()];
                    if slot.closed.load(Ordering::Acquire) || slot.connection.is_closed() {
                        slot.closed.store(true, Ordering::Release);
                        continue;
                    }
                    if let Ok(permit) = slot.streams.clone().try_acquire_owned() {
                        return Some((Arc::clone(slot), permit));
                    }
                }
                None
            }
            Selection::LeastLoaded => {
                let mut best = None;
                for offset in 0..slots.len() {
                    let slot = &slots[(start + offset) % slots.len()];
                    if slot.closed.load(Ordering::Acquire) || slot.connection.is_closed() {
                        slot.closed.store(true, Ordering::Release);
                        continue;
                    }
                    let free = slot.streams.available_permits();
                    if free > 0 && best.is_none_or(|(best_free, _)| free > best_free) {
                        best = Some((free, slot));
                    }
                }
                let (_, slot) = best?;
                let permit = slot.streams.clone().try_acquire_owned().ok()?;
                Some((Arc::clone(slot), permit))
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
                let closed = slot.closed.load(Ordering::Acquire) || slot.connection.is_closed();
                if closed {
                    slot.closed.store(true, Ordering::Release);
                    slot.connection.close();
                    removed = true;
                }
                !closed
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
            backpressure: Backpressure::Wait,
            selection: Selection::RoundRobin,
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
}
