use std::io;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use marmo_net::Endpoint;
use marmo_transport::stream::{BoxFuture, BoxStream};
use marmo_transport::xhttp::{PacketPost, PacketPoster};
use tokio::runtime::Handle;
use tokio::time::{Duration, timeout};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::connection::pool::SampleRange;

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
    cfg.reuse.max_reuse_times = Some(SampleRange::exact(2));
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
    cfg.reuse.max_requests = Some(SampleRange::exact(2));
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

    fn send_packet_post<'a>(&'a self, post: PacketPost<'a>) -> BoxFuture<'a, io::Result<()>> {
        self.requests.fetch_add(1, Ordering::AcqRel);
        self.posts.lock().unwrap().push((self.id, post.sequence));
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
            max_requests: Some(SampleRange::exact(requests)),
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

    poster
        .post(PacketPost {
            session_path: "session",
            sequence: 0,
            data: b"a",
        })
        .await
        .expect("post 0");
    assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
    poster
        .post(PacketPost {
            session_path: "session",
            sequence: 1,
            data: b"b",
        })
        .await
        .expect("post 1");
    assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
    assert_eq!(&*dialer.posts.lock().unwrap(), &[(1, 0), (2, 1)]);
}

#[tokio::test]
async fn packet_session_migrates_posts_after_the_age_limit() {
    let dialer = Arc::new(PacketDialer::new());
    let mut config = packet_config(1, 1, 0);
    config.reuse.max_requests = None;
    config.reuse.max_reusable = Some(SampleRange::exact(1));
    let pool = packet_pool(Arc::clone(&dialer), config).await;
    let _stream = pool.open_stream(None).await.expect("packet stream");
    let poster = dialer
        .poster
        .lock()
        .unwrap()
        .clone()
        .expect("packet poster");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    poster
        .post(PacketPost {
            session_path: "session",
            sequence: 0,
            data: b"a",
        })
        .await
        .expect("post 0");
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

    poster
        .post(PacketPost {
            session_path: "session",
            sequence: 0,
            data: b"a",
        })
        .await
        .expect("post 0");
    poster
        .post(PacketPost {
            session_path: "session",
            sequence: 1,
            data: b"b",
        })
        .await
        .expect("post 1");
    assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
    assert_eq!(&*dialer.posts.lock().unwrap(), &[(1, 0), (1, 1)]);
}

#[tokio::test]
async fn retires_an_idle_connection_at_the_age_limit() {
    let dialer = Arc::new(MockDialer {
        dials: AtomicUsize::new(0),
    });
    let mut cfg = config(2, 4);
    cfg.reuse.max_reusable = Some(SampleRange::exact(1));
    let pool = pool(CancellationToken::new(), Arc::clone(&dialer), cfg);

    let first = pool.open_stream(None).await.expect("first stream");
    drop(first);
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let _second = pool.open_stream(None).await.expect("second stream");
    assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
}
