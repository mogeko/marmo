//! Bidirectional relay with half-close propagation and idle deadlines.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep};

use crate::observability::{InstrumentFuture, debug_span, log_debug, log_warn};
use crate::stream::BoxStream;

/// Default buffer size for each relay direction.
pub const RELAY_BUFFER_SIZE: usize = 32 * 1024;

/// Relay limits and half-close grace.
#[derive(Clone, Copy, Debug)]
pub struct RelayOptions {
    /// Shared idle deadline; `None` disables it.
    pub idle_timeout: Option<Duration>,
    /// Grace after the client uplink closes (client -> remote finished).
    pub uplink_grace: Duration,
    /// Grace after the remote downlink closes (remote -> client finished).
    pub downlink_grace: Duration,
}

impl RelayOptions {
    /// Attaches caller-owned counters that remain readable after cancellation.
    #[must_use]
    pub fn counters(self, counters: Arc<RelayCounters>) -> RelayWithCounters {
        RelayWithCounters {
            options: self,
            counters,
        }
    }
}

/// A relay configured with caller-owned counters.
pub struct RelayWithCounters {
    options: RelayOptions,
    counters: Arc<RelayCounters>,
}

impl RelayWithCounters {
    /// Copies bytes in both directions, updating the attached counters.
    pub async fn run(self, client: BoxStream, remote: BoxStream) -> Result<RelayStats, RelayError> {
        let span = debug_span!(target: "marmo_transport::relay", "relay");
        let result = relay_impl(client, remote, self.options, self.counters)
            .instrument_with(span)
            .await;
        match &result {
            Ok(stats) => {
                log_debug!(
                    target: "marmo_transport::relay",
                    outcome = "normal",
                    client_to_remote = stats.client_to_remote,
                    remote_to_client = stats.remote_to_client,
                );
                let _ = stats;
            }
            Err(error) => {
                let kind = relay_error_kind(error);
                if kind == "timeout" {
                    log_warn!(target: "marmo_transport::relay", outcome = "timeout", error_kind = kind);
                } else {
                    log_debug!(target: "marmo_transport::relay", outcome = "error", error_kind = kind);
                }
            }
        }
        result
    }
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            idle_timeout: None,
            uplink_grace: Duration::from_secs(1),
            downlink_grace: Duration::from_secs(1),
        }
    }
}

/// Bytes copied in each direction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayStats {
    /// Bytes read from the client and written to the remote.
    pub client_to_remote: u64,
    /// Bytes read from the remote and written to the client.
    pub remote_to_client: u64,
}

/// Shared byte counters that survive relay cancellation.
#[derive(Debug, Default)]
pub struct RelayCounters {
    client_to_remote: AtomicU64,
    remote_to_client: AtomicU64,
}

impl RelayCounters {
    fn add(&self, direction: Direction, bytes: u64) {
        match direction {
            Direction::Upstream => {
                self.client_to_remote.fetch_add(bytes, Ordering::Relaxed);
            }
            Direction::Downstream => {
                self.remote_to_client.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    /// Returns the bytes copied so far.
    #[must_use]
    pub fn snapshot(&self) -> RelayStats {
        RelayStats {
            client_to_remote: self.client_to_remote.load(Ordering::Relaxed),
            remote_to_client: self.remote_to_client.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Upstream,
    Downstream,
}

/// Why a relay stopped.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RelayError {
    /// Reading from one side failed.
    #[error("relay read failed: {0}")]
    Read(#[source] io::Error),
    /// Writing to the other side failed.
    #[error("relay write failed: {0}")]
    Write(#[source] io::Error),
    /// Both directions were idle past the shared deadline.
    #[error("relay idle timeout")]
    Idle,
    /// The peer did not finish within the half-close grace.
    #[error("relay half-close grace expired")]
    HalfClose,
}

fn relay_error_kind(error: &RelayError) -> &'static str {
    match error {
        RelayError::Idle | RelayError::HalfClose => "timeout",
        RelayError::Read(_) => "io_read",
        RelayError::Write(_) => "io_write",
    }
}

/// Copies bytes in both directions until both sides close.
///
/// The first direction to finish propagates a half-close to its peer, then the
/// other direction gets `uplink_grace` (if the client finished) or
/// `downlink_grace` (if the remote finished). The idle deadline is shared by
/// both directions: any payload activity in either direction resets it
/// (ADR-0015). Dropping this future cancels both directions and closes the
/// streams.
pub async fn relay(
    client: BoxStream, remote: BoxStream, options: RelayOptions,
) -> Result<RelayStats, RelayError> {
    let counters = Arc::new(RelayCounters::default());
    let result = relay_impl(client, remote, options, Arc::clone(&counters)).await;
    if let Err(error) = &result {
        let kind = relay_error_kind(error);
        if kind == "timeout" {
            log_warn!(target: "marmo_transport::relay", outcome = "timeout", error_kind = kind);
        } else {
            log_debug!(target: "marmo_transport::relay", outcome = "error", error_kind = kind);
        }
    }
    result?;
    Ok(counters.snapshot())
}

async fn relay_impl(
    client: BoxStream, remote: BoxStream, options: RelayOptions, counters: Arc<RelayCounters>,
) -> Result<RelayStats, RelayError> {
    let (client_read, client_write) = split(client);
    let (remote_read, remote_write) = split(remote);

    let activity = Arc::new(Activity::new());
    let mut upstream = Box::pin(copy_direction(
        client_read,
        remote_write,
        Arc::clone(&activity),
        Arc::clone(&counters),
        Direction::Upstream,
    ));
    let mut downstream = Box::pin(copy_direction(
        remote_read,
        client_write,
        Arc::clone(&activity),
        Arc::clone(&counters),
        Direction::Downstream,
    ));

    let mut idle = spawn_idle(activity, options.idle_timeout);
    let mut stats = RelayStats::default();
    tokio::select! {
        result = &mut upstream => {
            stats.client_to_remote = result?;
            stats.remote_to_client =
                wait_grace(downstream.as_mut(), options.uplink_grace, &mut idle).await?;
        }
        result = &mut downstream => {
            stats.remote_to_client = result?;
            stats.client_to_remote =
                wait_grace(upstream.as_mut(), options.downlink_grace, &mut idle).await?;
        }
        _ = &mut idle => return Err(RelayError::Idle),
    }
    Ok(stats)
}

type IdleFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Shared activity clock for both relay directions.
struct Activity {
    start: Instant,
    millis: AtomicU64,
    notify: Notify,
}

impl Activity {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            millis: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }

    fn touch(&self) {
        self.millis
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
        self.notify.notify_one();
    }

    fn idle_for(&self) -> u64 {
        let last = self.millis.load(Ordering::Relaxed);
        (self.start.elapsed().as_millis() as u64).saturating_sub(last)
    }
}

fn spawn_idle(activity: Arc<Activity>, idle: Option<Duration>) -> IdleFuture {
    match idle {
        Some(limit) => Box::pin(async move {
            let limit = limit.as_millis().max(1) as u64;
            loop {
                let idle_for = activity.idle_for();
                if idle_for >= limit {
                    return;
                }
                let wait = Duration::from_millis(limit - idle_for);
                tokio::select! {
                    _ = sleep(wait) => {}
                    _ = activity.notify.notified() => {}
                }
            }
        }),
        None => Box::pin(std::future::pending()),
    }
}

async fn copy_direction<R, W>(
    mut reader: R, mut writer: W, activity: Arc<Activity>, counters: Arc<RelayCounters>,
    direction: Direction,
) -> Result<u64, RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; RELAY_BUFFER_SIZE];
    let mut total = 0_u64;
    loop {
        let read = reader.read(&mut buffer).await.map_err(RelayError::Read)?;
        if read == 0 {
            break;
        }
        activity.touch();
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(RelayError::Write)?;
        activity.touch();
        counters.add(direction, read as u64);
        total += read as u64;
    }
    writer.shutdown().await.map_err(RelayError::Write)?;
    activity.touch();
    Ok(total)
}

async fn wait_grace<F>(
    future: Pin<&mut F>, grace: Duration, idle: &mut IdleFuture,
) -> Result<u64, RelayError>
where
    F: Future<Output = Result<u64, RelayError>>,
{
    let grace = sleep(grace);
    tokio::pin!(grace);
    tokio::select! {
        result = future => result,
        _ = &mut grace => Err(RelayError::HalfClose),
        _ = idle => Err(RelayError::Idle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    fn pair(capacity: usize) -> (BoxStream, BoxStream) {
        let (a, b) = tokio::io::duplex(capacity);
        (Box::new(a), Box::new(b))
    }

    fn duplex_pair(capacity: usize) -> (DuplexStream, DuplexStream) {
        tokio::io::duplex(capacity)
    }

    #[tokio::test]
    async fn copies_both_directions() {
        let (mut client, client_relay) = duplex_pair(64);
        let (remote_relay, mut remote) = duplex_pair(64);
        let task = tokio::spawn(relay(
            Box::new(client_relay),
            Box::new(remote_relay),
            RelayOptions::default(),
        ));

        client.write_all(b"ping").await.expect("write");
        let mut buffer = [0_u8; 4];
        remote.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");

        remote.write_all(b"pong").await.expect("write");
        client.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"pong");
        drop(client);
        drop(remote);

        let stats = task.await.expect("task").expect("relay");
        assert_eq!(stats.client_to_remote, 4);
        assert_eq!(stats.remote_to_client, 4);
    }

    #[tokio::test(start_paused = true)]
    async fn unidirectional_traffic_keeps_the_idle_deadline_open() {
        let (mut client, client_relay) = duplex_pair(64);
        let (remote_relay, mut remote) = duplex_pair(64);
        let options = RelayOptions {
            idle_timeout: Some(Duration::from_millis(80)),
            uplink_grace: Duration::from_millis(50),
            downlink_grace: Duration::from_millis(50),
        };
        let task = tokio::spawn(relay(
            Box::new(client_relay),
            Box::new(remote_relay),
            options,
        ));

        for _ in 0..5 {
            remote.write_all(b"x").await.expect("write");
            let mut byte = [0_u8; 1];
            client.read_exact(&mut byte).await.expect("read");
            assert_eq!(&byte, b"x");
            tokio::time::advance(Duration::from_millis(40)).await;
        }

        drop(client);
        drop(remote);
        let _ = task.await.expect("task");
    }

    #[tokio::test]
    async fn counters_survive_cancellation() {
        let (mut client, client_relay) = duplex_pair(64);
        let (remote_relay, mut remote) = duplex_pair(64);
        let counters = Arc::new(RelayCounters::default());
        let task = tokio::spawn(
            RelayOptions::default()
                .counters(Arc::clone(&counters))
                .run(Box::new(client_relay), Box::new(remote_relay)),
        );

        client.write_all(b"abc").await.expect("write");
        let mut buffer = [0_u8; 3];
        remote.read_exact(&mut buffer).await.expect("read");
        task.abort();
        let _ = task.await;
        assert_eq!(counters.snapshot().client_to_remote, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_both_directions_returns_idle() {
        let (client, client_relay) = duplex_pair(64);
        let (remote_relay, remote) = duplex_pair(64);
        let options = RelayOptions {
            idle_timeout: Some(Duration::from_millis(20)),
            ..RelayOptions::default()
        };
        let task = tokio::spawn(relay(
            Box::new(client_relay),
            Box::new(remote_relay),
            options,
        ));
        let result = task.await.expect("task");
        assert!(matches!(result, Err(RelayError::Idle)));
        drop(client);
        drop(remote);
    }

    #[tokio::test]
    async fn propagates_half_close() {
        let (mut client, client_relay) = duplex_pair(64);
        let (remote_relay, mut remote) = duplex_pair(64);
        let task = tokio::spawn(relay(
            Box::new(client_relay),
            Box::new(remote_relay),
            RelayOptions::default(),
        ));

        client.write_all(b"bye").await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut buffer = [0_u8; 3];
        remote.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"bye");
        let mut tail = [0_u8; 1];
        assert_eq!(remote.read(&mut tail).await.expect("eof"), 0);
        drop(remote);
        let _ = task.await.expect("task");
    }

    #[tokio::test]
    async fn stream_pair_is_send() {
        fn send<T: Send>(_: T) {}
        let (client, remote) = pair(64);
        send(relay(client, remote, RelayOptions::default()));
    }
}
