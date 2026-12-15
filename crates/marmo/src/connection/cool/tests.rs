use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use marmo_net::Endpoint;
use marmo_proto::mux::{STATUS_END, STATUS_KEEP, STATUS_NEW};
use marmo_transport::stream::{BoxFuture, BoxStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

use super::config::{MAX_SESSIONS, QUEUE_WRITES};
use super::connection::{MuxCoolConnection, WriteCommand};
use super::*;
use crate::connection::pool::SessionConnection;
use crate::connection::{MuxReader, MuxWriter};
use marmo_transport::stream::ByteBudget;

struct EchoDialer {
    dials: Arc<AtomicUsize>,
}

impl MuxDialer for EchoDialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<BoxStream>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (read, write) = tokio::io::split(server);
                let Ok(mut frames) = MuxReader::new(read, &[]) else {
                    return;
                };
                let mut writer = MuxWriter::new(write);
                while let Ok(Some(frame)) = frames.next().await {
                    match frame.meta.status {
                        STATUS_NEW => {}
                        STATUS_KEEP => {
                            if !frame.data.is_empty()
                                && writer
                                    .keep(frame.meta.session, None, &frame.data)
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        }
                        STATUS_END => {
                            let _ = writer.end(frame.meta.session).await;
                        }
                        _ => {}
                    }
                }
            });
            let stream: BoxStream = Box::new(client);
            Ok(stream)
        })
    }
}

fn pool(
    dials: Arc<AtomicUsize>,
) -> (
    Arc<MuxCoolPool>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let token = CancellationToken::new();
    let dialer = Arc::new(MuxCoolSessionDialer::new(
        Arc::new(EchoDialer { dials }),
        token.clone(),
        ByteBudget::new(64 * 1024 * 1024),
    ));
    let pool = MuxCoolPool::new(Handle::current(), token.clone(), dialer, pool_config());
    let supervisor = pool.supervisor();
    (pool, token, supervisor)
}

#[tokio::test]
async fn reuses_one_connection_for_tcp_sessions() {
    let dials = Arc::new(AtomicUsize::new(0));
    let (pool, token, supervisor) = pool(Arc::clone(&dials));
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut streams = Vec::new();
    for _ in 0..8 {
        streams.push(pool.open_stream(Some(&target)).await.expect("open"));
    }
    for (index, mut stream) in streams.into_iter().enumerate() {
        let payload = format!("hello {index}");
        stream.write_all(payload.as_bytes()).await.expect("write");
        let mut buffer = [0_u8; 16];
        stream
            .read_exact(&mut buffer[..payload.len()])
            .await
            .expect("read");
        assert_eq!(&buffer[..payload.len()], payload.as_bytes());
    }
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    token.cancel();
    supervisor.await.expect("supervisor");
}

#[tokio::test]
async fn opens_a_second_connection_when_full() {
    let dials = Arc::new(AtomicUsize::new(0));
    let (pool, token, supervisor) = pool(Arc::clone(&dials));
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut streams = Vec::new();
    for _ in 0..=MAX_SESSIONS {
        streams.push(pool.open_stream(Some(&target)).await.expect("open"));
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    drop(streams);
    token.cancel();
    supervisor.await.expect("supervisor");
}

#[tokio::test]
async fn echoes_udp_datagrams() {
    let dials = Arc::new(AtomicUsize::new(0));
    let (pool, token, supervisor) = pool(Arc::clone(&dials));
    let target = Endpoint::from_domain("example.com", 53).expect("target");
    let mut datagram = pool
        .open_datagram(Some(&target))
        .await
        .expect("open")
        .expect("datagram");
    datagram.send_to(&target, b"ping").await.expect("send");
    let mut buffer = [0_u8; 16];
    let (length, source) = datagram.recv_from(&mut buffer).await.expect("recv");
    assert_eq!(&buffer[..length], b"ping");
    assert_eq!(source, target);
    drop(datagram);
    token.cancel();
    supervisor.await.expect("supervisor");
}

#[tokio::test]
async fn cancelled_tcp_open_removes_the_preinserted_session() {
    let (client, _server) = tokio::io::duplex(1);
    let token = CancellationToken::new();
    let connection = MuxCoolConnection::start(Box::new(client), token.clone(), 0).expect("start");
    // Fill the writer queue while the peer is not reading, so the New frame
    // send in open_stream stays pending until the future is cancelled.
    for _ in 0..=QUEUE_WRITES {
        if connection.writer.try_send(WriteCommand::KeepAlive).is_err() {
            break;
        }
    }
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut open = Box::pin(<MuxCoolConnection as SessionConnection>::open_stream(
        &connection,
        Some(&target),
    ));
    let poll = futures_util_poll(&mut open);
    assert!(poll.is_pending(), "open should wait for writer capacity");
    drop(open);
    assert!(connection.state.sessions.lock().unwrap().is_empty());
    assert_eq!(connection.state.count.load(Ordering::SeqCst), 0);
    SessionConnection::close(&connection);
    SessionConnection::wait_closed(&connection).await;
}

fn futures_util_poll<F: std::future::Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    std::future::Future::poll(std::pin::Pin::new(future), &mut context)
}

#[tokio::test]
async fn remote_end_drains_buffered_downlink_frames() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let token = CancellationToken::new();
    let connection = MuxCoolConnection::start(Box::new(client), token.clone(), 0).expect("start");
    let peer = tokio::spawn(async move {
        let (read, write) = tokio::io::split(server);
        let mut frames = MuxReader::new(read, &[]).expect("mux reader");
        let mut writer = MuxWriter::new(write);
        let frame = frames.next().await.expect("frame").expect("some frame");
        assert_eq!(frame.meta.status, STATUS_NEW);
        writer
            .keep(frame.meta.session, None, b"reply")
            .await
            .expect("keep");
        writer.end(frame.meta.session).await.expect("end");
    });
    let target = Endpoint::from_domain("example.com", 80).expect("target");
    let mut stream =
        <MuxCoolConnection as SessionConnection>::open_stream(&connection, Some(&target))
            .await
            .expect("open");
    let mut payload = [0_u8; 5];
    stream.read_exact(&mut payload).await.expect("read reply");
    assert_eq!(&payload, b"reply");
    let mut eof = [0_u8; 1];
    assert_eq!(stream.read(&mut eof).await.expect("eof"), 0);
    peer.await.expect("peer");
    SessionConnection::close(&connection);
    SessionConnection::wait_closed(&connection).await;
}
