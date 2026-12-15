//! Mux.Cool read driver, dispatcher, writer, and TCP session pump.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use marmo_proto::mux::{STATUS_END, STATUS_KEEP, STATUS_KEEPALIVE, STATUS_NEW};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use super::config::{IDLE, KEEPALIVE, READ_BUFFER};
use super::connection::{ConnectionState, FrameData, SessionEntry, Sessions, WriteCommand};
use crate::connection::{Frame, MuxReader, MuxWriter};
use marmo_transport::stream::{BoxStream, ByteBudget};

pub(super) async fn driver(
    mut read: ReadHalf<BoxStream>, handshake: usize, writer: mpsc::Sender<WriteCommand>,
    state: ConnectionState, token: CancellationToken,
) {
    let ConnectionState {
        sessions,
        count,
        memory,
        budget,
        closed,
    } = state;
    if handshake > 0 {
        let mut response = vec![0_u8; handshake];
        let read_result = tokio::select! {
            _ = token.cancelled() => return,
            result = read.read_exact(&mut response) => result,
        };
        if read_result.is_err() || response.iter().any(|byte| *byte != 0) {
            closed.store(true, Ordering::Release);
            token.cancel();
            return;
        }
    }
    let Ok(mut frames) = MuxReader::new(read, &[]) else {
        closed.store(true, Ordering::Release);
        token.cancel();
        return;
    };
    let mut keepalive = interval(KEEPALIVE);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last = Instant::now();
    loop {
        tokio::select! {
            _ = token.cancelled() => break,
            _ = keepalive.tick() => {
                let idle = sessions
                    .lock()
                    .map(|sessions| sessions.is_empty())
                    .unwrap_or(false);
                if idle && last.elapsed() >= IDLE {
                    break;
                }
                if last.elapsed() >= KEEPALIVE
                    && writer.send(WriteCommand::KeepAlive).await.is_err()
                {
                    break;
                }
            }
            result = frames.next() => {
                let Ok(Some(frame)) = result else {
                    break;
                };
                last = Instant::now();
                if !dispatch(frame, &sessions, &count, &memory, &budget, &token).await {
                    break;
                }
            }
        }
    }
    closed.store(true, Ordering::Release);
    token.cancel();
    if let Ok(mut sessions) = sessions.lock() {
        for (_, entry) in sessions.drain() {
            if let SessionEntry::Tcp { abort, .. } = entry {
                abort.abort();
            }
        }
    }
    count.store(0, Ordering::Release);
}

async fn dispatch(
    frame: Frame, sessions: &Sessions, count: &AtomicUsize, memory: &Arc<Semaphore>,
    budget: &ByteBudget, token: &CancellationToken,
) -> bool {
    let id = frame.meta.session;
    match frame.meta.status {
        STATUS_NEW | STATUS_KEEP => {
            if frame.data.is_empty() {
                return true;
            }
            let entry = match sessions.lock() {
                Ok(sessions) => sessions.get(&id).map(|entry| match entry {
                    SessionEntry::Tcp { down, .. } => Entry::Tcp(down.clone()),
                    SessionEntry::Udp { down } => Entry::Udp(down.clone()),
                }),
                Err(_) => None,
            };
            let Some(entry) = entry else {
                return true;
            };
            match entry {
                Entry::Tcp(down) => {
                    let permit = tokio::select! {
                        _ = token.cancelled() => return false,
                        permit = Arc::clone(memory).acquire_owned() => match permit {
                            Ok(permit) => permit,
                            Err(_) => return false,
                        },
                    };
                    let Some(lease) = budget.try_reserve(frame.data.capacity()) else {
                        remove_session(sessions, count, id);
                        return true;
                    };
                    let frame = FrameData {
                        data: frame.data,
                        source: None,
                        _permit: permit,
                        _lease: lease,
                    };
                    let sent = tokio::select! {
                        _ = token.cancelled() => return false,
                        result = down.send(frame) => result,
                    };
                    if sent.is_err() {
                        remove_session(sessions, count, id);
                    }
                }
                Entry::Udp(down) => {
                    if let Ok(permit) = Arc::clone(memory).try_acquire_owned()
                        && let Some(lease) = budget.try_reserve(frame.data.capacity())
                    {
                        let frame = FrameData {
                            data: frame.data,
                            source: frame.meta.target,
                            _permit: permit,
                            _lease: lease,
                        };
                        let _ = down.try_send(frame);
                    }
                }
            }
        }
        STATUS_END => {
            end_session(sessions, count, id);
        }
        STATUS_KEEPALIVE => {}
        _ => {
            return false;
        }
    }
    true
}

enum Entry {
    Tcp(mpsc::Sender<FrameData>),
    Udp(mpsc::Sender<FrameData>),
}

pub(super) fn remove_session(sessions: &Sessions, count: &AtomicUsize, id: u16) {
    let removed = sessions
        .lock()
        .ok()
        .and_then(|mut sessions| sessions.remove(&id));
    if let Some(entry) = removed {
        count.fetch_sub(1, Ordering::AcqRel);
        if let SessionEntry::Tcp { abort, .. } = entry {
            abort.abort();
        }
    }
}

/// Removes a session whose remote side sent END; dropping the downlink sender
/// lets the TCP task drain buffered frames before it exits.
pub(super) fn end_session(sessions: &Sessions, count: &AtomicUsize, id: u16) {
    let removed = sessions
        .lock()
        .ok()
        .and_then(|mut sessions| sessions.remove(&id));
    if removed.is_some() {
        count.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) async fn writer_loop(
    write: WriteHalf<BoxStream>, mut commands: mpsc::Receiver<WriteCommand>,
    token: CancellationToken,
) {
    let mut writer = MuxWriter::new(write);
    loop {
        let command = tokio::select! {
            _ = token.cancelled() => break,
            command = commands.recv() => command,
        };
        let Some(command) = command else {
            break;
        };
        let write = async {
            match command {
                WriteCommand::New {
                    id,
                    target,
                    network,
                } => writer.new_session(id, &target, network, &[]).await,
                WriteCommand::Keep {
                    id,
                    target,
                    data,
                    _lease,
                } => writer.keep(id, target.as_ref(), &data).await,
                WriteCommand::End { id } => writer.end(id).await,
                WriteCommand::KeepAlive => writer.keepalive().await,
            }
        };
        let result = tokio::select! {
            _ = token.cancelled() => break,
            result = write => result,
        };
        if result.is_err() {
            break;
        }
    }
    token.cancel();
}

pub(super) async fn tcp_session(
    id: u16, mut server: DuplexStream, mut down: mpsc::Receiver<FrameData>,
    writer: mpsc::Sender<WriteCommand>, sessions: Sessions, count: Arc<AtomicUsize>,
    budget: ByteBudget,
) {
    let mut buffer = vec![0_u8; READ_BUFFER];
    loop {
        tokio::select! {
            result = server.read(&mut buffer) => match result {
                Ok(0) => break,
                Ok(read) => {
                    let data = buffer[..read].to_vec();
                    let Some(lease) = budget.try_reserve(data.capacity()) else {
                        break;
                    };
                    if writer.send(WriteCommand::Keep {
                        id,
                        target: None,
                        data,
                        _lease: lease,
                    }).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            },
            message = down.recv() => match message {
                Some(frame) => {
                    if server.write_all(&frame.data).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
    let _ = writer.try_send(WriteCommand::End { id });
    end_session(&sessions, &count, id);
}
