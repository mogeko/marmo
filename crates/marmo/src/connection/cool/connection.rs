//! One Mux.Cool carrier connection.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use marmo_net::Endpoint;
use marmo_transport::stream::{BoxFuture, BoxStream, BufferLease, ByteBudget};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::super::pool::SessionConnection;
use super::config::{MAX_SESSIONS, MEMORY_PERMITS, QUEUE_FRAMES, QUEUE_WRITES, TCP_PIPE};
use super::datagram::MuxDatagram;
use super::driver::{driver, remove_session, tcp_session, writer_loop};
use crate::connection::invalid;
use crate::session::BoxDatagram;
use marmo_proto::mux::{NETWORK_TCP, NETWORK_UDP};

pub(super) enum WriteCommand {
    New {
        id: u16,
        target: Endpoint,
        network: u8,
    },
    Keep {
        id: u16,
        target: Option<Endpoint>,
        data: Vec<u8>,
        _lease: BufferLease,
    },
    End {
        id: u16,
    },
    KeepAlive,
}

pub(super) struct FrameData {
    pub(super) data: Vec<u8>,
    pub(super) source: Option<Endpoint>,
    pub(super) _permit: OwnedSemaphorePermit,
    pub(super) _lease: BufferLease,
}

pub(super) enum SessionEntry {
    Tcp {
        down: mpsc::Sender<FrameData>,
        abort: AbortHandle,
    },
    Udp {
        down: mpsc::Sender<FrameData>,
    },
}

pub(super) type Sessions = Arc<StdMutex<HashMap<u16, SessionEntry>>>;

#[derive(Clone)]
pub(super) struct ConnectionState {
    pub(super) sessions: Sessions,
    pub(super) count: Arc<AtomicUsize>,
    pub(super) memory: Arc<Semaphore>,
    pub(super) budget: ByteBudget,
    pub(super) closed: Arc<AtomicBool>,
}

pub(crate) struct MuxCoolConnection {
    pub(super) writer: mpsc::Sender<WriteCommand>,
    pub(super) state: ConnectionState,
    pub(super) next_id: AtomicU32,
    pub(super) tracker: TaskTracker,
    pub(super) token: CancellationToken,
}

/// Removes a pre-inserted UDP session if the open future is cancelled.
struct SessionOpenGuard<'a> {
    connection: &'a MuxCoolConnection,
    id: u16,
    armed: bool,
}

impl SessionOpenGuard<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for SessionOpenGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.connection.remove(self.id);
        }
    }
}

impl MuxCoolConnection {
    #[cfg(test)]
    pub(super) fn start(
        stream: BoxStream, parent: CancellationToken, handshake: usize,
    ) -> io::Result<Self> {
        Self::start_with_budget(
            stream,
            parent,
            handshake,
            ByteBudget::new(crate::connection::cool::config::DEFAULT_MEMORY_BYTES),
        )
    }

    pub(super) fn start_with_budget(
        stream: BoxStream, parent: CancellationToken, handshake: usize, budget: ByteBudget,
    ) -> io::Result<Self> {
        let (read, write) = tokio::io::split(stream);
        let token = parent.child_token();
        let state = ConnectionState {
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            count: Arc::new(AtomicUsize::new(0)),
            memory: Arc::new(Semaphore::new(MEMORY_PERMITS)),
            budget,
            closed: Arc::new(AtomicBool::new(false)),
        };
        let (writer, writer_rx) = mpsc::channel(QUEUE_WRITES);
        let tracker = TaskTracker::new();
        tracker.spawn(writer_loop(write, writer_rx, token.clone()));
        tracker.spawn(driver(
            read,
            handshake,
            writer.clone(),
            state.clone(),
            token.clone(),
        ));
        Ok(Self {
            writer,
            state,
            next_id: AtomicU32::new(1),
            tracker,
            token,
        })
    }

    fn closed(&self) -> bool {
        self.state.closed.load(Ordering::Acquire)
    }

    fn shutdown(&self) {
        self.state.closed.store(true, Ordering::Release);
        self.token.cancel();
    }

    fn allocate(&self) -> io::Result<u16> {
        if self.closed() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "mux connection is closed",
            ));
        }
        if self.state.count.fetch_add(1, Ordering::AcqRel) >= MAX_SESSIONS {
            self.state.count.fetch_sub(1, Ordering::AcqRel);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "mux connection is full",
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::AcqRel);
        if id > u32::from(u16::MAX) {
            self.state.count.fetch_sub(1, Ordering::AcqRel);
            self.state.closed.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "mux session ids are exhausted",
            ));
        }
        Ok(id as u16)
    }

    async fn open_tcp(&self, target: &Endpoint) -> io::Result<BoxStream> {
        let id = self.allocate()?;
        let (client, server) = tokio::io::duplex(TCP_PIPE);
        let (down, down_rx) = mpsc::channel(QUEUE_FRAMES);
        let task = self.tracker.spawn(tcp_session(
            id,
            server,
            down_rx,
            self.writer.clone(),
            Arc::clone(&self.state.sessions),
            Arc::clone(&self.state.count),
            self.state.budget.clone(),
        ));
        let abort = task.abort_handle();
        self.insert(id, SessionEntry::Tcp { down, abort });
        let guard = SessionOpenGuard {
            connection: self,
            id,
            armed: true,
        };
        if self
            .writer
            .send(WriteCommand::New {
                id,
                target: target.clone(),
                network: NETWORK_TCP,
            })
            .await
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux connection closed",
            ));
        }
        guard.disarm();
        Ok(Box::new(client))
    }

    async fn open_udp(&self, target: &Endpoint) -> io::Result<MuxDatagram> {
        let id = self.allocate()?;
        let (down, down_rx) = mpsc::channel(QUEUE_FRAMES);
        self.insert(id, SessionEntry::Udp { down });
        // The sender await below is cancellation-safe. If the caller's
        // handshake deadline drops this future, no MuxDatagram exists to run
        // its Drop, so an RAII guard must remove the pre-inserted session.
        let guard = SessionOpenGuard {
            connection: self,
            id,
            armed: true,
        };
        if self
            .writer
            .send(WriteCommand::New {
                id,
                target: target.clone(),
                network: NETWORK_UDP,
            })
            .await
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux connection closed",
            ));
        }
        guard.disarm();
        Ok(MuxDatagram {
            id,
            target: target.clone(),
            last_target: target.clone(),
            writer: self.writer.clone(),
            down: down_rx,
            sessions: Arc::clone(&self.state.sessions),
            count: Arc::clone(&self.state.count),
            budget: self.state.budget.clone(),
        })
    }

    fn insert(&self, id: u16, entry: SessionEntry) {
        if let Ok(mut sessions) = self.state.sessions.lock() {
            sessions.insert(id, entry);
        }
    }

    fn remove(&self, id: u16) {
        remove_session(&self.state.sessions, &self.state.count, id);
    }
}

impl Drop for MuxCoolConnection {
    fn drop(&mut self) {
        self.shutdown();
        self.tracker.close();
    }
}

impl SessionConnection for MuxCoolConnection {
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let target = target.ok_or_else(|| invalid("Mux.Cool requires a target"))?;
            self.open_tcp(target).await
        })
    }

    fn open_datagram<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            let target = target.ok_or_else(|| invalid("Mux.Cool requires a target"))?;
            let datagram = self.open_udp(target).await?;
            Ok(Some(Box::new(datagram) as BoxDatagram))
        })
    }

    fn is_closed(&self) -> bool {
        self.closed()
    }

    fn retire(&self) {
        // Selection is gated by the owning pool slot; active Mux.Cool sessions
        // remain valid until their leases release.
    }

    fn close(&self) {
        self.shutdown();
    }

    fn abort(&self) {
        self.shutdown();
    }

    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.shutdown();
            self.tracker.close();
            self.tracker.wait().await;
        })
    }
}
