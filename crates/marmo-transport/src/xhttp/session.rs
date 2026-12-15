//! XHTTP session tables, pairing, and packet/stream state.

use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::stream::BoxStream;

use super::options::{
    MAX_BUFFERED_BYTES, MAX_BUFFERED_POSTS, MAX_POST_BYTES, MAX_SESSIONS, PACKET_BUFFER,
    SESSION_TTL, XhttpError, XhttpSessionRole,
};
use super::request::{padding, valid_session_id};

/// A bounded table of half-open stream-up sessions.
pub struct XhttpSessionTable {
    sessions: Mutex<HashMap<String, PendingSession>>,
}

struct PendingSession {
    upload: Option<BoxStream>,
    download: Option<BoxStream>,
    created: Instant,
}

impl std::fmt::Debug for XhttpSessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpSessionTable").finish_non_exhaustive()
    }
}

impl Default for XhttpSessionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpSessionTable {
    /// Builds an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Inserts one half and returns the paired stream when both halves exist.
    pub(crate) fn insert(
        &self, session: &str, role: XhttpSessionRole, stream: BoxStream,
    ) -> Result<Option<BoxStream>, XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pending) = sessions.get_mut(session) {
            let half = match role {
                XhttpSessionRole::Upload => &mut pending.upload,
                XhttpSessionRole::Download => &mut pending.download,
            };
            if half.is_some() {
                return Err(XhttpError::DuplicateSession);
            }
            *half = Some(stream);
            if pending.upload.is_none() || pending.download.is_none() {
                return Ok(None);
            }
            let pending = sessions.remove(session).expect("session exists");
            let upload = pending.upload.expect("upload half");
            let download = pending.download.expect("download half");
            return Ok(Some(pair_server(upload, download)));
        }
        if sessions.len() >= MAX_SESSIONS {
            return Err(XhttpError::SessionTableFull);
        }
        let (upload, download) = match role {
            XhttpSessionRole::Upload => (Some(stream), None),
            XhttpSessionRole::Download => (None, Some(stream)),
        };
        sessions.insert(
            session.to_owned(),
            PendingSession {
                upload,
                download,
                created: Instant::now(),
            },
        );
        Ok(None)
    }

    /// Removes sessions that have waited longer than [`SESSION_TTL`].
    pub(crate) fn expire(&self) {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, pending| now.duration_since(pending.created) < SESSION_TTL);
    }
}

pub(crate) fn pair_server(upload: BoxStream, download: BoxStream) -> BoxStream {
    let (read, upload_write) = tokio::io::split(upload);
    let (_download_read, write) = tokio::io::split(download);
    let task = tokio::spawn(keepalive(upload_write));
    Box::new(XhttpSessionStream {
        read,
        write,
        task,
        _guard: None,
    })
}

pub(crate) fn pair_client(upload: BoxStream, download: BoxStream) -> BoxStream {
    let (upload_read, write) = tokio::io::split(upload);
    let (read, _download_write) = tokio::io::split(download);
    let task = tokio::spawn(drain(upload_read));
    Box::new(XhttpSessionStream {
        read,
        write,
        task,
        _guard: None,
    })
}

async fn drain(mut reader: ReadHalf<BoxStream>) {
    let mut buffer = [0_u8; 1024];
    while let Ok(read) = reader.read(&mut buffer).await {
        if read == 0 {
            break;
        }
    }
}

async fn keepalive(mut writer: WriteHalf<BoxStream>) {
    loop {
        let interval = keepalive_interval();
        tokio::time::sleep(Duration::from_secs(interval)).await;
        let Ok(padding) = padding() else {
            break;
        };
        if writer.write_all(padding.as_bytes()).await.is_err() {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
    }
}

fn keepalive_interval() -> u64 {
    let mut random = [0_u8; 1];
    if getrandom::fill(&mut random).is_err() {
        return 20;
    }
    20 + u64::from(random[0] % 61)
}

/// Removes a table entry when the paired stream ends.
trait SessionGuard: Send {}

struct XhttpSessionStream {
    read: ReadHalf<BoxStream>,
    write: WriteHalf<BoxStream>,
    task: JoinHandle<()>,
    _guard: Option<Box<dyn SessionGuard>>,
}

pub(crate) fn packet_client(
    download: BoxStream, write: tokio::io::DuplexStream, task: JoinHandle<()>,
) -> BoxStream {
    let (read, _) = tokio::io::split(download);
    Box::new(XhttpPacketClientStream {
        read,
        write,
        task: Some(task),
    })
}

struct XhttpPacketClientStream {
    read: ReadHalf<BoxStream>,
    write: tokio::io::DuplexStream,
    task: Option<JoinHandle<()>>,
}

impl Drop for XhttpPacketClientStream {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl AsyncRead for XhttpPacketClientStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpPacketClientStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        match Pin::new(&mut me.write).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        let Some(task) = me.task.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(task).poll(cx) {
            Poll::Ready(_) => {
                me.task = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
impl Drop for XhttpSessionStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for XhttpSessionStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpSessionStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

/// Reorder state shared by the explicit and automatic packet tables.
struct PacketState {
    expected: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
    paired: bool,
    data: Option<mpsc::Sender<Vec<u8>>>,
}

impl PacketState {
    fn new() -> Self {
        Self {
            expected: 0,
            pending: BTreeMap::new(),
            buffered_bytes: 0,
            paired: false,
            data: None,
        }
    }

    fn insert(&mut self, sequence: u64, data: Vec<u8>) -> Result<(), XhttpError> {
        if data.len() > MAX_POST_BYTES {
            return Err(XhttpError::InvalidRequest);
        }
        if sequence < self.expected || self.pending.contains_key(&sequence) {
            return Err(XhttpError::DuplicateSession);
        }
        if sequence > self.expected {
            self.buffer(sequence, data)?;
            return Ok(());
        }
        if let Some(tx) = self.data.as_ref() {
            tx.try_send(data)
                .map_err(|_| XhttpError::SessionTableFull)?;
            self.expected += 1;
            while let Some(data) = self.pending.remove(&self.expected) {
                tx.try_send(data)
                    .map_err(|_| XhttpError::SessionTableFull)?;
                self.expected += 1;
            }
        } else {
            self.buffer(sequence, data)?;
        }
        Ok(())
    }

    fn buffer(&mut self, sequence: u64, data: Vec<u8>) -> Result<(), XhttpError> {
        if self.pending.len() >= MAX_BUFFERED_POSTS
            || self.buffered_bytes + data.len() > MAX_BUFFERED_BYTES
        {
            return Err(XhttpError::SessionTableFull);
        }
        self.buffered_bytes += data.len();
        self.pending.insert(sequence, data);
        Ok(())
    }

    fn pair(&mut self) -> (Vec<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        debug_assert!(!self.paired, "packet session paired twice");
        self.paired = true;
        // The server writes accepted POST bodies into this channel. Size it
        // by the per-session byte bound, not by a tiny constant: a burst that
        // outpaces the download writer must not close the session.
        let (tx, rx) = mpsc::channel(MAX_BUFFERED_BYTES / MAX_POST_BYTES);
        self.data = Some(tx);
        let mut initial = Vec::new();
        while let Some(data) = self.pending.remove(&self.expected) {
            initial.push(data);
            self.expected += 1;
        }
        self.buffered_bytes = 0;
        (initial, rx)
    }
}

/// A bounded table of packet-up sessions.
pub struct XhttpPacketTable {
    pub(super) sessions: Arc<Mutex<HashMap<String, PacketPending>>>,
}

pub(super) struct PacketPending {
    created: Instant,
    state: PacketState,
}

struct PacketSessionGuard {
    sessions: Arc<Mutex<HashMap<String, PacketPending>>>,
    session: String,
}

impl SessionGuard for PacketSessionGuard {}

impl Drop for PacketSessionGuard {
    fn drop(&mut self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.remove(&self.session);
    }
}

impl std::fmt::Debug for XhttpPacketTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpPacketTable").finish_non_exhaustive()
    }
}

impl Default for XhttpPacketTable {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpPacketTable {
    /// Builds an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Inserts a download half and returns the paired stream when possible.
    pub(crate) fn insert_download(
        &self, session: &str, download: BoxStream,
    ) -> Result<Option<BoxStream>, XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !sessions.contains_key(session) {
            if sessions.len() >= MAX_SESSIONS {
                return Err(XhttpError::SessionTableFull);
            }
            sessions.insert(
                session.to_owned(),
                PacketPending {
                    created: Instant::now(),
                    state: PacketState::new(),
                },
            );
        }
        let pending = sessions.get_mut(session).expect("session exists");
        if pending.state.paired {
            return Err(XhttpError::DuplicateSession);
        }
        let (initial, rx) = pending.state.pair();
        let guard = Box::new(PacketSessionGuard {
            sessions: Arc::clone(&self.sessions),
            session: session.to_owned(),
        });
        Ok(Some(packet_stream(download, initial, rx, Some(guard))))
    }

    /// Inserts one bounded upload POST.
    pub(crate) fn insert_upload(
        &self, session: &str, sequence: u64, data: Vec<u8>,
    ) -> Result<(), XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        if data.len() > MAX_POST_BYTES {
            return Err(XhttpError::InvalidRequest);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !sessions.contains_key(session) {
            if sessions.len() >= MAX_SESSIONS {
                return Err(XhttpError::SessionTableFull);
            }
            sessions.insert(
                session.to_owned(),
                PacketPending {
                    created: Instant::now(),
                    state: PacketState::new(),
                },
            );
        }
        let pending = sessions.get_mut(session).expect("session exists");
        pending.state.insert(sequence, data)
    }

    /// Removes sessions that have waited longer than [`SESSION_TTL`].
    pub(crate) fn expire(&self) {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, pending| {
            pending.state.paired || now.duration_since(pending.created) < SESSION_TTL
        });
    }
}

/// A bounded table of `auto` sessions.
///
/// A session ID has one upload kind, claimed by the first upload. A download
/// half may arrive first and is parked until the kind is known.
pub struct XhttpAutoTable {
    pub(super) sessions: Arc<Mutex<HashMap<String, AutoPending>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AutoKind {
    StreamUp,
    PacketUp,
}

pub(super) struct AutoPending {
    pub(super) created: Instant,
    token: Arc<()>,
    kind: Option<AutoKind>,
    download: Option<BoxStream>,
    stream: Option<BoxStream>,
    packet: Option<PacketState>,
}

struct AutoSessionGuard {
    sessions: Arc<Mutex<HashMap<String, AutoPending>>>,
    session: String,
    token: Arc<()>,
}

impl SessionGuard for AutoSessionGuard {}

impl Drop for AutoSessionGuard {
    fn drop(&mut self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = sessions.get(&self.session).map(|pending| &pending.token);
        if current.is_some_and(|token| Arc::ptr_eq(token, &self.token)) {
            sessions.remove(&self.session);
        }
    }
}

impl std::fmt::Debug for XhttpAutoTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpAutoTable").finish_non_exhaustive()
    }
}

impl Default for XhttpAutoTable {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpAutoTable {
    /// Builds an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Inserts a kind-neutral download half and returns the paired stream when
    /// an upload has already claimed the session.
    pub(crate) fn insert_download(
        &self, session: &str, download: BoxStream,
    ) -> Result<Option<BoxStream>, XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = auto_session(&mut sessions, session)?;
        match pending.kind {
            None => {
                if pending.download.is_some() {
                    return Err(XhttpError::DuplicateSession);
                }
                pending.download = Some(download);
                Ok(None)
            }
            Some(AutoKind::StreamUp) => {
                if pending.download.is_some() {
                    return Err(XhttpError::DuplicateSession);
                }
                pending.download = Some(download);
                if pending.stream.is_none() {
                    return Ok(None);
                }
                let pending = sessions.remove(session).expect("session exists");
                let upload = pending.stream.expect("upload half");
                let download = pending.download.expect("download half");
                Ok(Some(pair_server(upload, download)))
            }
            Some(AutoKind::PacketUp) => {
                let packet = pending.packet.as_mut().expect("packet state");
                if packet.paired {
                    return Err(XhttpError::DuplicateSession);
                }
                let (initial, rx) = packet.pair();
                let guard = Box::new(AutoSessionGuard {
                    sessions: Arc::clone(&self.sessions),
                    session: session.to_owned(),
                    token: Arc::clone(&pending.token),
                });
                Ok(Some(packet_stream(download, initial, rx, Some(guard))))
            }
        }
    }

    /// Inserts a stream-up upload and returns the paired stream when the
    /// download half is already present.
    pub(crate) fn insert_stream_up(
        &self, session: &str, upload: BoxStream,
    ) -> Result<Option<BoxStream>, XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = auto_session(&mut sessions, session)?;
        if pending.kind == Some(AutoKind::PacketUp) {
            sessions.remove(session);
            return Err(XhttpError::SessionKind);
        }
        if pending.stream.is_some() {
            return Err(XhttpError::DuplicateSession);
        }
        pending.kind = Some(AutoKind::StreamUp);
        pending.stream = Some(upload);
        if pending.download.is_none() {
            return Ok(None);
        }
        let pending = sessions.remove(session).expect("session exists");
        let upload = pending.stream.expect("upload half");
        let download = pending.download.expect("download half");
        Ok(Some(pair_server(upload, download)))
    }

    /// Inserts one packet-up POST and returns the paired stream when the
    /// download half is already present.
    pub(crate) fn insert_packet(
        &self, session: &str, sequence: u64, data: Vec<u8>,
    ) -> Result<Option<BoxStream>, XhttpError> {
        if !valid_session_id(session) {
            return Err(XhttpError::InvalidSession);
        }
        if data.len() > MAX_POST_BYTES {
            return Err(XhttpError::InvalidRequest);
        }
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = auto_session(&mut sessions, session)?;
        if pending.kind == Some(AutoKind::StreamUp) {
            sessions.remove(session);
            return Err(XhttpError::SessionKind);
        }
        pending.kind = Some(AutoKind::PacketUp);
        let packet = pending.packet.get_or_insert_with(PacketState::new);
        if let Err(error) = packet.insert(sequence, data) {
            sessions.remove(session);
            return Err(error);
        }
        if packet.paired || pending.download.is_none() {
            return Ok(None);
        }
        let (initial, rx) = packet.pair();
        let download = pending.download.take().expect("download half");
        let guard = Box::new(AutoSessionGuard {
            sessions: Arc::clone(&self.sessions),
            session: session.to_owned(),
            token: Arc::clone(&pending.token),
        });
        Ok(Some(packet_stream(download, initial, rx, Some(guard))))
    }

    /// Removes unpaired sessions that have waited longer than [`SESSION_TTL`].
    pub(crate) fn expire(&self) {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions.retain(|_, pending| {
            let paired = pending.kind == Some(AutoKind::PacketUp)
                && pending.packet.as_ref().is_some_and(|packet| packet.paired);
            paired || now.duration_since(pending.created) < SESSION_TTL
        });
    }
}

fn auto_session<'a>(
    sessions: &'a mut HashMap<String, AutoPending>, session: &str,
) -> Result<&'a mut AutoPending, XhttpError> {
    if !sessions.contains_key(session) {
        if sessions.len() >= MAX_SESSIONS {
            return Err(XhttpError::SessionTableFull);
        }
        sessions.insert(
            session.to_owned(),
            AutoPending {
                created: Instant::now(),
                token: Arc::new(()),
                kind: None,
                download: None,
                stream: None,
                packet: None,
            },
        );
    }
    Ok(sessions.get_mut(session).expect("session exists"))
}

fn packet_stream(
    download: BoxStream, initial: Vec<Vec<u8>>, mut data: mpsc::Receiver<Vec<u8>>,
    guard: Option<Box<dyn SessionGuard>>,
) -> BoxStream {
    let (read, mut writer) = tokio::io::duplex(PACKET_BUFFER);
    let (_download_read, write) = tokio::io::split(download);
    let (read, _) = tokio::io::split(Box::new(read) as BoxStream);
    let task = tokio::spawn(async move {
        for chunk in initial {
            if writer.write_all(&chunk).await.is_err() {
                return;
            }
        }
        while let Some(chunk) = data.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                return;
            }
        }
        let _ = writer.shutdown().await;
    });
    Box::new(XhttpSessionStream {
        read,
        write,
        task,
        _guard: guard,
    })
}
