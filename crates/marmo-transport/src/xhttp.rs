//! XHTTP request metadata, session pairing, and header handling.
//!
//! `stream-one` carries one proxy stream in a POST request/response pair.
//! `stream-up` uses one upload POST and one download GET paired by a path
//! session identifier (ADR-0039, ADR-0041). This module owns path
//! normalization, padding, session IDs, the bounded session table, and the
//! fixed response headers; transport adapters own request lifecycles.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Uri};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{BoxFuture, BoxStream};

/// Smallest response padding generated.
pub const MIN_PADDING: usize = 100;
/// Largest response padding generated.
pub const MAX_PADDING: usize = 1000;
/// Largest request padding accepted from a peer.
pub const MAX_REQUEST_PADDING: usize = 2048;
/// Largest configured path and query.
pub const MAX_PATH: usize = 255;
/// Largest session identifier accepted.
pub const MAX_SESSION_ID: usize = 64;
/// Maximum unfinished sessions in one table.
pub const MAX_SESSIONS: usize = 128;
/// Maximum body of one packet-up POST.
pub const MAX_POST_BYTES: usize = 1_000_000;
/// Maximum buffered packet-up POSTs.
pub const MAX_BUFFERED_POSTS: usize = 30;
/// Maximum buffered packet-up bytes per session.
pub const MAX_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// Lifetime of an unpaired session.
pub const SESSION_TTL: Duration = Duration::from_secs(30);
/// Buffer for one packet-up direction.
const PACKET_BUFFER: usize = 16 * 1024;
/// Request padding query key.
pub const PADDING_KEY: &str = "x_padding";
/// Request content type used as the XHTTP disguise.
pub const CONTENT_TYPE: &str = "application/grpc";
/// Downstream response content type.
pub const RESPONSE_CONTENT_TYPE: &str = "text/event-stream";

/// Sends one packet-up POST on a selected physical connection.
///
/// The transport adapter owns the GET and the upload loop; the caller owns
/// physical-connection selection. A poster is called sequentially, one POST at
/// a time, with the session path and sequence produced by the adapter.
pub trait PacketPoster: Send + Sync {
    /// Sends one bounded POST body and waits for the response to finish.
    fn post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>>;
}

/// XHTTP stream shape.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum XhttpMode {
    /// One request carries both directions.
    #[default]
    StreamOne,
    /// One upload POST and one download GET, paired by session ID.
    StreamUp,
    /// Sequential upload POSTs and one download GET.
    PacketUp,
    /// Clients use `packet-up`; servers accept all three modes.
    Auto,
}

impl XhttpMode {
    /// The mode a client uses for this configuration.
    #[must_use]
    pub const fn client_mode(self) -> Self {
        match self {
            Self::Auto => Self::PacketUp,
            mode => mode,
        }
    }

    /// Whether a server in this mode accepts a stream-one request.
    #[must_use]
    pub const fn accepts_stream_one(self) -> bool {
        matches!(self, Self::StreamOne | Self::StreamUp | Self::Auto)
    }

    /// Whether a server in this mode accepts a stream-up upload.
    #[must_use]
    pub const fn accepts_stream_up(self) -> bool {
        matches!(self, Self::StreamUp | Self::Auto)
    }

    /// Whether a server in this mode accepts a packet-up upload.
    #[must_use]
    pub const fn accepts_packet_up(self) -> bool {
        matches!(self, Self::PacketUp | Self::Auto)
    }

    /// Whether a server in this mode accepts a session download.
    #[must_use]
    pub const fn accepts_download(self) -> bool {
        matches!(self, Self::StreamUp | Self::PacketUp | Self::Auto)
    }
}

/// Which half of a stream-up session a request carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpSessionRole {
    /// Upload POST body.
    Upload,
    /// Download GET response body.
    Download,
}

/// XHTTP path metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XhttpOptions {
    path: String,
    query: Option<String>,
    mode: XhttpMode,
}

impl XhttpOptions {
    /// Builds stream-one options from a configured path.
    ///
    /// The path is normalized to end with `/`. A query is preserved on the
    /// client and ignored when matching on the server.
    pub fn new(path: impl Into<String>) -> Result<Self, XhttpError> {
        Self::with_mode(path, XhttpMode::StreamOne)
    }

    /// Builds options with an explicit stream mode.
    pub fn with_mode(path: impl Into<String>, mode: XhttpMode) -> Result<Self, XhttpError> {
        let raw = path.into();
        if raw.is_empty() {
            return Err(XhttpError::InvalidPath("must not be empty"));
        }
        if raw.len() > MAX_PATH {
            return Err(XhttpError::InvalidPath("must not exceed 255 bytes"));
        }
        let (path, query) = match raw.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (raw.as_str(), None),
        };
        if !path.starts_with('/') {
            return Err(XhttpError::InvalidPath("must start with '/'"));
        }
        if invalid_component(path) {
            return Err(XhttpError::InvalidPath(
                "must not contain control characters or '#'",
            ));
        }
        if let Some(query) = query
            && invalid_component(query)
        {
            return Err(XhttpError::InvalidPath(
                "query must not contain control characters or '#'",
            ));
        }
        let mut normalized = path.to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        Ok(Self {
            path: normalized,
            query: query.map(str::to_owned),
            mode,
        })
    }

    /// Returns the normalized request path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the configured query, if any.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// Returns the configured stream mode.
    #[must_use]
    pub fn mode(&self) -> XhttpMode {
        self.mode
    }

    /// Returns the mode a client actually uses.
    ///
    /// [`XhttpMode::Auto`] resolves to [`XhttpMode::PacketUp`], matching Xray
    /// when REALITY and `downloadSettings` are absent (ADR-0054).
    #[must_use]
    pub fn client_mode(&self) -> XhttpMode {
        self.mode.client_mode()
    }

    /// Whether a request path matches the configured base path.
    ///
    /// The server accepts the normalized path and the same path without its
    /// trailing slash.
    #[must_use]
    pub fn matches_path(&self, path: &str) -> bool {
        if path == self.path {
            return true;
        }
        let without_slash = self.path.strip_suffix('/').unwrap_or(&self.path);
        !without_slash.is_empty() && path == without_slash
    }

    /// Returns the session ID when `path` is exactly `base + session`.
    #[must_use]
    pub fn session_id<'a>(&self, path: &'a str) -> Option<&'a str> {
        let session = path.strip_prefix(&self.path)?;
        if session.is_empty() || session.contains('/') || !valid_session_id(session) {
            return None;
        }
        Some(session)
    }

    /// Returns a path for one session ID.
    pub(crate) fn session_path(&self, session: &str) -> String {
        format!("{}{session}", self.path)
    }

    /// Parses `/base/{session}/{sequence}` into its parts.
    #[must_use]
    pub fn packet_parts<'a>(&self, path: &'a str) -> Option<(&'a str, u64)> {
        let rest = path.strip_prefix(&self.path)?;
        let (session, sequence) = rest.split_once('/')?;
        if session.contains('/') || !valid_session_id(session) {
            return None;
        }
        let sequence = canonical_sequence(sequence)?;
        Some((session, sequence))
    }

    pub(crate) fn path_and_query(&self) -> String {
        self.path_and_query_for(&self.path)
    }

    pub(crate) fn path_and_query_for(&self, path: &str) -> String {
        match self.query.as_deref() {
            Some(query) if !query.is_empty() => format!("{path}?{query}"),
            _ => path.to_owned(),
        }
    }

    pub(crate) fn request_uri(&self, scheme: &str, authority: &str) -> String {
        format!("{scheme}://{authority}{}", self.path_and_query())
    }

    pub(crate) fn request_uri_for(&self, scheme: &str, authority: &str, path: &str) -> String {
        format!("{scheme}://{authority}{}", self.path_and_query_for(path))
    }

    pub(crate) fn referer_uri(&self, scheme: &str, authority: &str, padding: &str) -> String {
        format!(
            "{scheme}://{authority}{}?{PADDING_KEY}={padding}",
            self.path
        )
    }
}

/// Why XHTTP metadata or header handling failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XhttpError {
    /// The configured path is invalid.
    #[error("invalid XHTTP path: {0}")]
    InvalidPath(&'static str),
    /// A request has no `x_padding` value.
    #[error("missing XHTTP padding")]
    MissingPadding,
    /// A request padding value is empty or too long.
    #[error("invalid XHTTP padding")]
    InvalidPadding,
    /// A response header value could not be built.
    #[error("invalid XHTTP header value")]
    Header,
    /// The random source is unavailable.
    #[error("random source unavailable")]
    Random,
    /// A stream-up request has no valid session ID.
    #[error("invalid XHTTP session ID")]
    InvalidSession,
    /// A stream-up request has the wrong method or content type.
    #[error("invalid XHTTP stream-up request")]
    InvalidRequest,
    /// A session already has this half.
    #[error("duplicate XHTTP session")]
    DuplicateSession,
    /// A session ID was claimed by a different upload kind.
    #[error("XHTTP session kind conflict")]
    SessionKind,
    /// The bounded session table is full.
    #[error("XHTTP session table is full")]
    SessionTableFull,
}

pub(crate) fn is_content_type(value: &str) -> bool {
    let value = value.split(';').next().unwrap_or("").trim();
    value.len() >= CONTENT_TYPE.len()
        && value.as_bytes()[..CONTENT_TYPE.len()].eq_ignore_ascii_case(CONTENT_TYPE.as_bytes())
}

pub(crate) fn validate_request<B>(request: &Request<B>, options: &XhttpOptions) -> bool {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_content_type);
    *request.method() == Method::POST
        && options.matches_path(request.uri().path())
        && content_type
        && validate_request_padding(request.headers(), request.uri()).is_ok()
}

/// Validates a stream-up request and returns its session ID and role.
pub(crate) fn validate_stream_up_request<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<(String, XhttpSessionRole), XhttpError> {
    let session = options
        .session_id(request.uri().path())
        .ok_or(XhttpError::InvalidSession)?;
    validate_request_padding(request.headers(), request.uri())?;
    let role = match *request.method() {
        Method::POST => {
            let content_type = request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(is_content_type);
            if !content_type {
                return Err(XhttpError::InvalidRequest);
            }
            XhttpSessionRole::Upload
        }
        Method::GET => XhttpSessionRole::Download,
        _ => return Err(XhttpError::InvalidRequest),
    };
    Ok((session.to_owned(), role))
}

/// Validates a packet-up upload POST and returns its session and sequence.
pub(crate) fn validate_packet_upload<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<(String, u64), XhttpError> {
    if *request.method() != Method::POST {
        return Err(XhttpError::InvalidRequest);
    }
    let (session, sequence) = options
        .packet_parts(request.uri().path())
        .ok_or(XhttpError::InvalidSession)?;
    validate_request_padding(request.headers(), request.uri())?;
    Ok((session.to_owned(), sequence))
}

/// The request shape of one XHTTP server request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum XhttpRequestKind {
    /// One request carries both directions.
    StreamOne,
    /// The upload half of a stream-up session.
    StreamUpUpload { session: String },
    /// One packet-up POST with its sequence number.
    PacketUpload { session: String, sequence: u64 },
    /// The download half shared by stream-up and packet-up.
    Download { session: String },
}

/// Classifies one XHTTP request by path shape and method.
pub(crate) fn classify_request<B>(
    request: &Request<B>, options: &XhttpOptions,
) -> Result<XhttpRequestKind, XhttpError> {
    let path = request.uri().path();
    if options.packet_parts(path).is_some() {
        let (session, sequence) = validate_packet_upload(request, options)?;
        return Ok(XhttpRequestKind::PacketUpload { session, sequence });
    }
    if options.session_id(path).is_some() {
        let (session, role) = validate_stream_up_request(request, options)?;
        return Ok(match role {
            XhttpSessionRole::Upload => XhttpRequestKind::StreamUpUpload { session },
            XhttpSessionRole::Download => XhttpRequestKind::Download { session },
        });
    }
    if options.matches_path(path) && validate_request(request, options) {
        return Ok(XhttpRequestKind::StreamOne);
    }
    Err(XhttpError::InvalidRequest)
}

fn canonical_sequence(sequence: &str) -> Option<u64> {
    if sequence.is_empty()
        || sequence.len() > 20
        || (sequence.len() > 1 && sequence.starts_with('0'))
        || !sequence.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    sequence.parse().ok()
}

pub(crate) fn generate_session_id() -> Result<String, XhttpError> {
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| XhttpError::Random)?;
    let mut out = String::with_capacity(32);
    for byte in random {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

pub(crate) fn valid_session_id(session: &str) -> bool {
    !session.is_empty()
        && session.len() <= MAX_SESSION_ID
        && session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

pub(crate) fn padding() -> Result<String, XhttpError> {
    let mut random = [0_u8; 4];
    getrandom::fill(&mut random).map_err(|_| XhttpError::Random)?;
    let span = (MAX_PADDING - MIN_PADDING + 1) as u32;
    let length = MIN_PADDING + (u32::from_le_bytes(random) % span) as usize;
    Ok("X".repeat(length))
}

pub(crate) fn validate_request_padding(headers: &HeaderMap, uri: &Uri) -> Result<(), XhttpError> {
    if let Some(referer) = headers.get(header::REFERER) {
        let referer = referer.to_str().map_err(|_| XhttpError::InvalidPadding)?;
        if let Ok(referer) = referer.parse::<Uri>()
            && let Some(value) = query_value(referer.query(), PADDING_KEY)
        {
            return validate_padding(value);
        }
    }
    if let Some(value) = query_value(uri.query(), PADDING_KEY) {
        return validate_padding(value);
    }
    Err(XhttpError::MissingPadding)
}

pub(crate) fn response_headers(padding: &str) -> Result<HeaderMap, XhttpError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(RESPONSE_CONTENT_TYPE),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST"),
    );
    headers.insert(
        "x-padding",
        HeaderValue::from_str(padding).map_err(|_| XhttpError::Header)?,
    );
    Ok(headers)
}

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
    Box::new(XhttpPacketClientStream { read, write, task })
}

struct XhttpPacketClientStream {
    read: ReadHalf<BoxStream>,
    write: tokio::io::DuplexStream,
    task: JoinHandle<()>,
}

impl Drop for XhttpPacketClientStream {
    fn drop(&mut self) {
        self.task.abort();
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
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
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
    sessions: Arc<Mutex<HashMap<String, PacketPending>>>,
}

struct PacketPending {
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
    sessions: Arc<Mutex<HashMap<String, AutoPending>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AutoKind {
    StreamUp,
    PacketUp,
}

struct AutoPending {
    created: Instant,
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

fn validate_padding(value: &str) -> Result<(), XhttpError> {
    if value.is_empty() || value.len() > MAX_REQUEST_PADDING {
        return Err(XhttpError::InvalidPadding);
    }
    Ok(())
}

fn query_value<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn invalid_component(value: &str) -> bool {
    !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'#')
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderName;

    #[test]
    fn normalizes_paths_and_keeps_the_query() {
        let options = XhttpOptions::new("/xhttp?token=1").expect("options");
        assert_eq!(options.path(), "/xhttp/");
        assert_eq!(options.query(), Some("token=1"));
        assert_eq!(options.path_and_query(), "/xhttp/?token=1");
        assert_eq!(
            options.request_uri("https", "cdn.example.com"),
            "https://cdn.example.com/xhttp/?token=1"
        );
        assert_eq!(
            options.referer_uri("https", "cdn.example.com", "XXX"),
            "https://cdn.example.com/xhttp/?x_padding=XXX"
        );
    }

    #[test]
    fn matches_with_and_without_the_trailing_slash() {
        let options = XhttpOptions::new("/xhttp").expect("options");
        assert!(options.matches_path("/xhttp/"));
        assert!(options.matches_path("/xhttp"));
        assert!(!options.matches_path("/xhttp/other"));
        let root = XhttpOptions::new("/").expect("root");
        assert!(root.matches_path("/"));
        assert!(!root.matches_path(""));
    }

    #[test]
    fn rejects_invalid_paths() {
        for path in ["", "xhttp", "/x#y", "/x y", "/x\u{7f}"] {
            assert!(XhttpOptions::new(path).is_err(), "{path:?}");
        }
        assert!(XhttpOptions::new(format!("/{}", "x".repeat(MAX_PATH))).is_err());
    }

    #[test]
    fn accepts_grpc_content_types() {
        assert!(is_content_type("application/grpc"));
        assert!(is_content_type("Application/GRPC+proto"));
        assert!(is_content_type("application/grpc; charset=utf-8"));
        assert!(!is_content_type("text/plain"));
    }

    #[test]
    fn stream_up_session_paths_are_bounded() {
        let options = XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("options");
        assert_eq!(options.session_path("abc"), "/xhttp/abc");
        assert_eq!(options.session_id("/xhttp/abc"), Some("abc"));
        assert_eq!(options.session_id("/xhttp/a/b"), None);
        assert_eq!(options.session_id("/xhttp/"), None);
        let long = "x".repeat(MAX_SESSION_ID + 1);
        assert_eq!(options.session_id(&format!("/xhttp/{long}")), None);
    }

    #[tokio::test]
    async fn session_table_pairs_and_rejects_duplicates() {
        let table = XhttpSessionTable::new();
        let (first, _) = tokio::io::duplex(64);
        assert!(matches!(
            table.insert("abc", XhttpSessionRole::Upload, Box::new(first)),
            Ok(None)
        ));
        let (duplicate, _) = tokio::io::duplex(64);
        assert!(matches!(
            table.insert("abc", XhttpSessionRole::Upload, Box::new(duplicate)),
            Err(XhttpError::DuplicateSession)
        ));
        let (download, _) = tokio::io::duplex(64);
        assert!(matches!(
            table.insert("abc", XhttpSessionRole::Download, Box::new(download)),
            Ok(Some(_))
        ));
        assert!(matches!(
            table.insert("invalid/id", XhttpSessionRole::Upload, {
                let (stream, _) = tokio::io::duplex(64);
                Box::new(stream)
            }),
            Err(XhttpError::InvalidSession)
        ));
    }

    #[tokio::test]
    async fn packet_table_bounds_sequences_and_bytes() {
        let options = XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("options");
        assert_eq!(
            options.packet_parts("/xhttp/session/0"),
            Some(("session", 0))
        );
        assert_eq!(options.packet_parts("/xhttp/session/01"), None);
        assert_eq!(
            options.packet_parts("/xhttp/session/18446744073709551616"),
            None
        );

        let table = XhttpPacketTable::new();
        assert!(table.insert_upload("session", 1, vec![1]).is_ok());
        assert!(table.insert_upload("session", 0, vec![0]).is_ok());
        assert!(matches!(
            table.insert_upload("session", 0, vec![0]),
            Err(XhttpError::DuplicateSession)
        ));
        assert!(matches!(
            table.insert_upload("session", 2, vec![0; MAX_POST_BYTES + 1]),
            Err(XhttpError::InvalidRequest)
        ));
    }

    fn xhttp_request(method: Method, path: &str, content_type: bool) -> Request<()> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::REFERER, "https://example.com/xhttp/?x_padding=XXX");
        if content_type {
            builder = builder.header(header::CONTENT_TYPE, CONTENT_TYPE);
        }
        builder.body(()).expect("request")
    }

    fn duplex_stream() -> (BoxStream, tokio::io::DuplexStream) {
        let (stream, peer) = tokio::io::duplex(128);
        (Box::new(stream), peer)
    }

    #[test]
    fn auto_client_mode_resolves_to_packet_up() {
        for (mode, expected) in [
            (XhttpMode::Auto, XhttpMode::PacketUp),
            (XhttpMode::StreamOne, XhttpMode::StreamOne),
            (XhttpMode::StreamUp, XhttpMode::StreamUp),
            (XhttpMode::PacketUp, XhttpMode::PacketUp),
        ] {
            let options = XhttpOptions::with_mode("/xhttp", mode).expect("options");
            assert_eq!(options.client_mode(), expected);
        }
    }

    #[test]
    fn auto_mode_accepts_every_server_mode() {
        assert!(XhttpMode::Auto.accepts_stream_one());
        assert!(XhttpMode::Auto.accepts_stream_up());
        assert!(XhttpMode::Auto.accepts_packet_up());
        assert!(XhttpMode::Auto.accepts_download());
        assert!(XhttpMode::StreamUp.accepts_stream_one());
        assert!(!XhttpMode::StreamUp.accepts_packet_up());
        assert!(XhttpMode::PacketUp.accepts_packet_up());
        assert!(!XhttpMode::PacketUp.accepts_stream_one());
    }

    #[test]
    fn classifies_xhttp_request_shapes() {
        let options = XhttpOptions::with_mode("/xhttp", XhttpMode::Auto).expect("options");
        let stream_one = xhttp_request(Method::POST, "/xhttp/", true);
        assert_eq!(
            classify_request(&stream_one, &options).expect("kind"),
            XhttpRequestKind::StreamOne
        );
        let upload = xhttp_request(Method::POST, "/xhttp/session", true);
        assert_eq!(
            classify_request(&upload, &options).expect("kind"),
            XhttpRequestKind::StreamUpUpload {
                session: "session".into()
            }
        );
        let packet = xhttp_request(Method::POST, "/xhttp/session/1", false);
        assert_eq!(
            classify_request(&packet, &options).expect("kind"),
            XhttpRequestKind::PacketUpload {
                session: "session".into(),
                sequence: 1
            }
        );
        let download = xhttp_request(Method::GET, "/xhttp/session", false);
        assert_eq!(
            classify_request(&download, &options).expect("kind"),
            XhttpRequestKind::Download {
                session: "session".into()
            }
        );
        assert!(classify_request(&xhttp_request(Method::GET, "/xhttp/", false), &options).is_err());
        assert!(
            classify_request(
                &xhttp_request(Method::POST, "/xhttp/session/01", false),
                &options
            )
            .is_err()
        );
        assert!(
            classify_request(
                &xhttp_request(Method::POST, "/xhttp/session", false),
                &options
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn auto_table_pairs_stream_up_in_either_order() {
        let table = XhttpAutoTable::new();
        let (download, mut download_peer) = duplex_stream();
        assert!(
            table
                .insert_download("first", download)
                .expect("insert")
                .is_none()
        );
        let (upload, mut upload_peer) = duplex_stream();
        let mut paired = table
            .insert_stream_up("first", upload)
            .expect("insert")
            .expect("paired");
        upload_peer.write_all(b"up").await.expect("write");
        let mut buffer = [0_u8; 2];
        paired.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"up");
        paired.write_all(b"down").await.expect("write");
        let mut buffer = [0_u8; 4];
        download_peer.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"down");

        let (upload, mut upload_peer) = duplex_stream();
        assert!(
            table
                .insert_stream_up("second", upload)
                .expect("insert")
                .is_none()
        );
        let (download, mut download_peer) = duplex_stream();
        let mut paired = table
            .insert_download("second", download)
            .expect("insert")
            .expect("paired");
        upload_peer.write_all(b"up").await.expect("write");
        let mut buffer = [0_u8; 2];
        paired.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"up");
        paired.write_all(b"down").await.expect("write");
        let mut buffer = [0_u8; 4];
        download_peer.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"down");
    }

    #[tokio::test]
    async fn auto_table_orders_packet_uploads() {
        let table = XhttpAutoTable::new();
        let (download, _download_peer) = duplex_stream();
        assert!(
            table
                .insert_download("packet", download)
                .expect("insert")
                .is_none()
        );
        let mut paired = table
            .insert_packet("packet", 1, vec![1])
            .expect("insert")
            .expect("paired");
        assert!(
            table
                .insert_packet("packet", 0, vec![0])
                .expect("insert")
                .is_none()
        );
        let mut buffer = [0_u8; 2];
        paired.read_exact(&mut buffer).await.expect("read");
        assert_eq!(buffer, [0, 1]);
        assert!(
            table
                .insert_packet("packet", 2, vec![2])
                .expect("insert")
                .is_none()
        );
        let mut byte = [0_u8; 1];
        paired.read_exact(&mut byte).await.expect("read");
        assert_eq!(byte, [2]);
        drop(paired);
        assert!(table.sessions.lock().expect("sessions").is_empty());

        assert!(
            table
                .insert_packet("upload-first", 1, vec![1])
                .expect("insert")
                .is_none()
        );
        assert!(
            table
                .insert_packet("upload-first", 0, vec![0])
                .expect("insert")
                .is_none()
        );
        let (download, _download_peer) = duplex_stream();
        let mut paired = table
            .insert_download("upload-first", download)
            .expect("insert")
            .expect("paired");
        let mut buffer = [0_u8; 2];
        paired.read_exact(&mut buffer).await.expect("read");
        assert_eq!(buffer, [0, 1]);
    }

    #[tokio::test]
    async fn auto_table_rejects_kind_conflict() {
        let table = XhttpAutoTable::new();
        assert!(
            table
                .insert_packet("conflict", 0, vec![0])
                .expect("insert")
                .is_none()
        );
        let (upload, _peer) = duplex_stream();
        assert!(matches!(
            table.insert_stream_up("conflict", upload),
            Err(XhttpError::SessionKind)
        ));
        assert!(table.sessions.lock().expect("sessions").is_empty());
        let (download, _peer) = duplex_stream();
        assert!(
            table
                .insert_download("conflict", download)
                .expect("insert")
                .is_none()
        );
    }

    #[tokio::test]
    async fn auto_table_bounds_sessions() {
        let table = XhttpAutoTable::new();
        for index in 0..MAX_SESSIONS {
            let (download, _peer) = duplex_stream();
            assert!(
                table
                    .insert_download(&format!("session-{index}"), download)
                    .expect("insert")
                    .is_none()
            );
        }
        let (download, _peer) = duplex_stream();
        assert!(matches!(
            table.insert_download("overflow", download),
            Err(XhttpError::SessionTableFull)
        ));
    }

    #[tokio::test]
    async fn auto_table_expires_unpaired_but_keeps_paired_packet_sessions() {
        let table = XhttpAutoTable::new();
        let (download, _peer) = duplex_stream();
        table.insert_download("unpaired", download).expect("insert");
        {
            let mut sessions = table.sessions.lock().expect("sessions");
            sessions.get_mut("unpaired").expect("session").created =
                Instant::now() - SESSION_TTL - Duration::from_secs(1);
        }
        table.expire();
        assert!(table.sessions.lock().expect("sessions").is_empty());

        let (download, _peer) = duplex_stream();
        table.insert_packet("paired", 0, vec![0]).expect("insert");
        let stream = table
            .insert_download("paired", download)
            .expect("insert")
            .expect("paired");
        {
            let mut sessions = table.sessions.lock().expect("sessions");
            sessions.get_mut("paired").expect("session").created =
                Instant::now() - SESSION_TTL - Duration::from_secs(1);
        }
        table.expire();
        assert_eq!(table.sessions.lock().expect("sessions").len(), 1);
        drop(stream);
        assert!(table.sessions.lock().expect("sessions").is_empty());
    }

    #[tokio::test]
    async fn packet_table_releases_paired_sessions() {
        let table = XhttpPacketTable::new();
        for index in 0..=MAX_SESSIONS {
            let session = format!("session-{index}");
            let (download, _peer) = tokio::io::duplex(64);
            let stream = table
                .insert_download(&session, Box::new(download))
                .expect("insert")
                .expect("paired");
            drop(stream);
        }
        let sessions = table.sessions.lock().expect("sessions");
        assert!(sessions.is_empty(), "paired sessions must be released");
    }

    #[test]
    fn padding_is_bounded_and_ascii() {
        for _ in 0..64 {
            let padding = padding().expect("padding");
            assert!((MIN_PADDING..=MAX_PADDING).contains(&padding.len()));
            assert!(padding.bytes().all(|byte| byte == b'X'));
        }
    }

    #[test]
    fn reads_padding_from_referer_then_query() {
        let uri = "/xhttp/?x_padding=query"
            .parse::<Uri>()
            .expect("request uri");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://example.com/xhttp/?x_padding=header"),
        );
        assert!(validate_request_padding(&headers, &uri).is_ok());

        headers.remove(header::REFERER);
        assert!(validate_request_padding(&headers, &uri).is_ok());

        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://example.com/"),
        );
        assert!(matches!(validate_request_padding(&headers, &uri), Ok(())));
    }

    #[test]
    fn rejects_missing_and_oversized_padding() {
        let uri = "/xhttp/".parse::<Uri>().expect("request uri");
        assert!(matches!(
            validate_request_padding(&HeaderMap::new(), &uri),
            Err(XhttpError::MissingPadding)
        ));

        let oversized = "X".repeat(MAX_REQUEST_PADDING + 1);
        let value = HeaderValue::from_str(&oversized).expect("header");
        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::from_static("x-test"), value);
        let referer = format!("https://example.com/xhttp/?x_padding={oversized}");
        headers.insert(
            header::REFERER,
            HeaderValue::from_str(&referer).expect("referer"),
        );
        assert!(matches!(
            validate_request_padding(&headers, &uri),
            Err(XhttpError::InvalidPadding)
        ));
    }

    #[test]
    fn response_headers_match_the_reference_shape() {
        let headers = response_headers("XXX").expect("headers");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).expect("content type"),
            RESPONSE_CONTENT_TYPE
        );
        assert_eq!(
            headers.get(header::CACHE_CONTROL).expect("cache"),
            "no-store"
        );
        assert_eq!(headers.get("x-padding").expect("padding"), "XXX");
    }
}
