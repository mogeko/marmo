//! XHTTP options, modes, padding constants, and errors.

use std::io;
use std::time::Duration;

use crate::stream::BoxFuture;

use thiserror::Error;

use super::request::{canonical_sequence, invalid_component, valid_session_id};

/// Smallest padding value.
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
pub const MAX_SESSIONS: usize = 1024;
/// Maximum body of one packet-up POST.
pub const MAX_POST_BYTES: usize = 1_000_000;
/// Maximum buffered packet-up POSTs.
pub const MAX_BUFFERED_POSTS: usize = 30;
/// Maximum buffered packet-up bytes per session.
pub const MAX_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
/// Default standalone per-instance memory budget for tests and direct users.
pub(crate) const DEFAULT_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Lifetime of an unpaired session.
pub const SESSION_TTL: Duration = Duration::from_secs(30);
/// Buffer for one packet-up direction.
pub(super) const PACKET_BUFFER: usize = 16 * 1024;
/// Request padding query key.
pub const PADDING_KEY: &str = "x_padding";
/// Request content type used as the XHTTP disguise.
pub const CONTENT_TYPE: &str = "application/grpc";
/// Downstream response content type.
pub const RESPONSE_CONTENT_TYPE: &str = "text/event-stream";

/// One packet-up POST body and its session path.
#[derive(Clone, Copy, Debug)]
pub struct PacketPost<'a> {
    /// Session path without the sequence suffix.
    pub session_path: &'a str,
    /// Monotonic sequence number within the session.
    pub sequence: u64,
    /// Bounded POST body.
    pub data: &'a [u8],
}

/// Sends one packet-up POST on a selected physical connection.
///
/// The transport adapter owns the GET and the upload loop; the caller owns
/// physical-connection selection. A poster is called sequentially, one POST at
/// a time, with the session path and sequence produced by the adapter.
pub trait PacketPoster: Send + Sync {
    /// Sends one bounded POST body and waits for the response to finish.
    fn post<'a>(&'a self, post: PacketPost<'a>) -> BoxFuture<'a, io::Result<()>>;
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
