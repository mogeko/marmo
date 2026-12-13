//! gRPC message framing over an HTTP/2 stream (ADR-0038).
//!
//! gRPC carries a bidirectional byte stream as a sequence of length-prefixed
//! messages: one compression flag byte, a four-byte big-endian length, and the
//! message payload. The reference transport wraps each byte chunk in a
//! protobuf `Hunk { bytes data = 1; }`, so the payload is a one-byte field tag,
//! a varint length, and the bytes. This module only turns that sequence back
//! into a byte stream.
//!
//! A message is bounded by [`MAX_MESSAGE_SIZE`]. Reads stream a `data` field
//! into the caller's buffer and never allocate the whole message. Writes
//! produce at most one [`WRITE_CHUNK`] message per call and keep at most one
//! pending frame.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use http::{HeaderMap, HeaderValue};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::BoxStream;

/// Largest gRPC message accepted.
pub const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
/// Largest payload placed in one gRPC message.
pub const WRITE_CHUNK: usize = 16 * 1024;
/// Largest number of `MultiHunk` data entries accepted in one message.
pub const MAX_HUNKS_PER_MESSAGE: usize = 1024;
/// One compression flag byte and a four-byte big-endian length.
const HEADER_LEN: usize = 5;
/// Protobuf field 1 with the length-delimited wire type.
const HUNK_TAG: u8 = 0x0a;
/// A protobuf length varint is at most four bytes for a bounded message.
const MAX_VARINT_BYTES: usize = 4;

/// How gRPC messages are framed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HunkMode {
    /// One `Hunk` per gRPC message, used by `/{service}/Tun`.
    #[default]
    Gun,
    /// A `MultiHunk` with one or more data entries, used by
    /// `/{service}/TunMulti`.
    Multi,
}

/// gRPC request and response metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GrpcOptions {
    service: String,
    multi: bool,
}

impl GrpcOptions {
    /// Builds gun-mode options from an optional service name.
    ///
    /// The name is the path prefix used by the reference transport:
    /// `/{service}/Tun`. An empty name produces `/Tun`.
    pub fn new(service: impl Into<String>) -> Result<Self, GrpcError> {
        let service = service.into();
        validate_service_name(&service)?;
        Ok(Self {
            service,
            multi: false,
        })
    }

    /// Selects multi mode (`/{service}/TunMulti` and `MultiHunk`).
    #[must_use]
    pub fn with_multi(mut self, multi: bool) -> Self {
        self.multi = multi;
        self
    }

    /// Returns the configured service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns whether multi mode is selected.
    #[must_use]
    pub fn multi(&self) -> bool {
        self.multi
    }

    /// Returns the framing selected by [`Self::multi`].
    #[must_use]
    pub fn mode(&self) -> HunkMode {
        if self.multi {
            HunkMode::Multi
        } else {
            HunkMode::Gun
        }
    }

    /// Returns the gRPC method path for one framing mode.
    pub(crate) fn method_path_for(&self, mode: HunkMode) -> String {
        let method = match mode {
            HunkMode::Gun => "Tun",
            HunkMode::Multi => "TunMulti",
        };
        if self.service.is_empty() {
            format!("/{method}")
        } else {
            format!("/{}/{method}", self.service)
        }
    }

    /// Returns the gRPC method path for the configured mode.
    pub(crate) fn method_path(&self) -> String {
        self.method_path_for(self.mode())
    }
}

/// Whether a [`GrpcStream`] is the client or the server side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcRole {
    /// The HTTP/2 client side.
    Client,
    /// The HTTP/2 server side.
    Server,
}

/// Why gRPC framing failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GrpcError {
    /// The service name is not a bounded path prefix.
    #[error("invalid gRPC service name: {0}")]
    InvalidServiceName(&'static str),
    /// A peer sent a compressed message; compression is not supported.
    #[error("compressed gRPC messages are not supported")]
    Compressed,
    /// A declared message length exceeds [`MAX_MESSAGE_SIZE`].
    #[error("gRPC message length {0} exceeds the {1} byte limit")]
    MessageTooLarge(usize, usize),
    /// A `MultiHunk` has more data entries than the limit allows.
    #[error("gRPC message has {0} hunks, exceeding the {1} limit")]
    TooManyHunks(usize, usize),
    /// The stream ended in the middle of a message.
    #[error("truncated gRPC message")]
    Truncated,
    /// The peer's gRPC trailers carry a non-zero status.
    #[error("gRPC status {0}")]
    Status(u32),
    /// The gRPC status trailer is malformed.
    #[error("malformed gRPC status trailer")]
    StatusMalformed,
    /// The request or response does not follow the gRPC HTTP/2 contract.
    #[error("gRPC protocol error: {0}")]
    Protocol(String),
}

impl GrpcError {
    pub(crate) fn io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }
}

/// A byte stream carried as gRPC `Hunk` messages.
pub struct GrpcStream {
    inner: BoxStream,
    role: GrpcRole,
    mode: HunkMode,
    state: ReadState,
    header: [u8; HEADER_LEN],
    header_filled: usize,
    message_remaining: usize,
    data_remaining: usize,
    hunks: usize,
    length: usize,
    length_bytes: usize,
    read_done: bool,
    pending: Option<PendingWrite>,
    write_closed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadState {
    Header,
    Tag,
    Length,
    Data,
}

struct PendingWrite {
    frame: Vec<u8>,
    offset: usize,
    payload: usize,
}

impl GrpcStream {
    /// Wraps a raw HTTP/2 stream with the selected gRPC framing.
    pub(crate) fn new(inner: BoxStream, role: GrpcRole, mode: HunkMode) -> Self {
        Self {
            inner,
            role,
            mode,
            state: ReadState::Header,
            header: [0; HEADER_LEN],
            header_filled: 0,
            message_remaining: 0,
            data_remaining: 0,
            hunks: 0,
            length: 0,
            length_bytes: 0,
            read_done: false,
            pending: None,
            write_closed: false,
        }
    }

    /// Returns the client or server role.
    #[must_use]
    pub fn role(&self) -> GrpcRole {
        self.role
    }

    /// Returns the framing mode.
    #[must_use]
    pub fn mode(&self) -> HunkMode {
        self.mode
    }

    fn poll_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<Option<usize>>> {
        loop {
            let Some(pending) = self.pending.as_mut() else {
                return Poll::Ready(Ok(None));
            };
            if pending.offset == pending.frame.len() {
                let payload = pending.payload;
                self.pending = None;
                return Poll::Ready(Ok(Some(payload)));
            }
            match Pin::new(&mut self.inner).poll_write(cx, &pending.frame[pending.offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "gRPC frame write stalled",
                    )));
                }
                Poll::Ready(Ok(written)) => pending.offset += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn read_exact_one(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<u8>> {
        let mut byte = [0_u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().is_empty() {
                    Poll::Ready(Err(GrpcError::Truncated.io()))
                } else {
                    Poll::Ready(Ok(byte[0]))
                }
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.read_done {
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match me.state {
                ReadState::Data => {
                    if me.data_remaining == 0 {
                        if me.message_remaining != 0 {
                            if me.mode == HunkMode::Multi {
                                me.state = ReadState::Tag;
                                continue;
                            }
                            return Poll::Ready(Err(GrpcError::Protocol(
                                "trailing bytes after the hunk data field".into(),
                            )
                            .io()));
                        }
                        me.state = ReadState::Header;
                        me.header_filled = 0;
                        continue;
                    }
                    let limit = me
                        .data_remaining
                        .min(me.message_remaining)
                        .min(buf.remaining());
                    if limit == 0 {
                        return Poll::Ready(Err(GrpcError::Truncated.io()));
                    }
                    buf.initialize_unfilled_to(limit);
                    let (result, read) = {
                        let mut limited = buf.take(limit);
                        let result = Pin::new(&mut me.inner).poll_read(cx, &mut limited);
                        (result, limited.filled().len())
                    };
                    match result {
                        Poll::Ready(Ok(())) => {
                            if read == 0 {
                                return Poll::Ready(Err(GrpcError::Truncated.io()));
                            }
                            buf.advance(read);
                            me.data_remaining -= read;
                            me.message_remaining -= read;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                ReadState::Header => {
                    if me.header_filled < HEADER_LEN {
                        let start = me.header_filled;
                        let mut header = ReadBuf::new(&mut me.header[start..]);
                        match Pin::new(&mut me.inner).poll_read(cx, &mut header) {
                            Poll::Ready(Ok(())) => {
                                let read = header.filled().len();
                                if read == 0 {
                                    if start == 0 {
                                        me.read_done = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(GrpcError::Truncated.io()));
                                }
                                me.header_filled += read;
                                continue;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let compressed = me.header[0];
                    let length = u32::from_be_bytes([
                        me.header[1],
                        me.header[2],
                        me.header[3],
                        me.header[4],
                    ]) as usize;
                    me.header_filled = 0;
                    if compressed != 0 {
                        return Poll::Ready(Err(GrpcError::Compressed.io()));
                    }
                    if length > MAX_MESSAGE_SIZE {
                        return Poll::Ready(Err(GrpcError::MessageTooLarge(
                            length,
                            MAX_MESSAGE_SIZE,
                        )
                        .io()));
                    }
                    me.message_remaining = length;
                    me.hunks = 0;
                    me.state = if length == 0 {
                        ReadState::Header
                    } else {
                        ReadState::Tag
                    };
                    continue;
                }
                ReadState::Tag => {
                    if me.message_remaining == 0 {
                        return Poll::Ready(Err(
                            GrpcError::Protocol("empty hunk message".into()).io()
                        ));
                    }
                    let tag = match me.read_exact_one(cx) {
                        Poll::Ready(Ok(tag)) => tag,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    };
                    let limit = match me.mode {
                        HunkMode::Gun => 1,
                        HunkMode::Multi => MAX_HUNKS_PER_MESSAGE,
                    };
                    me.hunks += 1;
                    if me.hunks > limit {
                        return Poll::Ready(Err(GrpcError::TooManyHunks(me.hunks, limit).io()));
                    }
                    me.message_remaining -= 1;
                    if tag != HUNK_TAG {
                        return Poll::Ready(Err(GrpcError::Protocol(
                            "unsupported hunk field".into(),
                        )
                        .io()));
                    }
                    me.state = ReadState::Length;
                    me.length = 0;
                    me.length_bytes = 0;
                    continue;
                }
                ReadState::Length => {
                    if me.message_remaining == 0 {
                        return Poll::Ready(Err(GrpcError::Truncated.io()));
                    }
                    let byte = match me.read_exact_one(cx) {
                        Poll::Ready(Ok(byte)) => byte,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    };
                    me.message_remaining -= 1;
                    if me.length_bytes == MAX_VARINT_BYTES {
                        return Poll::Ready(Err(GrpcError::Protocol(
                            "hunk length varint is too long".into(),
                        )
                        .io()));
                    }
                    me.length |= usize::from(byte & 0x7f) << (7 * me.length_bytes);
                    me.length_bytes += 1;
                    if byte & 0x80 == 0 {
                        if me.length > me.message_remaining {
                            return Poll::Ready(Err(GrpcError::Protocol(
                                "hunk data exceeds the message".into(),
                            )
                            .io()));
                        }
                        me.data_remaining = me.length;
                        me.state = ReadState::Data;
                    }
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if me.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream is closed",
            )));
        }
        if me.pending.is_none() {
            let length = buf.len().min(WRITE_CHUNK);
            let header = 1 + varint_len(length);
            let message = HEADER_LEN + header + length;
            let mut frame = Vec::with_capacity(message);
            frame.push(0);
            frame.extend_from_slice(&((header + length) as u32).to_be_bytes());
            frame.push(HUNK_TAG);
            push_varint(&mut frame, length);
            frame.extend_from_slice(&buf[..length]);
            me.pending = Some(PendingWrite {
                frame,
                offset: 0,
                payload: length,
            });
        }
        match me.poll_pending(cx) {
            Poll::Ready(Ok(Some(payload))) => Poll::Ready(Ok(payload)),
            Poll::Ready(Ok(None)) => Poll::Ready(Ok(0)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_pending(cx) {
            Poll::Ready(Ok(_)) => Pin::new(&mut me.inner).poll_flush(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.write_closed {
            return Poll::Ready(Ok(()));
        }
        match me.poll_pending(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut me.inner).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                me.write_closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn varint_len(mut value: usize) -> usize {
    let mut length = 1;
    while value >= 0x80 {
        value >>= 7;
        length += 1;
    }
    length
}

fn push_varint(frame: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        frame.push((value as u8) | 0x80);
        value >>= 7;
    }
    frame.push(value as u8);
}

/// Validates the service name used in `/{service}/Tun`.
pub(crate) fn validate_service_name(service: &str) -> Result<(), GrpcError> {
    if service.is_empty() {
        return Ok(());
    }
    if service.len() > 255 {
        return Err(GrpcError::InvalidServiceName("longer than 255 bytes"));
    }
    let mut segments = 0;
    for segment in service.split('/') {
        segments += 1;
        if segments > 8 {
            return Err(GrpcError::InvalidServiceName("more than 8 segments"));
        }
        if segment.is_empty() {
            return Err(GrpcError::InvalidServiceName("empty segment"));
        }
        if segment.len() > 64 {
            return Err(GrpcError::InvalidServiceName(
                "segment longer than 64 bytes",
            ));
        }
        if segment == "." || segment == ".." {
            return Err(GrpcError::InvalidServiceName("relative segment"));
        }
        if !segment.bytes().all(is_unreserved) {
            return Err(GrpcError::InvalidServiceName(
                "character outside the unreserved set",
            ));
        }
    }
    Ok(())
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Whether a `content-type` value names a gRPC media type.
pub(crate) fn is_content_type(value: &str) -> bool {
    let value = value.split(';').next().unwrap_or("").trim();
    let bytes = value.as_bytes();
    const BASE: &[u8] = b"application/grpc";
    if bytes.len() < BASE.len() || !bytes[..BASE.len()].eq_ignore_ascii_case(BASE) {
        return false;
    }
    matches!(bytes.get(BASE.len()), None | Some(&b'+'))
}

/// Builds the trailers a server sends on a clean close.
pub(crate) fn server_trailers() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers
}

/// Validates response trailers received by a client.
pub(crate) fn validate_trailers(trailers: &HeaderMap) -> Result<(), GrpcError> {
    let Some(value) = trailers.get("grpc-status") else {
        return Ok(());
    };
    let text = value.to_str().map_err(|_| GrpcError::StatusMalformed)?;
    let status = text
        .parse::<u32>()
        .map_err(|_| GrpcError::StatusMalformed)?;
    if status > 16 {
        return Err(GrpcError::StatusMalformed);
    }
    if status == 0 {
        Ok(())
    } else {
        Err(GrpcError::Status(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn frame(payload: &[u8]) -> Vec<u8> {
        frame_entries(&[payload])
    }

    fn frame_entries(payloads: &[&[u8]]) -> Vec<u8> {
        let mut message = Vec::new();
        for payload in payloads {
            message.push(HUNK_TAG);
            push_varint(&mut message, payload.len());
            message.extend_from_slice(payload);
        }
        let mut frame = Vec::with_capacity(HEADER_LEN + message.len());
        frame.push(0);
        frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
        frame.extend_from_slice(&message);
        frame
    }

    #[tokio::test]
    async fn writes_one_grpc_message() {
        let (client, mut server) = duplex(1024);
        let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Gun);
        stream.write_all(b"hello").await.expect("write");
        stream.shutdown().await.expect("shutdown");

        let mut header = [0_u8; 5];
        server.read_exact(&mut header).await.expect("header");
        assert_eq!(header, [0, 0, 0, 0, 7]);
        let mut message = [0_u8; 7];
        server.read_exact(&mut message).await.expect("message");
        assert_eq!(message, [HUNK_TAG, 5, b'h', b'e', b'l', b'l', b'o']);
    }

    #[tokio::test]
    async fn reads_coalesced_messages() {
        let (mut client, server) = duplex(1024);
        let mut input = frame(b"one");
        input.extend_from_slice(&frame(b"two"));
        client.write_all(&input).await.expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 6];
        stream.read_exact(&mut payload).await.expect("read");
        assert_eq!(&payload, b"onetwo");
    }

    #[tokio::test]
    async fn reads_multi_hunk_entries() {
        let (mut client, server) = duplex(1024);
        let mut input = frame_entries(&[b"one", b"two"]);
        input.extend_from_slice(&frame_entries(&[b"three"]));
        client.write_all(&input).await.expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
        let mut payload = [0_u8; 11];
        stream.read_exact(&mut payload).await.expect("read");
        assert_eq!(&payload, b"onetwothree");
        assert_eq!(stream.mode(), HunkMode::Multi);
    }

    #[tokio::test]
    async fn skips_empty_multi_entries() {
        let (mut client, server) = duplex(1024);
        let mut input = frame_entries(&[b"", b"one", b""]);
        input.extend_from_slice(&frame_entries(&[]));
        input.extend_from_slice(&frame(b"two"));
        client.write_all(&input).await.expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
        let mut payload = [0_u8; 6];
        stream.read_exact(&mut payload).await.expect("read");
        assert_eq!(&payload, b"onetwo");
    }

    #[tokio::test]
    async fn rejects_too_many_multi_entries() {
        let (mut client, server) = duplex(64 * 1024);
        let entries = vec![&b""[..]; MAX_HUNKS_PER_MESSAGE + 1];
        client
            .write_all(&frame_entries(&entries))
            .await
            .expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
        let mut payload = [0_u8; 1];
        let error = stream.read(&mut payload).await.expect_err("too many");
        let inner = error.into_inner().expect("typed error");
        assert!(matches!(
            inner.downcast_ref::<GrpcError>(),
            Some(GrpcError::TooManyHunks(_, _))
        ));
    }

    #[tokio::test]
    async fn gun_rejects_multiple_entries() {
        let (mut client, server) = duplex(1024);
        client
            .write_all(&frame_entries(&[b"one", b"two"]))
            .await
            .expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = Vec::new();
        let error = stream
            .read_to_end(&mut payload)
            .await
            .expect_err("trailing");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn writes_multi_hunk_as_one_entry() {
        let (client, mut server) = duplex(1024);
        let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Multi);
        stream.write_all(b"hello").await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut header = [0_u8; 5];
        server.read_exact(&mut header).await.expect("header");
        assert_eq!(header, [0, 0, 0, 0, 7]);
        let mut message = [0_u8; 7];
        server.read_exact(&mut message).await.expect("message");
        assert_eq!(message, [HUNK_TAG, 5, b'h', b'e', b'l', b'l', b'o']);
    }

    #[tokio::test]
    async fn reads_split_headers_and_payloads() {
        let (mut client, server) = duplex(1024);
        let input = frame(b"split");
        let task = tokio::spawn(async move {
            for byte in input {
                client.write_all(&[byte]).await.expect("write");
                tokio::task::yield_now().await;
            }
        });
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Client, HunkMode::Gun);
        let mut payload = [0_u8; 5];
        stream.read_exact(&mut payload).await.expect("read");
        assert_eq!(&payload, b"split");
        task.await.expect("writer");
    }

    #[tokio::test]
    async fn skips_zero_length_messages() {
        let (mut client, server) = duplex(1024);
        let mut input = frame(b"");
        input.extend_from_slice(&frame(b"next"));
        client.write_all(&input).await.expect("write");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 4];
        stream.read_exact(&mut payload).await.expect("read");
        assert_eq!(&payload, b"next");
    }

    #[tokio::test]
    async fn rejects_an_oversized_message() {
        let (mut client, server) = duplex(1024);
        let length = (MAX_MESSAGE_SIZE + 1) as u32;
        let bytes = length.to_be_bytes();
        client
            .write_all(&[0, bytes[0], bytes[1], bytes[2], bytes[3]])
            .await
            .expect("header");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 1];
        let error = stream.read(&mut payload).await.expect_err("oversized");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_a_compressed_message() {
        let (mut client, server) = duplex(1024);
        client.write_all(&[1, 0, 0, 0, 0]).await.expect("header");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 1];
        let error = stream.read(&mut payload).await.expect_err("compressed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_a_truncated_message() {
        let (mut client, server) = duplex(1024);
        client
            .write_all(&[0, 0, 0, 0, 5, HUNK_TAG, 3, b'h', b'i'])
            .await
            .expect("partial");
        drop(client);
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 4];
        let error = stream
            .read_exact(&mut payload)
            .await
            .expect_err("truncated");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_an_unknown_hunk_field() {
        let (mut client, server) = duplex(1024);
        client
            .write_all(&[0, 0, 0, 0, 2, 0x08, 0x00])
            .await
            .expect("field");
        let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
        let mut payload = [0_u8; 1];
        let error = stream.read(&mut payload).await.expect_err("field");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    proptest! {
        #[test]
        fn round_trips_arbitrary_payloads(
            payload in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=64 * 1024)
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (client, server) = duplex(64 * 1024);
                let expected = payload.clone();
                let task = tokio::spawn(async move {
                    let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Gun);
                    stream.write_all(&payload).await.expect("write");
                    stream.shutdown().await.expect("shutdown");
                });
                let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
                let mut output = Vec::new();
                stream.read_to_end(&mut output).await.expect("read");
                assert_eq!(output, expected);
                task.await.expect("writer");
            });
        }

        #[test]
        fn round_trips_arbitrary_payloads_in_multi_mode(
            payload in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=64 * 1024)
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (client, server) = duplex(64 * 1024);
                let expected = payload.clone();
                let task = tokio::spawn(async move {
                    let mut stream =
                        GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Multi);
                    stream.write_all(&payload).await.expect("write");
                    stream.shutdown().await.expect("shutdown");
                });
                let mut stream =
                    GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
                let mut output = Vec::new();
                stream.read_to_end(&mut output).await.expect("read");
                assert_eq!(output, expected);
                task.await.expect("writer");
            });
        }

        #[test]
        fn arbitrary_input_does_not_panic(
            data in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=8192)
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let (mut client, server) = duplex(8192 + 16);
                client.write_all(&data).await.expect("write");
                drop(client);
                let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
                let mut output = Vec::new();
                let _ = stream.read_to_end(&mut output).await;
            });
        }
    }

    #[test]
    fn validates_service_names() {
        assert!(GrpcOptions::new("").is_ok());
        assert!(GrpcOptions::new("mygrpc").is_ok());
        assert!(GrpcOptions::new("a/b").is_ok());
        assert!(GrpcOptions::new("/a").is_err());
        assert!(GrpcOptions::new("a/").is_err());
        assert!(GrpcOptions::new("a//b").is_err());
        assert!(GrpcOptions::new("..").is_err());
        assert!(GrpcOptions::new("a b").is_err());
        assert!(GrpcOptions::new("a%20b").is_err());
        assert!(GrpcOptions::new("a".repeat(65)).is_err());
    }

    #[test]
    fn selects_method_paths() {
        let gun = GrpcOptions::new("svc").expect("gun");
        assert_eq!(gun.mode(), HunkMode::Gun);
        assert_eq!(gun.method_path(), "/svc/Tun");

        let multi = GrpcOptions::new("svc").expect("multi").with_multi(true);
        assert!(multi.multi());
        assert_eq!(multi.mode(), HunkMode::Multi);
        assert_eq!(multi.method_path(), "/svc/TunMulti");
        assert_eq!(multi.method_path_for(HunkMode::Gun), "/svc/Tun");

        let empty = GrpcOptions::new("").expect("empty").with_multi(true);
        assert_eq!(empty.method_path(), "/TunMulti");
    }

    #[test]
    fn recognizes_grpc_content_types() {
        assert!(is_content_type("application/grpc"));
        assert!(is_content_type("Application/GRPC; charset=utf-8"));
        assert!(is_content_type("application/grpc+proto"));
        assert!(!is_content_type("application/grpcx"));
        assert!(!is_content_type("text/plain"));
    }

    #[test]
    fn validates_trailer_status() {
        let mut trailers = HeaderMap::new();
        assert!(validate_trailers(&trailers).is_ok());
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        assert!(validate_trailers(&trailers).is_ok());
        trailers.insert("grpc-status", HeaderValue::from_static("5"));
        assert!(matches!(
            validate_trailers(&trailers),
            Err(GrpcError::Status(5))
        ));
        trailers.insert("grpc-status", HeaderValue::from_static("17"));
        assert!(matches!(
            validate_trailers(&trailers),
            Err(GrpcError::StatusMalformed)
        ));
    }
}
