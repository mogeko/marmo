//! gRPC message stream over HTTP/2.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::error::GrpcError;
use super::framing::{push_varint, varint_len};
use super::options::{
    GrpcRole, HEADER_LEN, HUNK_TAG, HunkMode, MAX_HUNKS_PER_MESSAGE, MAX_MESSAGE_SIZE,
    MAX_VARINT_BYTES, WRITE_CHUNK,
};
use crate::stream::BoxStream;

/// A gRPC message stream over an HTTP/2 byte stream.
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

enum ReadStep {
    Continue,
    Done,
}

impl GrpcStream {
    fn poll_data(
        &mut self, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<ReadStep>> {
        if self.data_remaining == 0 {
            if self.message_remaining != 0 {
                if self.mode == HunkMode::Multi {
                    self.state = ReadState::Tag;
                    return Poll::Ready(Ok(ReadStep::Continue));
                }
                return Poll::Ready(Err(GrpcError::Protocol(
                    "trailing bytes after the hunk data field".into(),
                )
                .io()));
            }
            self.state = ReadState::Header;
            self.header_filled = 0;
            return Poll::Ready(Ok(ReadStep::Continue));
        }
        let limit = self
            .data_remaining
            .min(self.message_remaining)
            .min(buf.remaining());
        if limit == 0 {
            return Poll::Ready(Err(GrpcError::Truncated.io()));
        }
        buf.initialize_unfilled_to(limit);
        let (result, read) = {
            let mut limited = buf.take(limit);
            let result = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
            (result, limited.filled().len())
        };
        match result {
            Poll::Ready(Ok(())) => {
                if read == 0 {
                    return Poll::Ready(Err(GrpcError::Truncated.io()));
                }
                buf.advance(read);
                self.data_remaining -= read;
                self.message_remaining -= read;
                Poll::Ready(Ok(ReadStep::Done))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_header(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<ReadStep>> {
        if self.header_filled < HEADER_LEN {
            let start = self.header_filled;
            let mut header = ReadBuf::new(&mut self.header[start..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut header) {
                Poll::Ready(Ok(())) => {
                    let read = header.filled().len();
                    if read == 0 {
                        if start == 0 {
                            self.read_done = true;
                            return Poll::Ready(Ok(ReadStep::Done));
                        }
                        return Poll::Ready(Err(GrpcError::Truncated.io()));
                    }
                    self.header_filled += read;
                    return Poll::Ready(Ok(ReadStep::Continue));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let compressed = self.header[0];
        let length = u32::from_be_bytes([
            self.header[1],
            self.header[2],
            self.header[3],
            self.header[4],
        ]) as usize;
        self.header_filled = 0;
        if compressed != 0 {
            return Poll::Ready(Err(GrpcError::Compressed.io()));
        }
        if length > MAX_MESSAGE_SIZE {
            return Poll::Ready(Err(
                GrpcError::MessageTooLarge(length, MAX_MESSAGE_SIZE).io()
            ));
        }
        self.message_remaining = length;
        self.hunks = 0;
        self.state = if length == 0 {
            ReadState::Header
        } else {
            ReadState::Tag
        };
        Poll::Ready(Ok(ReadStep::Continue))
    }

    fn poll_tag(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<ReadStep>> {
        if self.message_remaining == 0 {
            return Poll::Ready(Err(GrpcError::Protocol("empty hunk message".into()).io()));
        }
        let tag = match self.read_exact_one(cx) {
            Poll::Ready(Ok(tag)) => tag,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let limit = match self.mode {
            HunkMode::Gun => 1,
            HunkMode::Multi => MAX_HUNKS_PER_MESSAGE,
        };
        self.hunks += 1;
        if self.hunks > limit {
            return Poll::Ready(Err(GrpcError::TooManyHunks(self.hunks, limit).io()));
        }
        self.message_remaining -= 1;
        if tag != HUNK_TAG {
            return Poll::Ready(Err(
                GrpcError::Protocol("unsupported hunk field".into()).io()
            ));
        }
        self.state = ReadState::Length;
        self.length = 0;
        self.length_bytes = 0;
        Poll::Ready(Ok(ReadStep::Continue))
    }

    fn poll_length(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<ReadStep>> {
        if self.message_remaining == 0 {
            return Poll::Ready(Err(GrpcError::Truncated.io()));
        }
        let byte = match self.read_exact_one(cx) {
            Poll::Ready(Ok(byte)) => byte,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        self.message_remaining -= 1;
        if self.length_bytes == MAX_VARINT_BYTES {
            return Poll::Ready(Err(GrpcError::Protocol(
                "hunk length varint is too long".into(),
            )
            .io()));
        }
        self.length |= usize::from(byte & 0x7f) << (7 * self.length_bytes);
        self.length_bytes += 1;
        if byte & 0x80 == 0 {
            if self.length > self.message_remaining {
                return Poll::Ready(Err(GrpcError::Protocol(
                    "hunk data exceeds the message".into(),
                )
                .io()));
            }
            self.data_remaining = self.length;
            self.state = ReadState::Data;
        }
        Poll::Ready(Ok(ReadStep::Continue))
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.read_done || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let step = match me.state {
                ReadState::Data => me.poll_data(cx, buf),
                ReadState::Header => me.poll_header(cx),
                ReadState::Tag => me.poll_tag(cx),
                ReadState::Length => me.poll_length(cx),
            };
            match step {
                Poll::Ready(Ok(ReadStep::Continue)) => continue,
                Poll::Ready(Ok(ReadStep::Done)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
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
