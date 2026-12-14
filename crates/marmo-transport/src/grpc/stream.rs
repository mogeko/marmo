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
