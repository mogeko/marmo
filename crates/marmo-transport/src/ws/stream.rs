//! WebSocket byte-stream pump.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use ws_net::{Connection, Event, WsError as WsNetError};

use super::error::WsError;
use super::options::MAX_FRAME;

pub(super) async fn read_more<S>(stream: &mut S, buffer: &mut Vec<u8>) -> Result<(), WsError>
where
    S: AsyncRead + Unpin,
{
    let mut chunk = [0_u8; 4096];
    let read = stream.read(&mut chunk).await?;
    if read == 0 {
        return Err(WsError::Handshake(
            "connection closed during handshake".into(),
        ));
    }
    buffer.extend_from_slice(&chunk[..read]);
    Ok(())
}

pub(super) struct WsStream<S> {
    inner: S,
    conn: Connection,
    read: Vec<u8>,
    read_pos: usize,
    flush: Vec<u8>,
    flush_pos: usize,
    /// Plaintext bytes already encoded into `conn` but not yet reported as
    /// accepted because flushing the frame returned `Pending`.
    pending_write: usize,
    eof: bool,
}

impl<S> WsStream<S> {
    pub(super) fn new(inner: S, conn: Connection) -> Self {
        Self {
            inner,
            conn,
            read: Vec::new(),
            read_pos: 0,
            flush: Vec::new(),
            flush_pos: 0,
            pending_write: 0,
            eof: false,
        }
    }

    fn poll_flush_output(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            if self.flush_pos == self.flush.len() {
                self.flush.clear();
                self.flush_pos = 0;
                let output = self.conn.output();
                if output.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                self.flush.extend_from_slice(output);
                let length = self.flush.len();
                self.conn.advance_output(length);
            }
            let Self {
                inner,
                flush,
                flush_pos,
                ..
            } = self;
            match Pin::new(inner).poll_write(cx, &flush[*flush_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket stream closed",
                    )));
                }
                Poll::Ready(Ok(written)) => *flush_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncRead for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.read_pos < me.read.len() {
                let copied = (me.read.len() - me.read_pos).min(buf.remaining());
                buf.put_slice(&me.read[me.read_pos..me.read_pos + copied]);
                me.read_pos += copied;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            match me.conn.poll() {
                Ok(Event::Binary(data)) => {
                    me.read.clear();
                    me.read.extend_from_slice(data);
                    me.read_pos = 0;
                }
                Ok(Event::Text(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected WebSocket text message",
                    )));
                }
                Ok(Event::Ping(_) | Event::Pong(_)) => {
                    if let Poll::Ready(Err(error)) = me.poll_flush_output(cx) {
                        return Poll::Ready(Err(error));
                    }
                }
                Ok(Event::Close(_) | Event::Closed) => {
                    me.eof = true;
                    let _ = me.poll_flush_output(cx);
                    return Poll::Ready(Ok(()));
                }
                Ok(Event::NeedInput) => {
                    if let Poll::Ready(Err(error)) = me.poll_flush_output(cx) {
                        return Poll::Ready(Err(error));
                    }
                    let mut chunk = [0_u8; 16 * 1024];
                    let mut bound = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut me.inner).poll_read(cx, &mut bound) {
                        Poll::Ready(Ok(())) => {
                            let filled = bound.filled().len();
                            if filled == 0 {
                                // WebSocket has no TCP-style half-close. Do
                                // not feed EOF into the ws-net connection:
                                // that fails its writer, and the response
                                // direction would be silently truncated. The
                                // adapter reports EOF for reads and keeps the
                                // connection writable until shutdown.
                                me.eof = true;
                                let _ = me.poll_flush_output(cx);
                                return Poll::Ready(Ok(()));
                            }
                            let _ = me.conn.feed(&chunk[..filled]);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(WsNetError::UnexpectedEof) => {
                    // A TCP FIN without a Close frame is a clean transport
                    // EOF, not a malformed WebSocket stream. Let the relay
                    // apply its half-close grace instead of discarding the
                    // opposite direction.
                    me.eof = true;
                    let _ = me.poll_flush_output(cx);
                    return Poll::Ready(Ok(()));
                }
                Err(error) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        error.to_string(),
                    )));
                }
                Ok(_) => {}
            }
        }
    }
}

impl<S> AsyncWrite for WsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let me = self.get_mut();

        // A previous write queued its frame but could not flush it. Keep the
        // task registered on the socket and report the original byte count
        // once the queued output drains. Re-encoding `buf` here would make
        // `write_all` transmit the same plaintext again on every retry.
        if me.pending_write > 0 {
            return match me.poll_flush_output(cx) {
                Poll::Ready(Ok(())) => {
                    let accepted = me.pending_write;
                    me.pending_write = 0;
                    Poll::Ready(Ok(accepted))
                }
                Poll::Ready(Err(error)) => {
                    me.pending_write = 0;
                    Poll::Ready(Err(error))
                }
                Poll::Pending => Poll::Pending,
            };
        }

        ready!(me.poll_flush_output(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let length = buf.len().min(MAX_FRAME as usize);
        me.conn
            .send_binary(&buf[..length])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        me.pending_write = length;
        match me.poll_flush_output(cx) {
            Poll::Ready(Ok(())) => {
                me.pending_write = 0;
                Poll::Ready(Ok(length))
            }
            Poll::Ready(Err(error)) => {
                me.pending_write = 0;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_output(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let _ = me.conn.close(ws_net::CloseCode::NORMAL, "");
        ready!(me.poll_flush_output(cx))?;
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}
