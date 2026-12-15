//! Mux.Cool UDP association.

use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use marmo_net::Endpoint;
use marmo_transport::stream::ByteBudget;
use tokio::sync::mpsc;

use super::connection::{FrameData, Sessions, WriteCommand};
use super::driver::remove_session;

/// A UDP session over a mux connection.
pub(crate) struct MuxDatagram {
    pub(super) id: u16,
    pub(super) target: Endpoint,
    pub(super) last_target: Endpoint,
    pub(super) writer: mpsc::Sender<WriteCommand>,
    pub(super) down: mpsc::Receiver<FrameData>,
    pub(super) sessions: Sessions,
    pub(super) count: Arc<AtomicUsize>,
    pub(super) budget: ByteBudget,
}

impl MuxDatagram {
    /// Sends one datagram; a changed destination is carried on the Keep frame.
    pub(crate) async fn send_to(&mut self, target: &Endpoint, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let changed = target != &self.last_target;
        let data = payload.to_vec();
        let lease = self.budget.try_reserve(data.capacity()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "mux memory budget exhausted")
        })?;
        self.writer
            .send(WriteCommand::Keep {
                id: self.id,
                target: changed.then(|| target.clone()),
                data,
                _lease: lease,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux connection closed"))?;
        self.last_target = target.clone();
        Ok(())
    }

    /// Receives one datagram and its source.
    pub(crate) async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        let Some(frame) = self.down.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "mux association closed",
            ));
        };
        if frame.data.len() > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mux datagram exceeds the output buffer",
            ));
        }
        buffer[..frame.data.len()].copy_from_slice(&frame.data);
        let source = frame.source.unwrap_or_else(|| self.target.clone());
        Ok((frame.data.len(), source))
    }
}

impl Drop for MuxDatagram {
    fn drop(&mut self) {
        let _ = self.writer.try_send(WriteCommand::End { id: self.id });
        remove_session(&self.sessions, &self.count, self.id);
    }
}
