//! Packet-up POST migration helper.

use std::io;
use std::sync::{Arc, Mutex};

use marmo_transport::stream::BoxFuture;
use marmo_transport::xhttp::PacketPoster;

use super::core::SessionPool;
use super::slot::{PostGuard, Slot};
use super::traits::SessionConnection;

pub(super) struct PacketSession<C> {
    pub(super) pool: Arc<SessionPool<C>>,
    pub(super) current: Mutex<Arc<Slot<C>>>,
}

impl<C: SessionConnection> PacketPoster for PacketSession<C> {
    fn post<'a>(
        &'a self, session_path: &'a str, sequence: u64, data: &'a [u8],
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let current = {
                let guard = self
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(&guard)
            };
            if self.pool.request_ready(&current) {
                let _guard = PostGuard::new(&current);
                return current
                    .connection
                    .send_packet_post(session_path, sequence, data)
                    .await;
            }
            if let Some(slot) = self.pool.migration_slot().await {
                *self
                    .current
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&slot);
                let _guard = PostGuard::new(&slot);
                return slot
                    .connection
                    .send_packet_post(session_path, sequence, data)
                    .await;
            }
            let _guard = PostGuard::new(&current);
            current
                .connection
                .send_packet_post(session_path, sequence, data)
                .await
        })
    }
}
