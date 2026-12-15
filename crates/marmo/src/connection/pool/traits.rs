//! Carrier boundaries for the session pool.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_transport::stream::{BoxFuture, BoxStream};
use marmo_transport::xhttp::{PacketPost, PacketPoster};

use super::error::unsupported;
use crate::session::BoxDatagram;

pub(crate) trait SessionConnection: Send + Sync + 'static {
    /// Opens one stream, or fails when the connection is gone.
    ///
    /// `target` is `Some` for a target-carrying carrier (Mux.Cool) and `None`
    /// for a transport carrier whose caller writes the protocol request.
    fn open_stream<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<BoxStream>>;

    /// Opens one datagram session, or returns `None` when the carrier has none.
    fn open_datagram<'a>(
        &'a self, target: Option<&'a Endpoint>,
    ) -> BoxFuture<'a, io::Result<Option<BoxDatagram>>> {
        let _ = target;
        Box::pin(async { Ok(None) })
    }

    /// Reports a carrier that closed itself, such as a failed Mux.Cool driver.
    fn is_closed(&self) -> bool {
        false
    }

    /// HTTP requests started on this carrier; `0` for carriers without one.
    fn requests(&self) -> u32 {
        0
    }

    /// Whether this carrier opens packet-up sessions with a POST poster.
    fn is_packet(&self) -> bool {
        false
    }

    /// Opens one packet-up GET and routes POSTs through `poster`.
    fn open_packet<'a>(
        &'a self, poster: Arc<dyn PacketPoster>,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        let _ = poster;
        Box::pin(async { Err(unsupported("packet upload is not supported")) })
    }

    /// Sends one packet-up POST on this carrier.
    fn send_packet_post<'a>(&'a self, post: PacketPost<'a>) -> BoxFuture<'a, io::Result<()>> {
        let _ = post;
        Box::pin(async { Err(unsupported("packet upload is not supported")) })
    }

    /// Stops accepting new operations without disturbing active ones.
    fn retire(&self) {}

    /// Starts graceful transport shutdown after active leases have drained.
    fn close(&self) {}

    /// Forces shutdown when the drain grace expires.
    fn abort(&self) {
        self.close();
    }

    /// Waits for carrier-owned tasks after `close` or `abort`.
    fn wait_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Creates a physical connection when the pool has room.
pub(crate) trait SessionDialer<C>: Send + Sync + 'static {
    /// Dials and handshakes one connection.
    fn dial(&self) -> BoxFuture<'_, io::Result<C>>;
}
