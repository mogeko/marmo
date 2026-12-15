//! Shadowsocks 2022 outbound: dials the server and wraps the TCP stream.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_proto::shadowsocks::{Key, Method};
use tokio::net::TcpStream;

use crate::outbound::{acquire_outbound_permits, guard_outbound_datagram};
use crate::runtime::{Dialer, OutboundBudget};

use crate::wire::shadowsocks::SsStream;

/// Dials `server` and opens a Shadowsocks 2022 stream to `target`.
pub(crate) async fn connect(
    dialer: &Dialer, server: &Endpoint, method: Method, key: Arc<Key>, target: &Endpoint,
) -> io::Result<(SsStream<TcpStream>, Option<std::net::SocketAddr>)> {
    let inner = dialer.connect(server).await?;
    let bound = inner.local_addr().ok();
    let stream = SsStream::connect(inner, method, key, target).await?;
    Ok((stream, bound))
}

/// A Shadowsocks 2022 outbound node.
pub(crate) struct ShadowsocksOutbound {
    pub(crate) server: Endpoint,
    pub(crate) method: Method,
    pub(crate) key: Arc<Key>,
    pub(crate) dialer: Dialer,
    pub(crate) budgets: OutboundBudget,
}

impl crate::outbound::Outbound for ShadowsocksOutbound {
    fn connect<'a>(
        &'a self, target: &'a Endpoint,
    ) -> marmo_transport::stream::BoxFuture<'a, io::Result<crate::session::Connected>> {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let (stream, bound) = connect(
                &self.dialer,
                &self.server,
                self.method,
                Arc::clone(&self.key),
                target,
            )
            .await?;
            Ok(crate::session::Connected::with_bound(
                Box::new(stream) as marmo_transport::stream::BoxStream,
                bound,
            )
            .with_outbound_permits(connection, session))
        })
    }

    fn connect_datagram<'a>(
        &'a self, _target: &'a Endpoint, _ipv4: bool,
    ) -> marmo_transport::stream::BoxFuture<'a, io::Result<Option<crate::session::BoxDatagram>>>
    {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let client = crate::wire::shadowsocks::SsUdpClient::connect(
                &self.dialer,
                &self.server,
                self.method,
                Arc::clone(&self.key),
            )
            .await?;
            Ok(Some(guard_outbound_datagram(
                Box::new(client) as crate::session::BoxDatagram,
                connection,
                session,
            )))
        })
    }
}
