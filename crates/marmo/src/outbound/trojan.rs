//! Trojan outbound: TLS, authentication line, and CONNECT request.

use std::io;
use std::sync::Arc;

use marmo_net::Endpoint;
use marmo_proto::trojan::{
    COMMAND_CONNECT, COMMAND_UDP_ASSOCIATE, PasswordHash, REQUEST_HEADER_MAX, encode_request_header,
};
use marmo_transport::stream::BoxStream;
use marmo_transport::tls::TlsClient;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use crate::outbound::{acquire_outbound_permits, guard_outbound_datagram};
use crate::runtime::{Dialer, OutboundBudget};
use crate::wire::trojan::{FrameReader, write_frame};

/// Dials `server` over TLS and sends a CONNECT request for `target`.
pub(crate) async fn connect(
    dialer: &Dialer, server: &Endpoint, tls: &TlsClient, password: &PasswordHash, target: &Endpoint,
) -> io::Result<(BoxStream, Option<std::net::SocketAddr>)> {
    let inner = dialer.connect(server).await?;
    let bound = inner.local_addr().ok();
    let mut stream = tls.connect(Box::new(inner)).await.map_err(tls_error)?;

    let mut header = Zeroizing::new([0_u8; REQUEST_HEADER_MAX]);
    let length = encode_request_header(password, target, COMMAND_CONNECT, &mut header[..])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    stream.write_all(&header[..length]).await?;
    Ok((stream, bound))
}

/// A Trojan outbound node.
pub(crate) struct TrojanOutbound {
    pub(crate) server: Endpoint,
    pub(crate) password: Arc<PasswordHash>,
    pub(crate) tls: Arc<TlsClient>,
    pub(crate) dialer: Dialer,
    pub(crate) budgets: OutboundBudget,
}

impl crate::outbound::Outbound for TrojanOutbound {
    fn connect<'a>(
        &'a self, target: &'a Endpoint,
    ) -> marmo_transport::stream::BoxFuture<'a, io::Result<crate::session::Connected>> {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let (stream, bound) = connect(
                &self.dialer,
                &self.server,
                &self.tls,
                &self.password,
                target,
            )
            .await?;
            Ok(crate::session::Connected::with_bound(stream, bound)
                .with_outbound_permits(connection, session))
        })
    }

    fn connect_datagram<'a>(
        &'a self, target: &'a Endpoint, _ipv4: bool,
    ) -> marmo_transport::stream::BoxFuture<'a, io::Result<Option<crate::session::BoxDatagram>>>
    {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let client = connect_udp(
                &self.dialer,
                &self.server,
                &self.tls,
                &self.password,
                target,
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

/// A Trojan UDP association carried over one TLS stream.
pub(crate) struct TrojanUdpClient {
    stream: BoxStream,
    frames: FrameReader,
}

impl TrojanUdpClient {
    /// Writes one address and payload frame.
    pub(crate) async fn send_to(&mut self, target: &Endpoint, payload: &[u8]) -> io::Result<()> {
        write_frame(&mut self.stream, target, payload).await
    }

    /// Reads one frame and copies its payload into `buffer`.
    pub(crate) async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, Endpoint)> {
        let Some((source, payload)) = self.frames.next(&mut self.stream).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "trojan association closed",
            ));
        };
        if payload.len() > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trojan datagram exceeds the output buffer",
            ));
        }
        buffer[..payload.len()].copy_from_slice(&payload);
        Ok((payload.len(), source))
    }
}

/// Dials `server` over TLS and opens a UDP association for `target`.
pub(crate) async fn connect_udp(
    dialer: &Dialer, server: &Endpoint, tls: &TlsClient, password: &PasswordHash, target: &Endpoint,
) -> io::Result<TrojanUdpClient> {
    let inner = dialer.connect(server).await?;
    let mut stream = tls.connect(Box::new(inner)).await.map_err(tls_error)?;
    let mut header = Zeroizing::new([0_u8; REQUEST_HEADER_MAX]);
    let length = encode_request_header(password, target, COMMAND_UDP_ASSOCIATE, &mut header[..])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    stream.write_all(&header[..length]).await?;
    Ok(TrojanUdpClient {
        stream,
        frames: FrameReader::new(&[])?,
    })
}

pub(crate) fn tls_error(error: marmo_transport::tls::TlsError) -> io::Error {
    io::Error::other(error)
}
