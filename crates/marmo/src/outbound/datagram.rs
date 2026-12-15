//! Datagram adapters for protocol clients.

use marmo_net::Endpoint;
use marmo_transport::stream::BoxFuture;
use tokio::sync::OwnedSemaphorePermit;

use crate::connection::cool::MuxDatagram;
#[cfg(feature = "tls")]
use crate::outbound::trojan::TrojanUdpClient;
use crate::outbound::vless::{VlessUdpClient, VlessXudpClient};
use crate::outbound::vmess::VmessUdpClient;
use crate::session::{BoxDatagram, Datagram, DatagramError};
use crate::wire::shadowsocks::SsUdpClient;

/// Largest payload carried by a protocol datagram implementation.
const MAX_DATAGRAM_SIZE: usize = 65_535;

/// Implements the datagram boundary for a protocol client that already owns
/// `send_to`/`recv_from`.
macro_rules! datagram_adapter {
    ($ty:ty) => {
        impl Datagram for $ty {
            fn send_to<'a>(
                &'a mut self, target: &'a Endpoint, payload: &'a [u8],
            ) -> BoxFuture<'a, Result<(), DatagramError>> {
                Box::pin(async move {
                    <$ty>::send_to(self, target, payload)
                        .await
                        .map_err(DatagramError::Io)
                })
            }

            fn recv_from<'a>(
                &'a mut self, buffer: &'a mut [u8],
            ) -> BoxFuture<'a, Result<(usize, Endpoint), DatagramError>> {
                Box::pin(async move {
                    <$ty>::recv_from(self, buffer)
                        .await
                        .map_err(DatagramError::Io)
                })
            }

            fn max_datagram_size(&self) -> usize {
                MAX_DATAGRAM_SIZE
            }
        }
    };
}

datagram_adapter!(SsUdpClient);
#[cfg(feature = "tls")]
datagram_adapter!(TrojanUdpClient);
datagram_adapter!(VlessUdpClient);
datagram_adapter!(VlessXudpClient);
datagram_adapter!(VmessUdpClient);
datagram_adapter!(MuxDatagram);

/// A datagram association that holds the instance outbound permits.
pub(crate) struct GuardedDatagram {
    inner: BoxDatagram,
    _connection: OwnedSemaphorePermit,
    _session: OwnedSemaphorePermit,
}

impl GuardedDatagram {
    pub(crate) fn new(
        inner: BoxDatagram, connection: OwnedSemaphorePermit, session: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            inner,
            _connection: connection,
            _session: session,
        }
    }
}

impl Datagram for GuardedDatagram {
    fn send_to<'a>(
        &'a mut self, target: &'a Endpoint, payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DatagramError>> {
        self.inner.send_to(target, payload)
    }

    fn recv_from<'a>(
        &'a mut self, buffer: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, Endpoint), DatagramError>> {
        self.inner.recv_from(buffer)
    }

    fn max_datagram_size(&self) -> usize {
        self.inner.max_datagram_size()
    }
}
