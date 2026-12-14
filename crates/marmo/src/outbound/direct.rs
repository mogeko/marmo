//! The built-in direct outbound.

use marmo_net::Endpoint;

use crate::runtime::Dialer;
use crate::runtime::DirectDatagram;
use crate::session::{BoxDatagram, Connected};

/// The built-in direct dialer.
pub(crate) struct DirectOutbound {
    pub(crate) dialer: Dialer,
}

impl DirectOutbound {
    pub(crate) fn new(dialer: Dialer) -> Self {
        Self { dialer }
    }
}

impl crate::outbound::Outbound for DirectOutbound {
    fn connect<'a>(
        &'a self, endpoint: &'a Endpoint,
    ) -> marmo_transport::stream::BoxFuture<'a, std::io::Result<Connected>> {
        Box::pin(async move {
            let stream = self.dialer.connect(endpoint).await?;
            let bound = stream.local_addr().ok();
            Ok(Connected::with_bound(
                Box::new(stream) as marmo_transport::stream::BoxStream,
                bound,
            ))
        })
    }

    fn connect_datagram<'a>(
        &'a self, _target: &'a Endpoint, ipv4: bool,
    ) -> marmo_transport::stream::BoxFuture<'a, std::io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            let socket = DirectDatagram::new(self.dialer.clone(), ipv4).await?;
            Ok(Some(Box::new(socket) as BoxDatagram))
        })
    }

    fn is_direct(&self) -> bool {
        true
    }
}
