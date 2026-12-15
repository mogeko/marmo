//! The built-in direct outbound.

use marmo_net::Endpoint;

use crate::outbound::{acquire_outbound_permits, guard_outbound_datagram};
use crate::runtime::DirectDatagram;
use crate::runtime::{Dialer, OutboundBudget};
use crate::session::{BoxDatagram, Connected};

/// The built-in direct dialer.
pub(crate) struct DirectOutbound {
    pub(crate) dialer: Dialer,
    pub(crate) budgets: OutboundBudget,
}

impl DirectOutbound {
    pub(crate) fn new(dialer: Dialer, budgets: OutboundBudget) -> Self {
        Self { dialer, budgets }
    }
}

impl crate::outbound::Outbound for DirectOutbound {
    fn connect<'a>(
        &'a self, endpoint: &'a Endpoint,
    ) -> marmo_transport::stream::BoxFuture<'a, std::io::Result<Connected>> {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let stream = self.dialer.connect(endpoint).await?;
            let bound = stream.local_addr().ok();
            Ok(Connected::with_bound(
                Box::new(stream) as marmo_transport::stream::BoxStream,
                bound,
            )
            .with_outbound_permits(connection, session))
        })
    }

    fn connect_datagram<'a>(
        &'a self, _target: &'a Endpoint, ipv4: bool,
    ) -> marmo_transport::stream::BoxFuture<'a, std::io::Result<Option<BoxDatagram>>> {
        Box::pin(async move {
            let (connection, session) = acquire_outbound_permits(&self.budgets)?;
            let socket = DirectDatagram::new(self.dialer.clone(), ipv4).await?;
            Ok(Some(guard_outbound_datagram(
                Box::new(socket) as BoxDatagram,
                connection,
                session,
            )))
        })
    }

    fn is_direct(&self) -> bool {
        true
    }
}
