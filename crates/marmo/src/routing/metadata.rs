//! Immutable routing input.

use std::fmt;

use marmo_net::{Endpoint, Network};

use crate::provider::process::ProcessInfo;

/// Immutable routing input for one connection or UDP session.
#[derive(Clone)]
pub struct Metadata<'a> {
    /// Transport network.
    pub network: Network,
    /// Client endpoint.
    pub source: Endpoint,
    /// Requested destination.
    pub destination: Endpoint,
    /// Domain from the inbound protocol or the sniffer, if known.
    pub domain: Option<&'a str>,
    /// Inbound tag used by the `inbound` matcher.
    pub inbound: Option<&'a str>,
    /// Local process identity, when a resolver supplied one.
    pub process: Option<ProcessInfo>,
}

struct RedactedEndpoint<'a>(&'a Endpoint);

impl fmt::Debug for RedactedEndpoint<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.ip() {
            Some(address) => write!(formatter, "{address}:{}", self.0.port()),
            None => write!(formatter, "<domain>:{}", self.0.port()),
        }
    }
}

impl fmt::Debug for Metadata<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Metadata")
            .field("network", &self.network)
            .field("source", &RedactedEndpoint(&self.source))
            .field("destination", &RedactedEndpoint(&self.destination))
            .field("domain_present", &self.domain.is_some())
            .field("inbound", &self.inbound)
            .field("process", &self.process)
            .finish()
    }
}
