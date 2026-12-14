//! Public DNS resolver contract and shared values.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Duration;

use thiserror::Error;

/// A boxed future returned by an embedder resolver.
pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A successful DNS answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsAnswer {
    pub(super) addresses: Vec<IpAddr>,
    pub(super) ttl: Duration,
}

impl DnsAnswer {
    /// Builds an answer from addresses and a positive TTL.
    ///
    /// The library deduplicates and caps the address list and clamps the TTL;
    /// an empty list is treated as [`DnsError::NotFound`].
    #[must_use]
    pub fn new(addresses: Vec<IpAddr>, ttl: Duration) -> Self {
        Self { addresses, ttl }
    }

    /// Returns the resolved addresses.
    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Returns the answer's positive TTL.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }
}

/// Why a DNS lookup failed.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DnsError {
    /// The name does not exist or has no records. Cache negatively and do not
    /// use the fallback tier.
    #[error("dns name has no records")]
    NotFound,
    /// The lookup exceeded its deadline.
    #[error("dns lookup timed out")]
    Timeout,
    /// A transport or upstream failure. The fallback tier may be tried.
    #[error("dns upstream unavailable")]
    Unavailable,
    /// The library's in-flight limit was reached.
    #[error("dns lookup limit reached")]
    Busy,
    /// The name cannot be represented as a DNS name.
    #[error("invalid dns name")]
    InvalidName,
}

impl DnsError {
    pub(super) fn is_retryable(&self) -> bool {
        matches!(self, Self::Timeout | Self::Unavailable | Self::Busy)
    }
}

/// Resolves names for the library.
///
/// The resolver is trusted embedder code. It must be bounded, must not panic,
/// and its future must be cancel-safe. The library still applies its cache,
/// timeout, in-flight limit, deduplication, and address cap.
pub trait DnsResolver: Send + Sync {
    /// Resolves `name` to addresses.
    fn resolve<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Result<DnsAnswer, DnsError>>;
}

/// Why a DNS runtime could not be built.
#[derive(Debug, Error)]
pub(crate) enum DnsBuildError {
    /// The configuration cannot be used without an injected resolver.
    #[error("{0}")]
    Config(String),
    /// An inline trust-anchor bundle was invalid.
    #[error("invalid dns.tls.ca: {0}")]
    TrustAnchors(String),
    /// The TLS client configuration could not be built.
    #[error("failed to build the dns TLS client: {0}")]
    Tls(String),
    /// Hickory rejected the resolver configuration.
    #[error("failed to build the dns resolver: {0}")]
    Resolver(String),
    /// An injected resolver and built-in server fields were both configured.
    #[error("dns_resolver conflicts with dns.servers, dns.fallback, or dns.tls")]
    Conflict,
}
