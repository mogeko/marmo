//! Instance-wide DNS runtime, policy, and cache.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};

use marmo_net::DomainName;

use super::api::{DnsAnswer, DnsBuildError, DnsError, DnsResolver};
use super::hickory::build_hickory;
use crate::config::Dns as DnsConfig;
use crate::metrics::{DnsFailureReason, DnsTier, MetricEvent, Metrics};
use crate::observability::log_debug;

/// Maximum address records returned for one name.
const MAX_ADDRESSES: usize = 16;

#[derive(Clone, Copy)]
struct Policy {
    timeout: Duration,
    capacity: usize,
    min_ttl: Duration,
    max_ttl: Duration,
    negative_ttl: Duration,
    max_inflight: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(5000),
            capacity: 1024,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_secs(3600),
            negative_ttl: Duration::from_secs(30),
            max_inflight: 64,
        }
    }
}

impl Policy {
    fn from_config(config: &DnsConfig) -> Self {
        Self {
            timeout: Duration::from_millis(u64::from(config.timeout_ms)),
            capacity: usize::from(config.cache_capacity),
            min_ttl: Duration::from_secs(u64::from(config.min_ttl_s)),
            max_ttl: Duration::from_secs(u64::from(config.max_ttl_s)),
            negative_ttl: Duration::from_secs(u64::from(config.negative_ttl_s)),
            max_inflight: usize::from(config.max_inflight),
        }
    }

    fn clamp_ttl(self, ttl: Duration) -> Duration {
        ttl.clamp(self.min_ttl, self.max_ttl)
    }
}

#[derive(Clone)]
enum Cached {
    Addresses(Arc<[IpAddr]>),
    NotFound,
}

struct Entry {
    value: Cached,
    expires: Instant,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<Box<str>, Entry>,
    order: VecDeque<Box<str>>,
    capacity: usize,
}

/// The instance-wide resolver: policy, cache, and one or two upstream tiers.
pub(crate) struct DnsRuntime {
    plan: Plan,
    cache: Mutex<Cache>,
    policy: Policy,
    inflight: Arc<Semaphore>,
    metrics: Metrics,
}

enum Plan {
    Builtin {
        primary: Arc<dyn DnsResolver>,
        fallback: Option<Arc<dyn DnsResolver>>,
    },
    Injected(Arc<dyn DnsResolver>),
}

impl DnsRuntime {
    pub(crate) fn build(
        config: Option<&DnsConfig>, injected: Option<Arc<dyn DnsResolver>>, metrics: Metrics,
    ) -> Result<Option<Arc<Self>>, DnsBuildError> {
        let policy = config.map_or_else(Policy::default, Policy::from_config);
        match (config, injected) {
            (None, None) => Ok(None),
            (None, Some(resolver)) => Ok(Some(Arc::new(Self::new(
                Plan::Injected(resolver),
                policy,
                metrics,
            )))),
            (Some(config), Some(resolver)) => {
                if !config.servers.is_empty() || !config.fallback.is_empty() || config.tls.is_some()
                {
                    return Err(DnsBuildError::Conflict);
                }
                Ok(Some(Arc::new(Self::new(
                    Plan::Injected(resolver),
                    policy,
                    metrics,
                ))))
            }
            (Some(config), None) => {
                if config.servers.is_empty() {
                    return Err(DnsBuildError::Config(
                        "dns.servers must not be empty without dns_resolver".into(),
                    ));
                }
                let primary = Arc::new(build_hickory(&config.servers, config)?);
                let fallback = if config.fallback.is_empty() {
                    None
                } else {
                    Some(Arc::new(build_hickory(&config.fallback, config)?) as Arc<dyn DnsResolver>)
                };
                Ok(Some(Arc::new(Self::new(
                    Plan::Builtin { primary, fallback },
                    policy,
                    metrics,
                ))))
            }
        }
    }

    fn new(plan: Plan, policy: Policy, metrics: Metrics) -> Self {
        Self {
            plan,
            cache: Mutex::new(Cache {
                entries: HashMap::new(),
                order: VecDeque::new(),
                capacity: policy.capacity,
            }),
            inflight: Arc::new(Semaphore::new(policy.max_inflight)),
            policy,
            metrics,
        }
    }

    pub(crate) async fn resolve(&self, name: &str) -> Result<Arc<[IpAddr]>, DnsError> {
        let key = cache_key(name)?;
        if let Some(value) = self.cache_get(key.as_ref()) {
            self.metrics.dns_cache_hit();
            return cached_result(value);
        }

        let permit = self
            .inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| DnsError::Busy)?;
        self.metrics.dns_query();
        let deadline = Instant::now() + self.policy.timeout;
        let result = self
            .plan
            .resolve(key.as_ref(), deadline, &self.metrics)
            .await;
        drop(permit);
        self.store(key.as_ref(), result)
    }

    fn store(
        &self, key: &str, result: Result<DnsAnswer, DnsError>,
    ) -> Result<Arc<[IpAddr]>, DnsError> {
        match result {
            Ok(answer) => {
                if answer.addresses.is_empty() {
                    self.cache_put(key, Cached::NotFound, self.policy.negative_ttl);
                    return Err(DnsError::NotFound);
                }
                let addresses = deduplicate(answer.addresses);
                let ttl = self.policy.clamp_ttl(answer.ttl);
                self.cache_put(key, Cached::Addresses(Arc::clone(&addresses)), ttl);
                Ok(addresses)
            }
            Err(DnsError::NotFound) => {
                self.cache_put(key, Cached::NotFound, self.policy.negative_ttl);
                Err(DnsError::NotFound)
            }
            Err(error) => {
                let reason = match error {
                    DnsError::Timeout => DnsFailureReason::Timeout,
                    DnsError::NotFound => DnsFailureReason::NoRecords,
                    DnsError::Unavailable | DnsError::Busy => DnsFailureReason::Io,
                    DnsError::InvalidName => DnsFailureReason::Protocol,
                };
                self.metrics.record(MetricEvent::DnsFailure {
                    tier: DnsTier::Primary,
                    reason,
                });
                log_debug!(
                    target: "marmo::dns",
                    tier = "primary",
                    cache_hit = false,
                    fallback = false,
                    outcome = "failure",
                    reason = ?reason,
                );
                Err(error)
            }
        }
    }

    pub(crate) fn io_resolve(error: DnsError) -> io::Error {
        match error {
            DnsError::NotFound => {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses resolved")
            }
            DnsError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "dns lookup timed out"),
            DnsError::Busy => {
                io::Error::new(io::ErrorKind::WouldBlock, "dns in-flight limit reached")
            }
            DnsError::InvalidName => {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid dns name")
            }
            DnsError::Unavailable => io::Error::other("dns upstream unavailable"),
        }
    }

    fn cache_get(&self, key: &str) -> Option<Cached> {
        let cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        if cache.capacity == 0 {
            return None;
        }
        let now = Instant::now();
        let entry = cache.entries.get(key)?;
        if entry.expires <= now {
            // Keep the stale entry in `entries` until eviction or overwrite.
            // Removing it here would leave its key in the FIFO `order` forever,
            // and the order queue would grow without bound under TTL churn.
            return None;
        }
        Some(entry.value.clone())
    }

    fn cache_put(&self, key: &str, value: Cached, ttl: Duration) {
        let mut cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        if cache.capacity == 0 || ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let expires = now.checked_add(ttl).unwrap_or(now);
        let key = Box::<str>::from(key);
        if cache
            .entries
            .insert(key.clone(), Entry { value, expires })
            .is_none()
        {
            cache.order.push_back(key);
        }
        while cache.entries.len() > cache.capacity {
            let Some(oldest) = cache.order.pop_front() else {
                break;
            };
            cache.entries.remove(&oldest);
        }
    }
}

impl Plan {
    async fn resolve(
        &self, name: &str, deadline: Instant, metrics: &Metrics,
    ) -> Result<DnsAnswer, DnsError> {
        match self {
            Self::Injected(resolver) => resolve_with_deadline(resolver, name, deadline).await,
            Self::Builtin { primary, fallback } => {
                match resolve_with_deadline(primary, name, deadline).await {
                    Err(error) if error.is_retryable() => {
                        let Some(fallback) = fallback.as_ref() else {
                            return Err(error);
                        };
                        metrics.record(MetricEvent::DnsFallback {
                            tier: DnsTier::Fallback,
                        });
                        log_debug!(
                            target: "marmo::dns",
                            tier = "fallback",
                            cache_hit = false,
                            fallback = true,
                            outcome = "fallback",
                        );
                        resolve_with_deadline(fallback, name, deadline).await
                    }
                    result => result,
                }
            }
        }
    }
}

async fn resolve_with_deadline(
    resolver: &Arc<dyn DnsResolver>, name: &str, deadline: Instant,
) -> Result<DnsAnswer, DnsError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DnsError::Timeout);
    }
    timeout(remaining, resolver.resolve(name))
        .await
        .map_err(|_| DnsError::Timeout)?
}

fn cached_result(value: Cached) -> Result<Arc<[IpAddr]>, DnsError> {
    match value {
        Cached::Addresses(addresses) => Ok(addresses),
        Cached::NotFound => Err(DnsError::NotFound),
    }
}

fn cache_key(name: &str) -> Result<Cow<'_, str>, DnsError> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > DomainName::MAX_LEN {
        return Err(DnsError::InvalidName);
    }
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Ok(Cow::Owned(name.to_ascii_lowercase()))
    } else {
        Ok(Cow::Borrowed(name))
    }
}

fn deduplicate(addresses: Vec<IpAddr>) -> Arc<[IpAddr]> {
    let mut unique = Vec::with_capacity(addresses.len().min(MAX_ADDRESSES));
    for address in addresses {
        if unique.len() == MAX_ADDRESSES {
            break;
        }
        if !unique.contains(&address) {
            unique.push(address);
        }
    }
    Arc::from(unique)
}
