//! Injected provider contracts: rule sets, process identity, and masquerade.

pub(crate) mod masquerade;
pub(crate) mod process;
pub(crate) mod ruleset;

pub use self::masquerade::{
    DEFAULT_MASQUERADE_INLINE, DEFAULT_MASQUERADE_STREAM, MAX_MASQUERADE_INLINE,
    MAX_MASQUERADE_STREAM, MasqueradeBody, MasqueradeError, MasqueradeFuture, MasqueradeLimits,
    MasqueradeProvider, MasqueradeRequest, MasqueradeResponse,
};
pub use self::process::{ProcessInfo, ProcessRequest, ProcessResolver};
pub use self::ruleset::{DomainSet, IpSet, MAX_RULE_SETS, RuleSetError, RuleSets};

#[cfg(feature = "dns")]
pub use crate::dns::DnsResolver;
