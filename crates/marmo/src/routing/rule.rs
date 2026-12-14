//! Compiled rule representation and matching.

use std::borrow::Cow;
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use marmo_net::{Cidr, Network};

use super::action::Action;
use super::metadata::Metadata;
use crate::provider::ruleset::{DomainSet, IpSet};

pub(super) struct CompiledRule {
    pub(super) domains: Vec<Box<str>>,
    pub(super) suffixes: Vec<Box<str>>,
    pub(super) keywords: Option<AhoCorasick>,
    pub(super) domain_sets: Vec<Arc<dyn DomainSet>>,
    pub(super) cidrs: Vec<Cidr>,
    pub(super) ip_sets: Vec<Arc<dyn IpSet>>,
    pub(super) ports: Vec<u16>,
    pub(super) port_ranges: Vec<(u16, u16)>,
    pub(super) network: Option<Network>,
    pub(super) inbounds: Vec<Box<str>>,
    pub(super) process_names: Vec<Box<str>>,
    pub(super) process_paths: Vec<Box<str>>,
    pub(super) action: Action,
}

impl CompiledRule {
    pub(super) fn matches(&self, metadata: &Metadata<'_>) -> bool {
        // Normalize a trailing DNS root label even when a caller supplied the
        // metadata directly. Endpoint parsing already canonicalizes names, but
        // the router is a public boundary and must not depend on that.
        let domain = metadata
            .domain
            .or_else(|| metadata.destination.domain())
            .map(|domain| domain.strip_suffix('.').unwrap_or(domain));
        self.matches_domain(domain)
            && self.matches_address(metadata)
            && self.matches_port(metadata.destination.port())
            && self.matches_network(metadata.network)
            && self.matches_inbound(metadata.inbound)
            && self.matches_process(metadata.process.as_ref())
    }

    fn matches_domain(&self, domain: Option<&str>) -> bool {
        if self.domains.is_empty()
            && self.suffixes.is_empty()
            && self.keywords.is_none()
            && self.domain_sets.is_empty()
        {
            return true;
        }
        let Some(domain) = domain else {
            return false;
        };
        if !self.domains.is_empty()
            && !self
                .domains
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(domain))
        {
            return false;
        }
        if !self.suffixes.is_empty()
            && !self
                .suffixes
                .iter()
                .any(|suffix| matches_suffix(domain, suffix))
        {
            return false;
        }
        if let Some(keywords) = self.keywords.as_ref()
            && !keywords.is_match(domain)
        {
            return false;
        }
        if !self.domain_sets.is_empty() {
            // `DomainSet` receives an ASCII-lowercased, trailing-dot-free name.
            let normalized = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Cow::Owned(domain.to_ascii_lowercase())
            } else {
                Cow::Borrowed(domain)
            };
            if !self
                .domain_sets
                .iter()
                .any(|set| set.contains(normalized.as_ref()))
            {
                return false;
            }
        }
        true
    }

    fn matches_address(&self, metadata: &Metadata<'_>) -> bool {
        if self.cidrs.is_empty() && self.ip_sets.is_empty() {
            return true;
        }
        let Some(address) = metadata.destination.ip() else {
            return false;
        };
        (self.cidrs.is_empty() || self.cidrs.iter().any(|cidr| cidr.contains(address)))
            && (self.ip_sets.is_empty() || self.ip_sets.iter().any(|set| set.contains(address)))
    }

    fn matches_port(&self, port: u16) -> bool {
        (self.ports.is_empty() || self.ports.contains(&port))
            && (self.port_ranges.is_empty() || port_in_ranges(port, &self.port_ranges))
    }

    fn matches_network(&self, network: Network) -> bool {
        self.network.is_none_or(|expected| expected == network)
    }

    fn matches_inbound(&self, inbound: Option<&str>) -> bool {
        if self.inbounds.is_empty() {
            return true;
        }
        let Some(inbound) = inbound else {
            return false;
        };
        self.inbounds
            .iter()
            .any(|expected| expected.as_ref() == inbound)
    }

    fn matches_process(&self, process: Option<&crate::provider::process::ProcessInfo>) -> bool {
        if self.process_names.is_empty() && self.process_paths.is_empty() {
            return true;
        }
        let Some(process) = process else {
            return false;
        };
        let name_ok = self.process_names.is_empty()
            || process.name().is_some_and(|name| {
                self.process_names
                    .iter()
                    .any(|expected| expected.as_ref() == name)
            });
        let path_ok = self.process_paths.is_empty()
            || process.path().is_some_and(|path| {
                self.process_paths
                    .iter()
                    .any(|expected| expected.as_ref() == path)
            });
        name_ok && path_ok
    }
}

fn port_in_ranges(port: u16, ranges: &[(u16, u16)]) -> bool {
    let index = ranges.partition_point(|&(start, _)| start <= port);
    index > 0 && ranges[index - 1].1 >= port
}

/// Domain suffix match on label boundaries.
///
/// `www.example.com` matches `example.com`, but `notexample.com` does not.
/// A suffix that starts with `.` is matched literally.
///
/// The comparison is byte-wise so a non-ASCII UTF-8 name cannot panic on a
/// character boundary. `DomainName` accepts internationalized names, and those
/// names arrive from unauthenticated inbounds.
pub(super) fn matches_suffix(domain: &str, suffix: &str) -> bool {
    let domain = domain.as_bytes();
    let suffix = suffix.as_bytes();
    if domain.len() == suffix.len() {
        return domain.eq_ignore_ascii_case(suffix);
    }
    if domain.len() < suffix.len() {
        return false;
    }
    let start = domain.len() - suffix.len();
    if !domain[start..].eq_ignore_ascii_case(suffix) {
        return false;
    }
    if suffix.starts_with(b".") {
        return true;
    }
    domain[start - 1] == b'.'
}
