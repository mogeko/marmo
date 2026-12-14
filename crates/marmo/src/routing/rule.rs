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

        if !self.domains.is_empty() {
            let Some(domain) = domain else {
                return false;
            };
            if !self
                .domains
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(domain))
            {
                return false;
            }
        }

        if !self.suffixes.is_empty() {
            let Some(domain) = domain else {
                return false;
            };
            if !self
                .suffixes
                .iter()
                .any(|suffix| matches_suffix(domain, suffix))
            {
                return false;
            }
        }

        if let Some(keywords) = self.keywords.as_ref() {
            let Some(domain) = domain else {
                return false;
            };
            if !keywords.is_match(domain) {
                return false;
            }
        }

        if !self.domain_sets.is_empty() {
            let Some(domain) = domain else {
                return false;
            };
            // `DomainSet` is documented as receiving an ASCII-lowercased,
            // trailing-dot-free name. Network metadata already satisfies that,
            // but `Metadata` is public; normalize only when needed.
            let domain = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Cow::Owned(domain.to_ascii_lowercase())
            } else {
                Cow::Borrowed(domain)
            };
            if !self
                .domain_sets
                .iter()
                .any(|set| set.contains(domain.as_ref()))
            {
                return false;
            }
        }

        if !self.cidrs.is_empty() {
            let Some(address) = metadata.destination.ip() else {
                return false;
            };
            if !self.cidrs.iter().any(|cidr| cidr.contains(address)) {
                return false;
            }
        }

        if !self.ip_sets.is_empty() {
            let Some(address) = metadata.destination.ip() else {
                return false;
            };
            if !self.ip_sets.iter().any(|set| set.contains(address)) {
                return false;
            }
        }

        if !self.ports.is_empty() && !self.ports.contains(&metadata.destination.port()) {
            return false;
        }

        if !self.port_ranges.is_empty()
            && !port_in_ranges(metadata.destination.port(), &self.port_ranges)
        {
            return false;
        }

        if let Some(network) = self.network
            && network != metadata.network
        {
            return false;
        }

        if !self.inbounds.is_empty() {
            let Some(inbound) = metadata.inbound else {
                return false;
            };
            if !self
                .inbounds
                .iter()
                .any(|expected| expected.as_ref() == inbound)
            {
                return false;
            }
        }

        if !self.process_names.is_empty() || !self.process_paths.is_empty() {
            let Some(process) = metadata.process.as_ref() else {
                return false;
            };
            if !self.process_names.is_empty() {
                let Some(name) = process.name() else {
                    return false;
                };
                if !self
                    .process_names
                    .iter()
                    .any(|expected| expected.as_ref() == name)
                {
                    return false;
                }
            }
            if !self.process_paths.is_empty() {
                let Some(path) = process.path() else {
                    return false;
                };
                if !self
                    .process_paths
                    .iter()
                    .any(|expected| expected.as_ref() == path)
                {
                    return false;
                }
            }
        }
        true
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
