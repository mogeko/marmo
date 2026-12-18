//! Rule compilation and route-target resolution.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use marmo_net::{Cidr, DomainName};
use thiserror::Error;

use super::action::{Action, OutboundId, RejectReason};
use super::metadata::Metadata;
use super::rule::CompiledRule;
use crate::config::Config;
use crate::provider::ruleset::{DomainSet, IpSet, RuleSets};

/// A compiled rule list and its final action.
pub struct Router {
    rules: Vec<CompiledRule>,
    final_action: Action,
    needs_process: bool,
}

impl fmt::Debug for Router {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Router")
            .field("rules", &self.rules.len())
            .field("final_action", &self.final_action)
            .field("needs_process", &self.needs_process)
            .finish()
    }
}

impl Router {
    /// Compiles every rule and resolves outbound tags to ids.
    ///
    /// Rule sets referenced by `domain_set` or `geoip` are missing from an
    /// empty registry, so configs that use them need
    /// [`Router::compile_with_sets`].
    ///
    /// # Examples
    ///
    /// ```
    /// use marmo::config::Config;
    /// use marmo::routing::Router;
    ///
    /// let config = Config::from_json(r#"{ "route": { "final": "direct" } }"#)?;
    /// let _router = Router::compile(&config)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn compile(config: &Config) -> Result<Self, RoutingError> {
        Self::compile_with_sets(config, &RuleSets::default())
    }

    /// Compiles every rule against the supplied rule-set registry.
    pub fn compile_with_sets(config: &Config, sets: &RuleSets) -> Result<Self, RoutingError> {
        let mut outbounds = HashMap::with_capacity(config.outbounds().len());
        for (index, outbound) in config.outbounds().iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| RoutingError::TooManyOutbounds)?;
            outbounds.insert(outbound.tag(), OutboundId::from_index(index));
        }

        let mut rules = Vec::with_capacity(config.inner.route.rules.len());
        let mut needs_process = false;
        for (index, rule) in config.inner.route.rules.iter().enumerate() {
            let path = format!("route.rules[{index}]");
            let cidrs = compile_cidrs(rule.ip_cidr.as_deref(), &path)?;
            let process_names = compile_values(rule.process_name.as_deref());
            let process_paths = compile_values(rule.process_path.as_deref());
            needs_process |= !process_names.is_empty() || !process_paths.is_empty();
            rules.push(CompiledRule {
                domains: compile_domains(rule.domain.as_deref()),
                suffixes: compile_domains(rule.domain_suffix.as_deref()),
                keywords: compile_keywords(
                    rule.domain_keyword.as_deref(),
                    &format!("{path}.domain_keyword"),
                )?,
                domain_sets: compile_domain_sets(rule.domain_set.as_deref(), &path, sets)?,
                cidrs,
                ip_sets: compile_ip_sets(rule.geoip.as_deref(), &path, sets)?,
                ports: rule.port.clone().unwrap_or_default(),
                port_ranges: compile_port_ranges(rule.port_range.as_deref()),
                network: rule.network,
                inbounds: compile_values(rule.inbound.as_deref()),
                process_names,
                process_paths,
                action: compile_action(&rule.outbound, format!("{path}.outbound"), &outbounds)?,
            });
        }

        let final_action = compile_action(
            &config.inner.route.final_outbound,
            "route.final".into(),
            &outbounds,
        )?;
        Ok(Self {
            rules,
            final_action,
            needs_process,
        })
    }

    /// Returns true when any rule has a process matcher.
    #[must_use]
    pub fn needs_process(&self) -> bool {
        self.needs_process
    }

    /// Returns the first matching action, or the final action.
    #[must_use]
    pub fn route(&self, metadata: &Metadata<'_>) -> Action {
        self.route_with_match(metadata).0
    }

    /// Returns the selected action and whether a configured rule matched.
    #[must_use]
    pub(crate) fn route_with_match(&self, metadata: &Metadata<'_>) -> (Action, bool) {
        self.rules
            .iter()
            .find(|rule| rule.matches(metadata))
            .map_or((self.final_action, false), |rule| (rule.action, true))
    }
}

fn compile_domains(values: Option<&[String]>) -> Vec<Box<str>> {
    values
        .unwrap_or(&[])
        .iter()
        .map(|value| Box::<str>::from(canonical_domain(value)))
        .collect()
}

fn canonical_domain(value: &str) -> String {
    let (prefix, body) = match value.strip_prefix('.') {
        Some(body) => (".", body),
        None => ("", value),
    };
    match DomainName::parse(body) {
        Ok(name) => format!("{prefix}{name}"),
        // Config validation owns rejection; keep a stable fallback for a
        // provider-visible value that is not a full domain name.
        Err(_) => value.to_ascii_lowercase(),
    }
}

fn compile_keywords(
    values: Option<&[String]>, path: &str,
) -> Result<Option<AhoCorasick>, RoutingError> {
    let Some(values) = values.filter(|values| !values.is_empty()) else {
        return Ok(None);
    };
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(values.iter().map(String::as_str))
        .map(Some)
        .map_err(|error| RoutingError::Keyword {
            path: path.to_owned(),
            reason: error.to_string(),
        })
}

fn compile_domain_sets(
    values: Option<&[String]>, path: &str, sets: &RuleSets,
) -> Result<Vec<Arc<dyn DomainSet>>, RoutingError> {
    let mut compiled = Vec::with_capacity(values.map_or(0, <[String]>::len));
    for (index, tag) in values.unwrap_or(&[]).iter().enumerate() {
        let set = sets
            .domain(tag)
            .cloned()
            .ok_or_else(|| RoutingError::UnknownDomainSet {
                path: format!("{path}.domain_set[{index}]"),
                tag: tag.clone(),
            })?;
        compiled.push(set);
    }
    Ok(compiled)
}

fn compile_ip_sets(
    values: Option<&[String]>, path: &str, sets: &RuleSets,
) -> Result<Vec<Arc<dyn IpSet>>, RoutingError> {
    let mut compiled = Vec::with_capacity(values.map_or(0, <[String]>::len));
    for (index, tag) in values.unwrap_or(&[]).iter().enumerate() {
        let set = sets
            .ip(tag)
            .cloned()
            .ok_or_else(|| RoutingError::UnknownIpSet {
                path: format!("{path}.geoip[{index}]"),
                tag: tag.clone(),
            })?;
        compiled.push(set);
    }
    Ok(compiled)
}

fn compile_port_ranges(values: Option<&[[u16; 2]]>) -> Vec<(u16, u16)> {
    let mut ranges: Vec<(u16, u16)> = values
        .unwrap_or(&[])
        .iter()
        .map(|&[start, end]| (start, end))
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn compile_values(values: Option<&[String]>) -> Vec<Box<str>> {
    values
        .unwrap_or(&[])
        .iter()
        .map(|value| Box::<str>::from(value.as_str()))
        .collect()
}

fn compile_cidrs(values: Option<&[String]>, path: &str) -> Result<Vec<Cidr>, RoutingError> {
    let mut cidrs = Vec::with_capacity(values.map_or(0, <[String]>::len));
    for (index, value) in values.unwrap_or(&[]).iter().enumerate() {
        let cidr = Cidr::parse(value).map_err(|_| RoutingError::InvalidCidr {
            path: format!("{path}.ip_cidr[{index}]"),
            value: value.clone(),
        })?;
        cidrs.push(cidr);
    }
    Ok(cidrs)
}

fn compile_action(
    tag: &str, path: String, outbounds: &HashMap<&str, OutboundId>,
) -> Result<Action, RoutingError> {
    match tag {
        "direct" => Ok(Action::Direct),
        "reject" => Ok(Action::Reject(RejectReason::Rule)),
        _ => outbounds
            .get(tag)
            .copied()
            .map(Action::Route)
            .ok_or_else(|| RoutingError::UnknownOutbound {
                path,
                tag: tag.to_string(),
            }),
    }
}

/// Why a rule set could not be compiled.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RoutingError {
    /// A rule or the final action names a tag that does not exist.
    #[error("route target at {path} is unknown: {tag}")]
    UnknownOutbound {
        /// Field path, for example `route.rules[0].outbound`.
        path: String,
        /// The unresolved tag.
        tag: String,
    },
    /// A CIDR string was invalid.
    #[error("invalid CIDR at {path}: {value}")]
    InvalidCidr {
        /// Field path, for example `route.rules[0].ip_cidr[1]`.
        path: String,
        /// The rejected value.
        value: String,
    },
    /// A `domain_set` tag was not registered.
    #[error("unknown domain set at {path}: {tag}")]
    UnknownDomainSet {
        /// Field path, for example `route.rules[0].domain_set[1]`.
        path: String,
        /// The unresolved tag.
        tag: String,
    },
    /// A `geoip` tag was not registered.
    #[error("unknown IP set at {path}: {tag}")]
    UnknownIpSet {
        /// Field path, for example `route.rules[0].geoip[0]`.
        path: String,
        /// The unresolved tag.
        tag: String,
    },
    /// A keyword automaton could not be built.
    #[error("invalid keyword rule at {path}: {reason}")]
    Keyword {
        /// Field path, for example `route.rules[0].domain_keyword`.
        path: String,
        /// Why the automaton was rejected.
        reason: String,
    },
    /// The outbound table exceeds the `u32` id space.
    #[error("too many outbounds for a u32 id")]
    TooManyOutbounds,
}
