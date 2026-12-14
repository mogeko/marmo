//! Route, rule, and selector schema values.

use marmo_net::Network;
use serde::{Deserialize, Serialize};

/// Selector strategy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// First node, advance on failure.
    Fallback,
    /// Lowest EWMA latency.
    LeastLatency,
    /// Fixed node.
    Manual,
    /// Uniform random.
    Random,
    /// Rotate per connection.
    RoundRobin,
}

/// Selector health check.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// `host:port` probed with TCP connect.
    pub target: String,
    /// Probe interval.
    #[serde(default = "default_health_interval_s")]
    pub interval_s: u16,
    /// Probe timeout.
    #[serde(default = "default_health_timeout_s")]
    pub timeout_s: u16,
}

/// Routing rules and the final action.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Route {
    /// Ordered rules; first match wins.
    pub rules: Vec<Rule>,
    /// Action when no rule matches.
    #[serde(rename = "final")]
    pub final_outbound: String,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            final_outbound: "direct".into(),
        }
    }
}

/// One routing rule: all matchers are ANDed.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Exact domain matches.
    #[serde(default)]
    pub domain: Option<Vec<String>>,
    /// Domain suffix matches.
    #[serde(default)]
    pub domain_suffix: Option<Vec<String>>,
    /// Domain keyword matches.
    #[serde(default)]
    pub domain_keyword: Option<Vec<String>>,
    /// Domain set tags.
    #[serde(default)]
    pub domain_set: Option<Vec<String>>,
    /// CIDR matches.
    #[serde(default)]
    pub ip_cidr: Option<Vec<String>>,
    /// IP set tags.
    #[serde(default)]
    pub geoip: Option<Vec<String>>,
    /// Destination port matches.
    #[serde(default)]
    pub port: Option<Vec<u16>>,
    /// Destination port ranges as inclusive `[start, end]` pairs.
    #[serde(default)]
    pub port_range: Option<Vec<[u16; 2]>>,
    /// Transport network.
    #[serde(default)]
    pub network: Option<Network>,
    /// Inbound tags.
    #[serde(default)]
    pub inbound: Option<Vec<String>>,
    /// Process executable names.
    #[serde(default)]
    pub process_name: Option<Vec<String>>,
    /// Process executable paths.
    #[serde(default)]
    pub process_path: Option<Vec<String>>,
    /// Outbound tag selected on match.
    pub outbound: String,
}

fn default_health_interval_s() -> u16 {
    30
}

fn default_health_timeout_s() -> u16 {
    5
}
