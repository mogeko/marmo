//! Protocol-specific schema values.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
/// QUIC congestion controller.
pub enum CongestionControl {
    /// CUBIC.
    #[default]
    Cubic,
    /// NewReno.
    NewReno,
    /// BBR.
    Bbr,
}

/// Hysteria2 congestion controller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Hysteria2Congestion {
    /// BBR.
    #[default]
    Bbr,
    /// CUBIC.
    Cubic,
    /// NewReno.
    NewReno,
    /// Brutal fixed-rate control.
    Brutal,
}

/// Hysteria2 bandwidth in bytes per second.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Bandwidth {
    /// Upload rate; `0` means unknown/unlimited.
    pub up_bps: u64,
    /// Download rate; `0` means unknown/unlimited.
    pub down_bps: u64,
}

/// Hysteria2 masquerade response.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Masquerade {
    /// Response kind: `string` or `provider`.
    #[serde(rename = "type")]
    pub kind: MasqueradeKind,
    /// Inline response body.
    #[serde(default)]
    pub content: String,
    /// HTTP status code.
    #[serde(default = "default_masquerade_status")]
    pub status_code: u16,
    /// Response headers.
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
}

impl Default for Masquerade {
    fn default() -> Self {
        Self {
            kind: MasqueradeKind::String,
            content: String::new(),
            status_code: 200,
            headers: std::collections::BTreeMap::new(),
        }
    }
}

fn default_masquerade_status() -> u16 {
    200
}

/// Hysteria2 masquerade kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MasqueradeKind {
    /// Inline static response.
    #[default]
    String,
    /// Embedder-supplied response provider.
    Provider,
}

/// Hysteria2 packet obfuscation kind.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObfsKind {
    /// Salamander key/salt packet wrapper.
    #[default]
    Salamander,
}

/// TUIC UDP carriage mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpRelayMode {
    /// Unreliable QUIC datagrams.
    #[default]
    Native,
    /// Reliable QUIC unidirectional streams.
    Quic,
}
