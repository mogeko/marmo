//! Stream transport and mux schema values.

use std::fmt;
#[cfg(any(feature = "http2", feature = "http3", test))]
use std::time::Duration;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Opt-in sniffing of the first stream bytes before routing.
///
/// Sniffing fills the routing domain when the inbound protocol supplied only an
/// IP destination. An inbound-provided domain always wins. The buffered bytes
/// are replayed to the relay unchanged.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sniffing {
    /// Whether this inbound sniffs before routing.
    pub enabled: bool,
    /// Protocols to inspect; defaults to all supported protocols.
    pub protocols: Option<Vec<SniffProtocol>>,
}

/// A stream protocol the sniffer recognises.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SniffProtocol {
    /// TLS `ClientHello` server name.
    Tls,
    /// HTTP/1 request `Host` header.
    Http,
    /// HTTP/2 request `:authority` (plaintext HTTP/2).
    Http2,
}

/// XHTTP stream shape.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    /// Clients use `packet-up`; servers accept all three modes.
    #[default]
    Auto,
    /// One request carries both directions.
    StreamOne,
    /// One upload POST and one download GET.
    StreamUp,
    /// Sequential upload POSTs and one download GET.
    PacketUp,
}

/// XMUX integer range, matching Xray's `Int32Range` JSON shape.
///
/// The accepted forms are an integer (`3`) or a `"from-to"` string
/// (`"1-3"`). Bounds are swapped when `from > to`, as in Xray. Sampling uses
/// an exclusive upper bound unless the two bounds are equal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XmuxRange {
    from: u32,
    to: u32,
}

impl XmuxRange {
    /// Builds an exact value.
    #[must_use]
    pub const fn exact(value: u32) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    /// Builds a normalized range.
    #[must_use]
    pub const fn range(from: u32, to: u32) -> Self {
        if from <= to {
            Self { from, to }
        } else {
            Self { from: to, to: from }
        }
    }

    /// Lower bound.
    #[must_use]
    pub const fn from(self) -> u32 {
        self.from
    }

    /// Upper bound; exclusive when sampling unless it equals [`Self::from`].
    #[must_use]
    pub const fn to(self) -> u32 {
        self.to
    }

    pub(crate) const fn is_zero(self) -> bool {
        self.from == 0 && self.to == 0
    }

    /// Samples one value with Xray's `RandBetween` semantics.
    #[cfg(any(feature = "http2", feature = "http3", test))]
    pub(crate) fn sample(self) -> u32 {
        if self.from == self.to {
            return self.from;
        }
        let span = self.to - self.from;
        let mut bytes = [0_u8; 4];
        getrandom::fill(&mut bytes)
            .map(|()| self.from + u32::from_le_bytes(bytes) % span)
            .unwrap_or(self.from)
    }
}

fn parse_xmux_range(text: &str) -> Result<XmuxRange, &'static str> {
    let Some((from, to)) = text.split_once('-') else {
        let value = text.parse::<u32>().map_err(|_| "invalid XMUX range")?;
        return Ok(XmuxRange::exact(value));
    };
    if to.contains('-') {
        return Err("invalid XMUX range");
    }
    let from = from.parse::<u32>().map_err(|_| "invalid XMUX range")?;
    let to = to.parse::<u32>().map_err(|_| "invalid XMUX range")?;
    Ok(XmuxRange::range(from, to))
}

impl<'de> Deserialize<'de> for XmuxRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RangeVisitor;

        impl Visitor<'_> for RangeVisitor {
            type Value = XmuxRange;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an integer or a \"from-to\" string")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                u32::try_from(value)
                    .map(XmuxRange::exact)
                    .map_err(|_| E::custom("XMUX range is out of bounds"))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value < 0 {
                    return Err(E::custom("XMUX range must be non-negative"));
                }
                u32::try_from(value)
                    .map(XmuxRange::exact)
                    .map_err(|_| E::custom("XMUX range is out of bounds"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_xmux_range(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(RangeVisitor)
    }
}

impl Serialize for XmuxRange {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if self.from == self.to {
            serializer.serialize_u32(self.from)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.from, self.to))
        }
    }
}

/// XHTTP XMUX connection-reuse policy for an outbound.
///
/// The JSON keys match Xray's `xmux` object. A missing value keeps the
/// reference default; see ADR-0047.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Xmux {
    /// Physical connection target or range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<XmuxRange>,
    /// Concurrent proxy sessions per physical connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<XmuxRange>,
    /// Sessions served by a connection before retirement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c_max_reuse_times: Option<XmuxRange>,
    /// HTTP requests carried by a connection before retirement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_max_request_times: Option<XmuxRange>,
    /// Connection age in seconds before retirement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_max_reusable_secs: Option<XmuxRange>,
    /// Keepalive interval in seconds; `0` uses the transport default and a
    /// negative value disables keepalive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_keep_alive_period: Option<i32>,
}

impl Xmux {
    pub(crate) fn is_zero(self) -> bool {
        self.max_connections.is_none_or(XmuxRange::is_zero)
            && self.max_concurrency.is_none_or(XmuxRange::is_zero)
            && self.c_max_reuse_times.is_none_or(XmuxRange::is_zero)
            && self.h_max_request_times.is_none_or(XmuxRange::is_zero)
            && self.h_max_reusable_secs.is_none_or(XmuxRange::is_zero)
            && self.h_keep_alive_period.is_none_or(|value| value == 0)
    }
}

/// Resolved XMUX policy after Xray's defaults are applied.
///
/// `max_connections` and `max_concurrency` stay ranges because Xray samples
/// them once per outbound. The per-connection fields stay ranges too and are
/// sampled when a connection is created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct XmuxPolicy {
    pub(crate) max_connections: XmuxRange,
    pub(crate) max_concurrency: Option<XmuxRange>,
    pub(crate) c_max_reuse_times: Option<XmuxRange>,
    pub(crate) h_max_request_times: Option<XmuxRange>,
    pub(crate) h_max_reusable_secs: Option<XmuxRange>,
    pub(crate) h_keep_alive_period: i32,
}

impl XmuxPolicy {
    /// Applies Xray's defaults when the whole object is zero or absent.
    pub(crate) fn resolve(xmux: Option<Xmux>) -> Self {
        match xmux {
            None => Self::defaults(),
            Some(xmux) if xmux.is_zero() => Self::defaults(),
            Some(xmux) => Self {
                max_connections: xmux.max_connections.unwrap_or_else(|| XmuxRange::exact(0)),
                max_concurrency: xmux.max_concurrency.filter(|range| range.to() > 0),
                c_max_reuse_times: xmux.c_max_reuse_times.filter(|range| range.to() > 0),
                h_max_request_times: xmux.h_max_request_times.filter(|range| range.to() > 0),
                h_max_reusable_secs: xmux.h_max_reusable_secs.filter(|range| range.to() > 0),
                h_keep_alive_period: xmux.h_keep_alive_period.unwrap_or(0),
            },
        }
    }

    fn defaults() -> Self {
        Self {
            max_connections: XmuxRange::exact(3),
            max_concurrency: None,
            c_max_reuse_times: None,
            h_max_request_times: Some(XmuxRange::range(600, 900)),
            h_max_reusable_secs: Some(XmuxRange::range(1800, 3000)),
            h_keep_alive_period: 0,
        }
    }

    /// H2 keepalive; `0` uses Xray's 45-second default.
    #[cfg(any(feature = "http2", test))]
    pub(crate) fn h2_keep_alive(self) -> Option<Duration> {
        match self.h_keep_alive_period {
            0 => Some(Duration::from_secs(45)),
            value if value < 0 => None,
            value => u64::try_from(value).ok().map(Duration::from_secs),
        }
    }

    /// H3 keepalive; `0` uses Xray's 10-second default.
    #[cfg(any(feature = "http3", test))]
    pub(crate) fn h3_keep_alive(self) -> Option<Duration> {
        match self.h_keep_alive_period {
            0 => Some(Duration::from_secs(10)),
            value if value < 0 => None,
            value => u64::try_from(value).ok().map(Duration::from_secs),
        }
    }

    /// Samples the configured connection target; `0` means no target.
    #[cfg(any(feature = "http2", feature = "http3", test))]
    pub(crate) fn sample_connections(self) -> u32 {
        self.max_connections.sample()
    }

    /// Samples the per-connection session cap; `0` means no XMUX cap.
    #[cfg(any(feature = "http2", feature = "http3", test))]
    pub(crate) fn sample_concurrency(self) -> u32 {
        self.max_concurrency.map(XmuxRange::sample).unwrap_or(0)
    }
}

/// L7 stream transport carried between the protocol and TLS/TCP.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StreamTransport {
    /// Transport network.
    pub network: StreamNetwork,
    /// XHTTP stream mode.
    pub mode: Option<XhttpMode>,
    /// HTTP path; must start with `/`.
    pub path: String,
    /// HTTP `Host`/`:authority` for outbounds.
    pub host: Option<String>,
    /// gRPC service name; the method path is `/{service_name}/Tun` or
    /// `/{service_name}/TunMulti`.
    pub service_name: Option<String>,
    /// Select the gRPC `TunMulti` method and `MultiHunk` framing on outbounds.
    pub multi_mode: bool,
    /// WebSocket permessage-deflate.
    pub compression: bool,
    /// WebSocket subprotocols in preference order.
    pub subprotocols: Option<Vec<String>>,
    /// Allowed browser origins for a WebSocket inbound; empty keeps `Any`.
    pub origins: Option<Vec<String>>,
    /// XHTTP XMUX reuse policy; outbound only.
    pub xmux: Option<Xmux>,
}

impl Default for StreamTransport {
    fn default() -> Self {
        Self {
            network: StreamNetwork::Tcp,
            mode: None,
            path: "/".into(),
            host: None,
            service_name: None,
            multi_mode: false,
            compression: false,
            subprotocols: None,
            origins: None,
            xmux: None,
        }
    }
}

/// L7 stream network.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamNetwork {
    /// Plain TCP.
    Tcp,
    /// RFC 6455 WebSocket.
    Ws,
    /// HTTP/2 stream (PUT on the client per ADR-0022).
    H2,
    /// gRPC messages over HTTP/2 (ADR-0038).
    Grpc,
    /// XHTTP over HTTP/2 or HTTP/3 (ADR-0039, ADR-0040, ADR-0041).
    Xhttp,
}

/// How an outbound reuses physical connections (ADR-0044).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MuxMode {
    /// No protocol mux. HTTP/2 and gRPC transports still pool their streams.
    Off,
    /// Pick the first implemented compatible carrier.
    #[default]
    Auto,
    /// Force Mux.Cool.
    Protocol,
    /// Force an HTTP/2 or gRPC carrier.
    Transport,
}

/// How one UDP association is carried (ADR-0044).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MuxUdp {
    /// Pick `mux` with protocol mode and `stream` otherwise.
    #[default]
    Auto,
    /// One fixed-target UDP association per stream.
    Stream,
    /// VLESS's single-target Mux.Cool subset.
    Xudp,
    /// Full Mux.Cool UDP sessions with per-datagram targets.
    Mux,
}

/// Connection reuse and UDP carriage for VLESS and VMess (ADR-0044).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mux {
    /// Connection reuse policy.
    pub mode: MuxMode,
    /// UDP carriage policy.
    pub udp: MuxUdp,
}
