//! Shared configuration schema values.

use std::fmt;
use std::time::Duration;

use marmo_net::Network;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

/// Global limits as they appear in JSON (seconds).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Maximum accepted TCP streams; `0` rejects all.
    pub max_connections: u32,
    /// Absolute deadline from accept through the protocol handshake.
    pub handshake_timeout_s: u16,
    /// Activity-based idle timeout; `0` disables it.
    pub idle_timeout_s: u32,
    /// Grace after the client uplink closes; `0` closes immediately.
    pub uplink_only_s: u32,
    /// Grace after the remote downlink closes; `0` closes immediately.
    pub downlink_only_s: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            handshake_timeout_s: 10,
            idle_timeout_s: 300,
            uplink_only_s: 1,
            downlink_only_s: 1,
        }
    }
}

/// Bounds for the injected process resolver.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Process {
    /// Cache entry lifetime in seconds; `0` disables the library cache.
    pub cache_ttl_s: u16,
    /// Maximum cache entries; `0` disables the library cache.
    pub cache_capacity: u16,
    /// Maximum wait for one resolver call in milliseconds.
    pub lookup_timeout_ms: u16,
    /// Maximum concurrent resolver calls.
    pub max_inflight: u16,
}

impl Default for Process {
    fn default() -> Self {
        Self {
            cache_ttl_s: 5,
            cache_capacity: 1024,
            lookup_timeout_ms: 50,
            max_inflight: 64,
        }
    }
}

/// DNS resolver configuration.
///
/// The DNS subsystem and this configuration are inert unless the `dns` Cargo
/// feature is enabled. With the feature enabled, `None` keeps the system
/// resolver and `Some` installs the configured cache and upstreams.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    /// Preferred upstream servers, tried first.
    pub servers: Vec<DnsServer>,
    /// Servers tried only after every preferred server fails.
    pub fallback: Vec<DnsServer>,
    /// Total deadline for one lookup across both tiers.
    pub timeout_ms: u16,
    /// Maximum concurrent upstream lookups.
    pub max_inflight: u16,
    /// Maximum cache entries; `0` disables the library cache.
    pub cache_capacity: u16,
    /// Lower bound applied to a positive answer's TTL.
    pub min_ttl_s: u32,
    /// Upper bound applied to a positive answer's TTL.
    pub max_ttl_s: u32,
    /// Cache lifetime for NXDOMAIN/NODATA; `0` disables negative caching.
    pub negative_ttl_s: u16,
    /// TLS trust configuration for DoT/DoH servers.
    pub tls: Option<DnsTls>,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            fallback: Vec::new(),
            timeout_ms: 5000,
            max_inflight: 64,
            cache_capacity: 1024,
            min_ttl_s: 0,
            max_ttl_s: 3600,
            negative_ttl_s: 30,
            tls: None,
        }
    }
}

/// One configured DNS upstream.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsServer {
    /// Transport protocol.
    pub protocol: DnsProtocol,
    /// Literal `IP:port` address; hostnames are rejected.
    pub address: String,
    /// TLS server name for `tls`/`https`; defaults to the address literal.
    #[serde(default)]
    pub server_name: Option<String>,
    /// HTTP path for `https`; defaults to `/dns-query`.
    #[serde(default)]
    pub path: Option<String>,
}

/// DNS upstream transport.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProtocol {
    /// Plaintext DNS over UDP.
    Udp,
    /// Plaintext DNS over TCP.
    Tcp,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS (HTTP/2).
    Https,
}

/// TLS trust configuration for DNS servers.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTls {
    /// Inline PEM trust anchors; replaces platform roots when present.
    pub ca: Option<String>,
}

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
    pub(crate) fn h2_keep_alive(self) -> Option<Duration> {
        match self.h_keep_alive_period {
            0 => Some(Duration::from_secs(45)),
            value if value < 0 => None,
            value => u64::try_from(value).ok().map(Duration::from_secs),
        }
    }

    /// H3 keepalive; `0` uses Xray's 10-second default.
    pub(crate) fn h3_keep_alive(self) -> Option<Duration> {
        match self.h_keep_alive_period {
            0 => Some(Duration::from_secs(10)),
            value if value < 0 => None,
            value => u64::try_from(value).ok().map(Duration::from_secs),
        }
    }

    /// Samples the configured connection target; `0` means no target.
    pub(crate) fn sample_connections(self) -> u32 {
        self.max_connections.sample()
    }

    /// Samples the per-connection session cap; `0` means no XMUX cap.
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

/// QUIC congestion controller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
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

/// Inbound TLS termination.
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InboundTls {
    /// Inline PEM certificate chain, leaf first (ADR-0023).
    pub certificate: String,
    /// Inline PEM ECDSA/Ed25519 private key (ADR-0023).
    pub private_key: String,
    /// ALPN protocols in server preference order.
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    /// Inline PEM client-certificate trust anchors (ADR-0023).
    #[serde(default)]
    pub client_ca: Option<String>,
    /// Whether a client certificate is requested and verified.
    #[serde(default)]
    pub client_auth: ClientAuth,
    /// TLS handshake deadline.
    #[serde(default = "default_handshake_timeout_s")]
    pub handshake_timeout_s: u16,
}

impl Drop for InboundTls {
    fn drop(&mut self) {
        self.certificate.zeroize();
        self.private_key.zeroize();
        if let Some(ca) = self.client_ca.as_mut() {
            ca.zeroize();
        }
    }
}

/// Client-certificate policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// No client certificate.
    #[default]
    None,
    /// Request a certificate and verify it if present.
    Optional,
    /// Require and verify a client certificate.
    Required,
}

/// VMess body cipher.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub enum VmessSecurity {
    /// AES-128-GCM.
    #[default]
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    /// ChaCha20-Poly1305.
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

/// Outbound TLS settings.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// SNI override.
    #[serde(default)]
    pub sni: Option<String>,
    /// Skip certificate verification for a loopback test server.
    ///
    /// Validation rejects this for any non-loopback server; use a trusted
    /// certificate or a private CA instead.
    #[serde(default)]
    pub insecure: bool,
    /// ALPN protocols in client preference order.
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    /// Require the server to select this protocol.
    #[serde(default)]
    pub required_alpn: Option<String>,
    /// Inline PEM client certificate chain (ADR-0023).
    #[serde(default)]
    pub client_certificate: Option<String>,
    /// Inline PEM client private key (ADR-0023).
    #[serde(default)]
    pub client_private_key: Option<String>,
    /// TLS handshake deadline.
    #[serde(default = "default_handshake_timeout_s")]
    pub handshake_timeout_s: u16,
}

impl Default for Tls {
    fn default() -> Self {
        Self {
            sni: None,
            insecure: false,
            alpn: None,
            required_alpn: None,
            client_certificate: None,
            client_private_key: None,
            handshake_timeout_s: 10,
        }
    }
}

impl fmt::Debug for Tls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls")
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("alpn", &self.alpn)
            .field("required_alpn", &self.required_alpn)
            .field(
                "client_certificate",
                &self.client_certificate.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_private_key",
                &self.client_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("handshake_timeout_s", &self.handshake_timeout_s)
            .finish()
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        if let Some(certificate) = self.client_certificate.as_mut() {
            certificate.zeroize();
        }
        if let Some(key) = self.client_private_key.as_mut() {
            key.zeroize();
        }
    }
}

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

fn default_handshake_timeout_s() -> u16 {
    10
}

fn default_health_interval_s() -> u16 {
    30
}

fn default_health_timeout_s() -> u16 {
    5
}
