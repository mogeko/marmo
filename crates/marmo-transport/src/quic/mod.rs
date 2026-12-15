//! QUIC endpoint, stream, and datagram adapters on `quinn` (ADR-0035).
//!
//! A QUIC endpoint owns one UDP socket and multiplexes connections; each
//! connection multiplexes streams and unreliable datagrams. The adapter is a
//! root connection manager, not a [`Layer`](crate::stream::Layer).
//!
//! Fixed limits are applied here rather than inherited from `quinn` defaults:
//! connection windows, datagram buffers, stream counts, idle timeouts, and the
//! server incoming queue are all bounded.

mod brutal;
mod connection;
mod endpoint;
mod error;
mod obfs;
mod stream;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use quinn::{IdleTimeout, TransportConfig, VarInt};

pub use connection::QuicConnection;
pub use endpoint::{QuicClientEndpoint, QuicServerEndpoint};
pub use error::QuicError;
pub use obfs::ObfsOptions;
pub use stream::{QuicRecvStream, QuicSendStream, QuicStream};

/// Maximum QUIC connections owned by one client endpoint.
const MAX_QUIC_CONNECTIONS: usize = 4;
/// Hard upper bound for an explicit client connection limit.
pub(crate) const MAX_QUIC_CONNECTIONS_LIMIT: usize = 64;
/// Maximum handshake attempts queued by a server endpoint.
const MAX_QUIC_INCOMING: usize = 64;
/// Default handshake deadline.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-protocol QUIC flow-control, stream, datagram, and idle profile.
///
/// Values are chosen to match or exceed the reference implementations
/// (ADR-0059): XHTTP H3 follows Xray defaults, while TUIC and Hysteria2 use
/// MiB-scale windows and the reference 1024-stream/30-second idle envelope.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QuicProfile {
    /// XHTTP over HTTP/3: 128 streams, 2/4/4 MiB windows, 300 s idle.
    XhttpH3,
    /// TUIC v5: 1024 streams, 8/20/20 MiB windows, 30 s idle.
    #[default]
    Tuic,
    /// Hysteria2: 1024 streams, 8/20/20 MiB windows, 30 s idle.
    Hysteria2,
}

impl QuicProfile {
    /// Maximum bidirectional and unidirectional streams per connection.
    #[must_use]
    pub const fn max_streams(self) -> u32 {
        match self {
            Self::XhttpH3 => 128,
            Self::Tuic | Self::Hysteria2 => 1024,
        }
    }

    /// Per-stream receive window in bytes.
    #[must_use]
    pub const fn stream_receive_window(self) -> u32 {
        match self {
            Self::XhttpH3 => 2 * 1024 * 1024,
            Self::Tuic | Self::Hysteria2 => 8 * 1024 * 1024,
        }
    }

    /// Connection-level receive window in bytes.
    #[must_use]
    pub const fn receive_window(self) -> u32 {
        match self {
            Self::XhttpH3 => 4 * 1024 * 1024,
            Self::Tuic | Self::Hysteria2 => 20 * 1024 * 1024,
        }
    }

    /// Connection-level send window in bytes.
    #[must_use]
    pub const fn send_window(self) -> u64 {
        match self {
            Self::XhttpH3 => 4 * 1024 * 1024,
            Self::Tuic | Self::Hysteria2 => 20 * 1024 * 1024,
        }
    }

    /// Datagram send and receive buffer per connection in bytes.
    #[must_use]
    pub const fn datagram_buffer(self) -> usize {
        match self {
            Self::XhttpH3 => 256 * 1024,
            Self::Tuic | Self::Hysteria2 => 1024 * 1024,
        }
    }

    /// Default connection idle timeout.
    #[must_use]
    pub const fn idle_timeout(self) -> Duration {
        match self {
            Self::XhttpH3 => Duration::from_secs(300),
            Self::Tuic | Self::Hysteria2 => Duration::from_secs(30),
        }
    }
}
/// Bytes buffered per not-yet-accepted incoming handshake.
const INCOMING_BUFFER: u64 = 64 * 1024;
/// Bytes buffered for all not-yet-accepted incoming handshakes.
const INCOMING_BUFFER_TOTAL: u64 = 1024 * 1024;
/// Maximum ALPN protocols accepted by the adapter.
const MAX_ALPN_PROTOCOLS: usize = 8;

/// A QUIC congestion controller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QuicCongestion {
    /// CUBIC, the `quinn` default.
    #[default]
    Cubic,
    /// NewReno.
    NewReno,
    /// BBR.
    Bbr,
    /// Fixed-rate, loss-insensitive Brutal-compatible control.
    Brutal,
}

/// Parameters for a QUIC client endpoint.
#[derive(Clone)]
pub struct QuicClientOptions<'a> {
    /// TLS server name; it must match the server certificate.
    pub server_name: &'a str,
    /// ALPN protocols in preference order; at least one is required.
    pub alpn: &'a [String],
    /// Skip certificate verification for a loopback test server.
    pub insecure: bool,
    /// PEM or DER client certificate chain.
    pub client_certificate: Option<&'a str>,
    /// PEM or DER client private key.
    pub client_private_key: Option<&'a str>,
    /// Connection idle timeout; `None` uses 30 seconds.
    pub idle_timeout: Option<Duration>,
    /// Keepalive PING interval; `None` disables it.
    pub keep_alive: Option<Duration>,
    /// Handshake deadline; `None` uses 10 seconds.
    pub handshake_timeout: Option<Duration>,
    /// Congestion controller; `None` uses CUBIC.
    pub congestion: Option<QuicCongestion>,
    /// Shared rate used when `congestion` is `Brutal`; `0` selects BBR.
    pub brutal_rate: Option<Arc<AtomicU64>>,
    /// Optional Hysteria2 Salamander obfuscation.
    pub obfs: Option<ObfsOptions<'a>>,
    /// Per-protocol QUIC bounds profile.
    pub profile: QuicProfile,
}

impl QuicClientOptions<'_> {
    /// Builds client options with TLS verification enabled and default limits.
    #[must_use]
    pub fn new<'a>(server_name: &'a str, alpn: &'a [String]) -> QuicClientOptions<'a> {
        QuicClientOptions {
            server_name,
            alpn,
            insecure: false,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            keep_alive: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            profile: QuicProfile::default(),
        }
    }
}

impl std::fmt::Debug for QuicClientOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicClientOptions")
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("insecure", &self.insecure)
            .field(
                "client_certificate",
                &self.client_certificate.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_private_key",
                &self.client_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("idle_timeout", &self.idle_timeout)
            .field("keep_alive", &self.keep_alive)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("congestion", &self.congestion)
            .field("brutal_rate", &self.brutal_rate)
            .field("obfs", &self.obfs)
            .field("profile", &self.profile)
            .finish()
    }
}

/// Parameters for a QUIC server endpoint.
#[derive(Clone)]
pub struct QuicServerOptions<'a> {
    /// PEM or DER certificate chain, leaf first.
    pub certificate: &'a str,
    /// PEM or DER private key.
    pub private_key: &'a str,
    /// ALPN protocols in server preference order; at least one is required.
    pub alpn: &'a [String],
    /// PEM or DER client-certificate trust anchors.
    pub client_ca: Option<&'a str>,
    /// Client-certificate policy.
    pub client_auth: crate::tls::ClientAuth,
    /// Connection idle timeout; `None` uses 30 seconds.
    pub idle_timeout: Option<Duration>,
    /// Handshake deadline; `None` uses 10 seconds.
    pub handshake_timeout: Option<Duration>,
    /// Congestion controller; `None` uses CUBIC.
    pub congestion: Option<QuicCongestion>,
    /// Shared rate used when `congestion` is `Brutal`; `0` selects BBR.
    pub brutal_rate: Option<Arc<AtomicU64>>,
    /// Optional Hysteria2 Salamander obfuscation.
    pub obfs: Option<ObfsOptions<'a>>,
    /// Per-protocol QUIC bounds profile.
    pub profile: QuicProfile,
}

impl QuicServerOptions<'_> {
    /// Builds server options with client authentication disabled and default
    /// limits.
    #[must_use]
    pub fn new<'a>(
        certificate: &'a str, private_key: &'a str, alpn: &'a [String],
    ) -> QuicServerOptions<'a> {
        QuicServerOptions {
            certificate,
            private_key,
            alpn,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            profile: QuicProfile::default(),
        }
    }
}

impl std::fmt::Debug for QuicServerOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicServerOptions")
            .field("certificate", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("alpn", &self.alpn)
            .field("client_ca", &self.client_ca.as_ref().map(|_| "<redacted>"))
            .field("client_auth", &self.client_auth)
            .field("idle_timeout", &self.idle_timeout)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("congestion", &self.congestion)
            .field("brutal_rate", &self.brutal_rate)
            .field("obfs", &self.obfs)
            .field("profile", &self.profile)
            .finish()
    }
}

fn validate_alpn(alpn: &[String]) -> Result<(), QuicError> {
    if alpn.is_empty() || alpn.len() > MAX_ALPN_PROTOCOLS {
        return Err(QuicError::Alpn);
    }
    if alpn
        .iter()
        .any(|protocol| protocol.is_empty() || protocol.len() > 255)
    {
        return Err(QuicError::Alpn);
    }
    Ok(())
}

fn idle_timeout(value: Duration) -> Result<IdleTimeout, QuicError> {
    if value.is_zero() {
        return Err(QuicError::Config(
            "idle timeout must be greater than zero".into(),
        ));
    }
    IdleTimeout::try_from(value)
        .map_err(|_| QuicError::Config("idle timeout is out of range".into()))
}

fn transport_config(
    value: Option<Duration>, keep_alive: Option<Duration>, congestion: Option<QuicCongestion>,
    brutal_rate: Option<Arc<AtomicU64>>, profile: QuicProfile,
) -> Result<Arc<TransportConfig>, QuicError> {
    let streams = profile.max_streams();
    let datagram_buffer = profile.datagram_buffer();
    let mut config = TransportConfig::default();
    config
        .max_idle_timeout(Some(idle_timeout(
            value.unwrap_or_else(|| profile.idle_timeout()),
        )?))
        .max_concurrent_bidi_streams(VarInt::from_u32(streams))
        .max_concurrent_uni_streams(VarInt::from_u32(streams))
        .stream_receive_window(VarInt::from_u32(profile.stream_receive_window()))
        .receive_window(VarInt::from_u32(profile.receive_window()))
        .send_window(profile.send_window())
        .datagram_receive_buffer_size(Some(datagram_buffer))
        .datagram_send_buffer_size(datagram_buffer)
        .keep_alive_interval(keep_alive);
    let factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
        match congestion.unwrap_or_default() {
            QuicCongestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
            QuicCongestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
            QuicCongestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
            QuicCongestion::Brutal => {
                let rate = brutal_rate.unwrap_or_else(|| Arc::new(AtomicU64::new(0)));
                Arc::new(brutal::BrutalConfig::new(rate))
            }
        };
    config.congestion_controller_factory(factory);
    Ok(Arc::new(config))
}

fn verify_alpn(connection: &quinn::Connection, expected: &[Vec<u8>]) -> Result<(), QuicError> {
    let data = connection.handshake_data().ok_or(QuicError::Alpn)?;
    let data = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| QuicError::Alpn)?;
    let protocol = data.protocol.as_deref().ok_or(QuicError::Alpn)?;
    if expected
        .iter()
        .any(|candidate| candidate.as_slice() == protocol)
    {
        return Ok(());
    }
    connection.close(VarInt::from_u32(0), b"alpn mismatch");
    Err(QuicError::Alpn)
}

#[cfg(test)]
mod tests;
