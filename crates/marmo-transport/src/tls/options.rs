//! TLS option types and platform policy.

use std::sync::Arc;
use std::time::Duration;

/// Whether the server requests and verifies client certificates.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientAuth {
    /// Do not request a client certificate.
    #[default]
    None,
    /// Request a certificate and verify it when present.
    Optional,
    /// Require a verified client certificate.
    Required,
}

/// Parameters for a TLS client.
#[derive(Clone, Copy, Default)]
pub struct TlsClientOptions<'a> {
    /// SNI name or IP address; must match the server certificate.
    pub server_name: &'a str,
    /// ALPN protocols in preference order.
    pub alpn: &'a [String],
    /// Fail the handshake unless the server selects this ALPN protocol.
    pub required_alpn: Option<&'a str>,
    /// Skip certificate verification for a loopback test server.
    ///
    /// `Instance` rejects this in config for a non-loopback server.
    pub insecure: bool,
    /// PEM or DER client certificate chain.
    pub client_certificate: Option<&'a str>,
    /// PEM or DER client private key.
    pub client_private_key: Option<&'a str>,
    /// Optional handshake deadline; `None` leaves it to the caller.
    pub handshake_timeout: Option<Duration>,
}

/// Parameters for a TLS server.
#[derive(Clone, Copy)]
pub struct TlsServerOptions<'a> {
    /// PEM or DER certificate chain, leaf first.
    pub certificate: &'a str,
    /// PEM or DER private key.
    pub private_key: &'a str,
    /// ALPN protocols in server preference order.
    pub alpn: &'a [String],
    /// PEM or DER client-certificate trust anchors.
    pub client_ca: Option<&'a str>,
    /// Client-certificate policy.
    pub client_auth: ClientAuth,
    /// Optional handshake deadline; `None` leaves it to the caller.
    pub handshake_timeout: Option<Duration>,
}

impl std::fmt::Debug for TlsClientOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClientOptions")
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("required_alpn", &self.required_alpn)
            .field("insecure", &self.insecure)
            .field(
                "client_certificate",
                &self.client_certificate.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_private_key",
                &self.client_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl std::fmt::Debug for TlsServerOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerOptions")
            .field("certificate", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("alpn", &self.alpn)
            .field("client_ca", &self.client_ca.as_ref().map(|_| "<redacted>"))
            .field("client_auth", &self.client_auth)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

/// Callback invoked when a TLS handshake exceeds its local timeout.
pub type TimeoutObserver = Arc<dyn Fn() + Send + Sync>;
