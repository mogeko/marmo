//! TLS credential schema values.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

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

fn default_handshake_timeout_s() -> u16 {
    10
}
