//! TLS configuration and handshake errors.

use std::io;

use thiserror::Error;

/// Why TLS setup or the handshake failed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsError {
    /// The certificate chain was empty or not PEM/DER.
    #[error("invalid certificate")]
    Certificate,
    /// The private key was empty or not PEM/DER.
    #[error("invalid private key")]
    PrivateKey,
    /// Only one half of the client certificate/key pair was set.
    #[error("client certificate and private key must be set together")]
    ClientAuth,
    /// Client authentication was enabled without trust anchors.
    #[error("client_ca is required when client_auth is enabled")]
    ClientCaRequired,
    /// The SNI value is not a valid DNS name or IP address.
    #[error("invalid TLS server name '{0}'")]
    ServerName(String),
    /// An ALPN protocol name was empty or longer than 255 bytes.
    #[error("invalid ALPN protocol name")]
    AlpnName,
    /// The required ALPN protocol was not selected.
    #[error("required ALPN protocol '{0}' was not negotiated")]
    Alpn(String),
    /// The TLS configuration was rejected.
    #[error("TLS configuration failed: {0}")]
    Config(#[source] rustls::Error),
    /// The client trust anchors were rejected.
    #[error("invalid TLS client CA: {0}")]
    ClientCa(String),
    /// The handshake failed.
    #[error("TLS handshake failed: {0}")]
    Handshake(#[source] io::Error),
    /// The handshake exceeded its configured deadline.
    #[error("TLS handshake timed out")]
    Timeout,
}

impl From<rustls::Error> for TlsError {
    fn from(error: rustls::Error) -> Self {
        Self::Config(error)
    }
}

impl From<io::Error> for TlsError {
    fn from(error: io::Error) -> Self {
        Self::Handshake(error)
    }
}
