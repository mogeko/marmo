//! TLS 1.3 client adapter.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;

use super::error::TlsError;
use super::options::{TimeoutObserver, TlsClientOptions};
use super::pem::{parse_alpn, parse_certificates, parse_private_key};
use crate::stream::{BoxFuture, BoxStream, Layer, LayerError};

/// A TLS client with a fixed configuration; clone the `Arc` to share it.
#[derive(Clone)]
pub struct TlsClient {
    pub(super) connector: TlsConnector,
    pub(super) server_name: ServerName<'static>,
    pub(super) required_alpn: Option<Vec<u8>>,
    pub(super) handshake_timeout: Option<Duration>,
    pub(super) timeout_observer: Option<TimeoutObserver>,
}

impl std::fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClient")
            .field("server_name", &self.server_name)
            .field("required_alpn", &self.required_alpn)
            .finish_non_exhaustive()
    }
}

impl TlsClient {
    /// Builds a TLS 1.3 client from config values.
    pub fn new(options: &TlsClientOptions<'_>) -> Result<Self, TlsError> {
        let alpn = parse_alpn(options.alpn)?;
        let required_alpn = options.required_alpn.map(|name| name.as_bytes().to_vec());
        if required_alpn.is_some() && alpn.is_empty() {
            return Err(TlsError::Alpn(
                options.required_alpn.unwrap_or_default().to_owned(),
            ));
        }

        let config = build_client_config(options)?;
        let server_name = parse_server_name(options.server_name)?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
            required_alpn,
            handshake_timeout: options.handshake_timeout,
            timeout_observer: None,
        })
    }

    /// Installs a callback for local handshake timeouts.
    #[must_use]
    pub fn with_timeout_observer(mut self, observer: TimeoutObserver) -> Self {
        self.timeout_observer = Some(observer);
        self
    }

    /// Wraps `inner` in TLS and enforces `required_alpn` when configured.
    pub async fn connect(&self, inner: BoxStream) -> Result<BoxStream, TlsError> {
        let stream = match self.handshake_timeout {
            Some(limit) => tokio::time::timeout(
                limit,
                self.connector.connect(self.server_name.clone(), inner),
            )
            .await
            .map_err(|_| {
                if let Some(observer) = self.timeout_observer.as_ref() {
                    observer();
                }
                TlsError::Timeout
            })??,
            None => {
                self.connector
                    .connect(self.server_name.clone(), inner)
                    .await?
            }
        };
        if let Some(required) = self.required_alpn.as_deref() {
            let negotiated = stream.get_ref().1.alpn_protocol();
            if negotiated != Some(required) {
                return Err(TlsError::Alpn(String::from_utf8_lossy(required).into()));
            }
        }
        Ok(Box::new(stream))
    }
}

pub(crate) fn build_client_config(
    options: &TlsClientOptions<'_>,
) -> Result<ClientConfig, TlsError> {
    let alpn = parse_alpn(options.alpn)?;
    let builder = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
    let builder = if options.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification::default()))
    } else {
        use rustls_platform_verifier::BuilderVerifierExt;
        builder.with_platform_verifier()?
    };
    let mut config = match (options.client_certificate, options.client_private_key) {
        (Some(certificate), Some(private_key)) => {
            let chain = parse_certificates(certificate)?;
            let key = parse_private_key(private_key)?;
            builder.with_client_auth_cert(chain, key)?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err(TlsError::ClientAuth),
    };
    config.alpn_protocols = alpn;
    Ok(config)
}

pub(crate) fn parse_server_name(name: &str) -> Result<ServerName<'static>, TlsError> {
    ServerName::try_from(name.to_owned()).map_err(|_| TlsError::ServerName(name.to_owned()))
}

/// Accepts any certificate while still checking handshake signatures.
///
/// Used only for `insecure` clients, which config validation restricts to
/// tests. The signature check keeps the crypto path honest.
#[derive(Debug)]
struct NoVerification {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl Default for NoVerification {
    fn default() -> Self {
        Self {
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl Layer for TlsClient {
    fn wrap<'a>(&'a self, inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async move { self.connect(inner).await.map_err(LayerError::Tls) })
    }
}
