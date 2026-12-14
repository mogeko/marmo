//! TLS 1.3 server adapter.

use std::sync::Arc;
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

use super::error::TlsError;
use super::options::{ClientAuth, TimeoutObserver, TlsServerOptions};
use super::pem::{parse_alpn, parse_certificates, parse_private_key};
use crate::stream::{AcceptedStream, BoxFuture, BoxStream, Layer, LayerError};

/// A TLS server with a fixed certificate and client-auth policy.
#[derive(Clone)]
pub struct TlsServer {
    acceptor: TlsAcceptor,
    handshake_timeout: Option<Duration>,
    timeout_observer: Option<TimeoutObserver>,
}

impl std::fmt::Debug for TlsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServer").finish_non_exhaustive()
    }
}

impl TlsServer {
    /// Builds a TLS 1.3 server from config values.
    pub fn new(options: &TlsServerOptions<'_>) -> Result<Self, TlsError> {
        let config = build_server_config(options)?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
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

    /// Completes the handshake and reports the selected ALPN protocol.
    ///
    /// The caller owns the outer handshake deadline; the adapter timeout is an
    /// optional earlier cap.
    pub async fn accept(&self, inner: BoxStream) -> Result<AcceptedTls, TlsError> {
        let stream = match self.handshake_timeout {
            Some(limit) => tokio::time::timeout(limit, self.acceptor.clone().accept(inner))
                .await
                .map_err(|_| {
                    if let Some(observer) = self.timeout_observer.as_ref() {
                        observer();
                    }
                    TlsError::Timeout
                })??,
            None => self.acceptor.clone().accept(inner).await?,
        };
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(AcceptedTls {
            stream: Box::new(stream),
            alpn,
        })
    }
}

/// A TLS server stream plus the negotiated ALPN protocol.
pub struct AcceptedTls {
    /// The decrypted stream.
    pub stream: BoxStream,
    /// The protocol the server selected, if any.
    pub alpn: Option<Vec<u8>>,
}

impl std::fmt::Debug for AcceptedTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedTls")
            .field("alpn", &self.alpn)
            .finish_non_exhaustive()
    }
}

pub(crate) fn build_server_config(
    options: &TlsServerOptions<'_>,
) -> Result<ServerConfig, TlsError> {
    let chain = parse_certificates(options.certificate)?;
    let key = parse_private_key(options.private_key)?;
    let verifier = client_verifier(options)?;

    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    config.alpn_protocols = parse_alpn(options.alpn)?;
    Ok(config)
}

fn client_verifier(
    options: &TlsServerOptions<'_>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsError> {
    match (options.client_auth, options.client_ca) {
        (ClientAuth::None, _) => Ok(WebPkiClientVerifier::no_client_auth()),
        (_, Some(ca)) => {
            let mut roots = RootCertStore::empty();
            for certificate in parse_certificates(ca)? {
                roots
                    .add(certificate)
                    .map_err(|error| TlsError::ClientCa(error.to_string()))?;
            }
            let builder = WebPkiClientVerifier::builder(Arc::new(roots));
            let verifier = match options.client_auth {
                ClientAuth::Optional => builder.allow_unauthenticated().build(),
                ClientAuth::Required => builder.build(),
                ClientAuth::None => unreachable!("handled above"),
            };
            verifier.map_err(|error| TlsError::ClientCa(error.to_string()))
        }
        (_, None) => Err(TlsError::ClientCaRequired),
    }
}

impl Layer for TlsServer {
    fn wrap<'a>(&'a self, _inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async { Err(LayerError::Unsupported) })
    }

    fn accept<'a>(&'a self, inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async move {
            self.accept(inner)
                .await
                .map(|accepted| accepted.stream)
                .map_err(LayerError::Tls)
        })
    }

    fn accept_stream<'a>(
        &'a self, inner: AcceptedStream,
    ) -> BoxFuture<'a, Result<AcceptedStream, LayerError>> {
        Box::pin(async move {
            self.accept(inner.stream)
                .await
                .map(|accepted| AcceptedStream {
                    stream: accepted.stream,
                    alpn: accepted.alpn,
                })
                .map_err(LayerError::Tls)
        })
    }
}
