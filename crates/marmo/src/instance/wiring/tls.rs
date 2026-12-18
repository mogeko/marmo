//! TLS configuration and transport construction for inbounds and outbounds.

#[cfg(any(feature = "quic", feature = "tls"))]
use std::sync::Arc;
use std::time::Duration;

use marmo_net::Endpoint;
#[cfg(feature = "quic")]
use marmo_transport::quic::{
    ObfsOptions, QuicClientOptions, QuicCongestion, QuicProfile, QuicServerOptions,
};
#[cfg(feature = "tls")]
use marmo_transport::tls::{TlsClient, TlsClientOptions, TlsServer, TlsServerOptions};
use zeroize::Zeroize;

#[cfg(feature = "tls")]
use super::super::error::BindError;
use super::super::error::BuildError;
#[cfg(feature = "tls")]
use crate::metrics::{MetricEvent, Metrics};

#[cfg(feature = "quic")]
/// Shared QUIC transport settings for a client or server endpoint.
#[derive(Clone)]
pub(crate) struct QuicSettings<'a> {
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) congestion: QuicCongestion,
    pub(crate) brutal_rate: Option<Arc<std::sync::atomic::AtomicU64>>,
    pub(crate) keep_alive: Option<Duration>,
    pub(crate) obfs: Option<ObfsOptions<'a>>,
    pub(crate) profile: QuicProfile,
}

#[cfg(feature = "quic")]
impl<'a> QuicSettings<'a> {
    pub(crate) fn server(
        congestion: QuicCongestion, brutal_rate: Option<Arc<std::sync::atomic::AtomicU64>>,
        obfs: Option<ObfsOptions<'a>>, profile: QuicProfile,
    ) -> Self {
        Self {
            idle_timeout: None,
            congestion,
            brutal_rate,
            keep_alive: None,
            obfs,
            profile,
        }
    }

    pub(crate) fn client(
        idle_timeout: Option<Duration>, congestion: QuicCongestion,
        brutal_rate: Option<Arc<std::sync::atomic::AtomicU64>>, keep_alive: Option<Duration>,
        obfs: Option<ObfsOptions<'a>>, profile: QuicProfile,
    ) -> Self {
        Self {
            idle_timeout,
            congestion,
            brutal_rate,
            keep_alive,
            obfs,
            profile,
        }
    }
}

#[cfg_attr(not(any(feature = "tls", feature = "quic")), allow(dead_code))]
pub(crate) struct InboundTlsConfig {
    pub(crate) certificate: String,
    pub(crate) private_key: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) client_ca: Option<String>,
    pub(crate) client_auth: crate::config::ClientAuth,
    pub(crate) handshake_timeout: Duration,
}

impl InboundTlsConfig {
    pub(crate) fn new(tls: &crate::config::InboundTls) -> Self {
        Self {
            certificate: tls.certificate.clone(),
            private_key: tls.private_key.clone(),
            alpn: tls.alpn.clone().unwrap_or_default(),
            client_ca: tls.client_ca.clone(),
            client_auth: tls.client_auth,
            handshake_timeout: Duration::from_secs(u64::from(tls.handshake_timeout_s)),
        }
    }
}

#[cfg(feature = "quic")]
impl InboundTlsConfig {
    pub(crate) fn quic_options<'a>(&'a self, settings: QuicSettings<'a>) -> QuicServerOptions<'a> {
        QuicServerOptions {
            certificate: &self.certificate,
            private_key: &self.private_key,
            alpn: &self.alpn,
            client_ca: self.client_ca.as_deref(),
            client_auth: match self.client_auth {
                crate::config::ClientAuth::None => marmo_transport::tls::ClientAuth::None,
                crate::config::ClientAuth::Optional => marmo_transport::tls::ClientAuth::Optional,
                crate::config::ClientAuth::Required => marmo_transport::tls::ClientAuth::Required,
            },
            idle_timeout: settings.idle_timeout,
            handshake_timeout: Some(self.handshake_timeout),
            congestion: Some(settings.congestion),
            brutal_rate: settings.brutal_rate,
            obfs: settings.obfs,
            profile: settings.profile,
        }
    }
}

impl Drop for InboundTlsConfig {
    fn drop(&mut self) {
        self.certificate.zeroize();
        self.private_key.zeroize();
        if let Some(ca) = self.client_ca.as_mut() {
            ca.zeroize();
        }
    }
}

pub(crate) fn outbound_tls_config(
    tls: &crate::config::Tls, server: &Endpoint, tag: &str, default_alpn: Option<&str>,
    required_alpn: Option<&str>,
) -> Result<OutboundTlsConfig, BuildError> {
    let server_name = tls
        .sni
        .clone()
        .or_else(|| server.domain().map(str::to_owned))
        .or_else(|| server.ip().map(|ip| ip.to_string()))
        .ok_or_else(|| BuildError::OutboundOption {
            tag: tag.to_owned(),
            reason: "tls.sni is required".into(),
        })?;
    let alpn = match tls.alpn.clone() {
        Some(alpn) => alpn,
        None => default_alpn.map(str::to_owned).into_iter().collect(),
    };
    Ok(OutboundTlsConfig {
        server_name,
        alpn,
        required_alpn: tls
            .required_alpn
            .clone()
            .or_else(|| required_alpn.map(str::to_owned)),
        insecure: tls.insecure,
        client_certificate: tls.client_certificate.clone(),
        client_private_key: tls.client_private_key.clone(),
        handshake_timeout: Duration::from_secs(u64::from(tls.handshake_timeout_s)),
    })
}

#[cfg_attr(not(any(feature = "tls", feature = "quic")), allow(dead_code))]
pub(crate) struct OutboundTlsConfig {
    pub(crate) server_name: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) required_alpn: Option<String>,
    pub(crate) insecure: bool,
    pub(crate) client_certificate: Option<String>,
    pub(crate) client_private_key: Option<String>,
    pub(crate) handshake_timeout: Duration,
}

impl OutboundTlsConfig {
    #[cfg(feature = "quic")]
    pub(crate) fn quic_options<'a>(&'a self, settings: QuicSettings<'a>) -> QuicClientOptions<'a> {
        QuicClientOptions {
            server_name: &self.server_name,
            alpn: &self.alpn,
            insecure: self.insecure,
            client_certificate: self.client_certificate.as_deref(),
            client_private_key: self.client_private_key.as_deref(),
            idle_timeout: settings.idle_timeout,
            keep_alive: settings.keep_alive,
            handshake_timeout: Some(self.handshake_timeout),
            congestion: Some(settings.congestion),
            brutal_rate: settings.brutal_rate,
            obfs: settings.obfs,
            profile: settings.profile,
        }
    }
}

impl Drop for OutboundTlsConfig {
    fn drop(&mut self) {
        if let Some(certificate) = self.client_certificate.as_mut() {
            certificate.zeroize();
        }
        if let Some(key) = self.client_private_key.as_mut() {
            key.zeroize();
        }
    }
}

#[cfg(feature = "tls")]
pub(super) fn build_tls_server(
    tls: &InboundTlsConfig, tag: &str, metrics: &Arc<Metrics>,
) -> Result<Arc<TlsServer>, BindError> {
    let options = TlsServerOptions {
        certificate: &tls.certificate,
        private_key: &tls.private_key,
        alpn: &tls.alpn,
        client_ca: tls.client_ca.as_deref(),
        client_auth: transport_client_auth(tls.client_auth),
        handshake_timeout: Some(tls.handshake_timeout),
    };
    let server = TlsServer::new(&options).map_err(|error| BindError::Tls {
        tag: tag.to_owned(),
        reason: error.to_string(),
    })?;
    let metrics = Arc::clone(metrics);
    let tag = tag.to_owned();
    Ok(Arc::new(server.with_timeout_observer(Arc::new(
        move || {
            metrics.record(MetricEvent::HandshakeTimeout {
                inbound: Some(&tag),
                network: None,
                protocol: None,
            });
        },
    ))))
}

#[cfg(feature = "tls")]
pub(super) fn build_tls_client(
    tls: &OutboundTlsConfig, tag: &str, metrics: &Arc<Metrics>,
) -> Result<Arc<TlsClient>, BindError> {
    let options = TlsClientOptions {
        server_name: &tls.server_name,
        alpn: &tls.alpn,
        required_alpn: tls.required_alpn.as_deref(),
        insecure: tls.insecure,
        client_certificate: tls.client_certificate.as_deref(),
        client_private_key: tls.client_private_key.as_deref(),
        handshake_timeout: Some(tls.handshake_timeout),
    };
    let client = TlsClient::new(&options).map_err(|error| BindError::Tls {
        tag: tag.to_owned(),
        reason: error.to_string(),
    })?;
    let metrics = Arc::clone(metrics);
    let _ = tag;
    Ok(Arc::new(client.with_timeout_observer(Arc::new(
        move || {
            metrics.record(MetricEvent::HandshakeTimeout {
                inbound: None,
                network: None,
                protocol: None,
            });
        },
    ))))
}

#[cfg(feature = "tls")]
fn transport_client_auth(auth: crate::config::ClientAuth) -> marmo_transport::tls::ClientAuth {
    match auth {
        crate::config::ClientAuth::None => marmo_transport::tls::ClientAuth::None,
        crate::config::ClientAuth::Optional => marmo_transport::tls::ClientAuth::Optional,
        crate::config::ClientAuth::Required => marmo_transport::tls::ClientAuth::Required,
    }
}
