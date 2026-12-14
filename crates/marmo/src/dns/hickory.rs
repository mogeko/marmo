//! Built-in hickory resolver construction.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::net::NetError;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use super::api::{DnsAnswer, DnsBuildError, DnsError, DnsFuture, DnsResolver};
use crate::config::{Dns as DnsConfig, DnsProtocol, DnsServer};

/// Maximum trust anchors accepted from one inline PEM bundle.
const MAX_CA_CERTIFICATES: usize = 16;

pub(super) struct HickoryResolver {
    resolver: TokioResolver,
}

impl DnsResolver for HickoryResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> DnsFuture<'a, Result<DnsAnswer, DnsError>> {
        Box::pin(async move {
            let lookup = self.resolver.lookup_ip(name).await.map_err(map_net_error)?;
            let ttl = lookup
                .valid_until()
                .saturating_duration_since(std::time::Instant::now());
            let addresses: Vec<IpAddr> = lookup.iter().collect();
            if addresses.is_empty() {
                return Err(DnsError::NotFound);
            }
            Ok(DnsAnswer::new(addresses, ttl))
        })
    }
}

fn map_net_error(error: NetError) -> DnsError {
    if error.is_no_records_found() {
        DnsError::NotFound
    } else {
        DnsError::Unavailable
    }
}

pub(super) fn build_hickory(
    servers: &[DnsServer], config: &DnsConfig,
) -> Result<HickoryResolver, DnsBuildError> {
    let name_servers = servers
        .iter()
        .map(name_server)
        .collect::<Result<Vec<_>, _>>()?;
    let resolver_config = ResolverConfig::from_name_servers(name_servers);
    let provider = hickory_resolver::net::runtime::TokioRuntimeProvider::new();
    let mut builder = TokioResolver::builder_with_config(resolver_config, provider);
    let mut options = ResolverOpts::default();
    options.cache_size = 0;
    options.use_hosts_file = ResolveHosts::Never;
    options.attempts = 1;
    options.timeout = Duration::from_millis(u64::from(config.timeout_ms));
    builder = builder.with_options(options);
    if servers
        .iter()
        .any(|server| matches!(server.protocol, DnsProtocol::Tls | DnsProtocol::Https))
    {
        builder = builder.with_tls_config(build_tls(config.tls.as_ref())?);
    }
    let resolver = builder
        .build()
        .map_err(|error| DnsBuildError::Resolver(error.to_string()))?;
    Ok(HickoryResolver { resolver })
}

fn name_server(server: &DnsServer) -> Result<NameServerConfig, DnsBuildError> {
    let address = server
        .address
        .parse::<SocketAddr>()
        .map_err(|_| DnsBuildError::Config(format!("invalid dns address '{}'", server.address)))?;
    let mut config = match server.protocol {
        DnsProtocol::Udp => NameServerConfig::udp(address.ip()),
        DnsProtocol::Tcp => NameServerConfig::tcp(address.ip()),
        DnsProtocol::Tls => NameServerConfig::tls(address.ip(), tls_server_name(server, address)?),
        DnsProtocol::Https => NameServerConfig::https(
            address.ip(),
            tls_server_name(server, address)?,
            server.path.as_deref().map(Arc::<str>::from),
        ),
    };
    config.trust_negative_responses = false;
    for connection in &mut config.connections {
        connection.port = address.port();
    }
    Ok(config)
}

fn tls_server_name(server: &DnsServer, address: SocketAddr) -> Result<Arc<str>, DnsBuildError> {
    let name = server
        .server_name
        .clone()
        .unwrap_or_else(|| address.ip().to_string());
    rustls::pki_types::ServerName::try_from(name.clone())
        .map_err(|_| DnsBuildError::Config(format!("invalid dns server name '{name}'")))?;
    Ok(Arc::from(name))
}

fn build_tls(tls: Option<&crate::config::DnsTls>) -> Result<rustls::ClientConfig, DnsBuildError> {
    let builder = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
    let builder = match tls.and_then(|tls| tls.ca.as_deref()) {
        Some(pem) => builder.with_root_certificates(trust_anchors(pem)?),
        None => {
            use rustls_platform_verifier::BuilderVerifierExt;
            builder
                .with_platform_verifier()
                .map_err(|error| DnsBuildError::Tls(error.to_string()))?
        }
    };
    Ok(builder.with_no_client_auth())
}

fn trust_anchors(pem: &str) -> Result<RootCertStore, DnsBuildError> {
    let certificates: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    let certificates =
        certificates.map_err(|_| DnsBuildError::TrustAnchors("invalid PEM".into()))?;
    if certificates.is_empty() || certificates.len() > MAX_CA_CERTIFICATES {
        return Err(DnsBuildError::TrustAnchors(
            "expected 1 to 16 certificates".into(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| DnsBuildError::TrustAnchors("certificate rejected".into()))?;
    }
    Ok(roots)
}
