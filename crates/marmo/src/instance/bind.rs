//! Pure build steps: configuration compilation and listener binding.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use tokio::net::{TcpListener, UdpSocket};

#[cfg(feature = "http3")]
use crate::config::MasqueradeKind;
use crate::metrics::Metrics;
use crate::outbound::Outbound;
#[cfg(feature = "http3")]
use crate::provider::masquerade::MasqueradeRuntime;
use crate::runtime::{Dialer, Supervisor};

#[cfg(feature = "http3")]
use super::BuildError;
use super::serve::{BoundInbound, BoundListener};
#[cfg(feature = "http3")]
use super::wiring::MasqueradeMode;
#[cfg(feature = "quic")]
use super::wiring::tls::QuicSettings;
use super::wiring::{InboundKind, InboundSpec, OutboundSpec};
use super::{BindError, BoundInstance, Instance};
#[cfg(feature = "http3")]
use marmo_transport::quic::QuicCongestion;
#[cfg(feature = "quic")]
use marmo_transport::quic::QuicProfile;

#[cfg(feature = "http3")]
pub(super) fn masquerade_mode(
    inbound: &str, configured: Option<&crate::config::Masquerade>,
    providers: &HashMap<Arc<str>, Arc<MasqueradeRuntime>>,
) -> Result<MasqueradeMode, BuildError> {
    match configured {
        None => Ok(MasqueradeMode::None),
        Some(masquerade) if masquerade.kind == MasqueradeKind::Provider => providers
            .get(inbound)
            .cloned()
            .map(MasqueradeMode::Provider)
            .ok_or_else(|| BuildError::MissingMasqueradeProvider {
                inbound: inbound.to_owned(),
            }),
        Some(masquerade) => Ok(MasqueradeMode::Static(masquerade.clone())),
    }
}

/// A port chosen for a `:0` listener can still be unusable for the companion
/// protocol. Windows reports an excluded or reserved port as
/// `PermissionDenied` rather than `AddrInUse`, so both are retryable.
fn retry_ephemeral_bind(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

impl Instance {
    /// Binds every inbound, builds TLS configurations, and returns the
    /// running-bound state. This is the only startup step that performs I/O.
    pub async fn bind(self) -> Result<BoundInstance, BindError> {
        let Self {
            runtime,
            limits,
            supervisor,
            router,
            metrics,
            process,
            dns,
            outbounds,
            inbounds,
            ready,
        } = self;
        let dialer = Dialer::new(dns);
        let outbound_tags = outbounds.iter().map(|spec| Arc::clone(&spec.tag)).collect();
        let outbound_protocols = outbounds.iter().map(OutboundSpec::protocol_kind).collect();
        let kinds = build_outbounds(outbounds, &metrics, &dialer, &supervisor)?;
        let mut bound = Vec::with_capacity(inbounds.len());
        for spec in inbounds {
            bound.push(bind_inbound(spec, limits, &metrics).await?);
        }
        crate::observability::log_info!(
            target: "marmo::instance",
            phase = "bind",
            inbound_count = bound.len(),
        );
        Ok(BoundInstance {
            runtime,
            limits,
            supervisor,
            router,
            metrics,
            process,
            dialer,
            outbounds: kinds,
            outbound_tags,
            outbound_protocols,
            inbounds: bound,
            ready,
        })
    }
}

fn build_outbounds(
    outbounds: Vec<OutboundSpec>, metrics: &Arc<Metrics>, dialer: &Dialer, supervisor: &Supervisor,
) -> Result<Vec<Arc<dyn Outbound>>, BindError> {
    let mut specs: Vec<Option<OutboundSpec>> = outbounds.into_iter().map(Some).collect();
    let mut kinds: Vec<Option<Arc<dyn Outbound>>> = (0..specs.len()).map(|_| None).collect();
    let mut built = HashMap::new();
    for (index, slot) in specs.iter_mut().enumerate() {
        let Some(spec) = slot.as_ref() else {
            continue;
        };
        if spec.is_selector() {
            continue;
        }
        let tag = spec.tag.to_string();
        let spec = slot.take().expect("checked above");
        let outbound = spec.build_node(metrics, dialer, supervisor)?;
        built.insert(tag, Arc::clone(&outbound));
        kinds[index] = Some(outbound);
    }
    for (index, slot) in specs.iter_mut().enumerate() {
        let Some(spec) = slot.take() else {
            continue;
        };
        kinds[index] = Some(spec.build_selector(&built, Arc::clone(metrics))?);
    }
    Ok(kinds
        .into_iter()
        .map(|kind| kind.expect("every outbound is built"))
        .collect())
}

struct BindSpec {
    tag: Arc<str>,
    listen: std::net::SocketAddr,
    sniffing: Option<crate::inbound::Policy>,
}

async fn bind_inbound(
    spec: InboundSpec, limits: crate::runtime::RuntimeLimits, metrics: &Arc<Metrics>,
) -> Result<BoundInbound, BindError> {
    let InboundSpec {
        tag,
        config,
        listen,
        sniffing,
    } = spec;
    let kind = config.build(&tag, metrics)?;
    let spec = BindSpec {
        tag,
        listen,
        sniffing,
    };
    #[cfg(feature = "quic")]
    if is_quic(&kind) {
        return bind_quic(spec, kind, limits.max_connections).await;
    }
    #[cfg(not(feature = "quic"))]
    let _ = limits;
    bind_tcp_pair(spec, kind).await
}

#[cfg(feature = "quic")]
fn is_quic(kind: &InboundKind) -> bool {
    let mut quic = false;
    #[cfg(feature = "quic")]
    {
        quic |= matches!(kind, InboundKind::Tuic { .. });
    }
    #[cfg(feature = "http3")]
    {
        quic |= matches!(
            kind,
            InboundKind::Hysteria2 { .. }
                | InboundKind::Vless { h3: Some(_), .. }
                | InboundKind::Vmess {
                    h3: Some(_),
                    tls: Some(_),
                    ..
                }
        );
    }
    quic
}

#[cfg(feature = "quic")]
async fn bind_quic(
    spec: BindSpec, kind: InboundKind, max_connections: u32,
) -> Result<BoundInbound, BindError> {
    let (tls, settings) = match &kind {
        #[cfg(feature = "quic")]
        InboundKind::Tuic {
            tls, congestion, ..
        } => (
            tls,
            QuicSettings::server(*congestion, None, None, QuicProfile::Tuic),
        ),
        #[cfg(feature = "http3")]
        InboundKind::Hysteria2 {
            tls,
            congestion,
            brutal_rate,
            obfs,
            ..
        } => (
            tls,
            QuicSettings::server(
                *congestion,
                Some(Arc::clone(brutal_rate)),
                obfs.as_ref().map(crate::config::Obfs::transport_options),
                QuicProfile::Hysteria2,
            ),
        ),
        #[cfg(feature = "http3")]
        InboundKind::Vless {
            h3: Some(_), tls, ..
        } => (
            tls,
            QuicSettings::server(QuicCongestion::Cubic, None, None, QuicProfile::XhttpH3),
        ),
        #[cfg(feature = "http3")]
        InboundKind::Vmess {
            h3: Some(_),
            tls: Some(tls),
            ..
        } => (
            tls,
            QuicSettings::server(QuicCongestion::Cubic, None, None, QuicProfile::XhttpH3),
        ),
        _ => unreachable!("only QUIC inbounds reach bind_quic"),
    };
    let endpoint = marmo_transport::quic::QuicServerEndpoint::bind(
        spec.listen,
        (max_connections as usize).max(1),
        tls.quic_options(settings),
    )
    .map_err(|error| {
        bind_error(
            &spec,
            spec.listen.to_string(),
            io::Error::other(error.to_string()),
        )
    })?;
    let local_addr = endpoint.local_addr().map_err(|error| {
        bind_error(
            &spec,
            spec.listen.to_string(),
            io::Error::other(error.to_string()),
        )
    })?;
    Ok(BoundInbound {
        tag: spec.tag,
        kind,
        listener: BoundListener::Quic(endpoint),
        local_addr,
        udp: None,
        sniffing: spec.sniffing,
    })
}

async fn bind_tcp_pair(spec: BindSpec, kind: InboundKind) -> Result<BoundInbound, BindError> {
    // A `:0` listener needs a port free for both TCP and, for Shadowsocks, UDP.
    let attempts = if spec.listen.port() == 0 { 8 } else { 1 };
    let mut last_error = None;
    for _ in 0..attempts {
        let listener = match TcpListener::bind(spec.listen).await {
            Ok(listener) => listener,
            Err(source) if attempts > 1 && retry_ephemeral_bind(&source) => {
                last_error = Some(source);
                continue;
            }
            Err(source) => return Err(bind_error(&spec, spec.listen.to_string(), source)),
        };
        let local_addr = listener
            .local_addr()
            .map_err(|source| bind_error(&spec, spec.listen.to_string(), source))?;
        let udp = match bind_udp(&spec, &kind, local_addr, attempts).await {
            Ok(udp) => udp,
            Err(Some(source)) => {
                last_error = Some(source);
                continue;
            }
            Err(None) => return Err(bind_pair_error(&spec, last_error)),
        };
        return Ok(BoundInbound {
            tag: spec.tag,
            kind,
            listener: BoundListener::Tcp(listener),
            local_addr,
            udp,
            sniffing: spec.sniffing,
        });
    }
    Err(bind_pair_error(&spec, last_error))
}

async fn bind_udp(
    _spec: &BindSpec, kind: &InboundKind, local_addr: std::net::SocketAddr, attempts: usize,
) -> Result<Option<UdpSocket>, Option<io::Error>> {
    if !matches!(kind, InboundKind::Shadowsocks { .. }) {
        return Ok(None);
    }
    match UdpSocket::bind(local_addr).await {
        Ok(socket) => Ok(Some(socket)),
        Err(source) if attempts > 1 && retry_ephemeral_bind(&source) => Err(Some(source)),
        Err(source) => Err(Some(source)),
    }
}

fn bind_error(spec: &BindSpec, address: String, source: io::Error) -> BindError {
    BindError::Inbound {
        inbound: spec.tag.to_string(),
        address,
        source,
    }
}

fn bind_pair_error(spec: &BindSpec, last_error: Option<io::Error>) -> BindError {
    let source = last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "could not bind a free TCP/UDP port pair",
        )
    });
    bind_error(spec, spec.listen.to_string(), source)
}

#[cfg(test)]
mod tests {
    use super::retry_ephemeral_bind;
    use std::io;

    #[test]
    fn retries_excluded_and_colliding_ephemeral_ports() {
        assert!(retry_ephemeral_bind(&io::Error::from(
            io::ErrorKind::AddrInUse
        )));
        assert!(retry_ephemeral_bind(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!retry_ephemeral_bind(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
    }
}
