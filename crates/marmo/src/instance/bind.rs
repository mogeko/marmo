//! Pure build steps: configuration compilation and listener binding.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use marmo_transport::quic::QuicCongestion;
use tokio::net::{TcpListener, UdpSocket};

use crate::config::MasqueradeKind;
use crate::outbound::Outbound;
use crate::provider::masquerade::MasqueradeRuntime;
use crate::runtime::Dialer;

use super::serve::{BoundInbound, BoundListener};
use super::wiring::{InboundKind, MasqueradeMode, OutboundSpec};
use super::{BindError, BoundInstance, BuildError, Instance};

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
        let mut specs: Vec<Option<OutboundSpec>> = outbounds.into_iter().map(Some).collect();
        let mut kinds: Vec<Option<Arc<dyn Outbound>>> = (0..specs.len()).map(|_| None).collect();
        let mut built = std::collections::HashMap::new();
        for (index, slot) in specs.iter_mut().enumerate() {
            let Some(spec) = slot.as_ref() else {
                continue;
            };
            if spec.is_selector() {
                continue;
            }
            let tag = spec.tag.to_string();
            let spec = slot.take().expect("checked above");
            let outbound = spec.build_node(&metrics, &dialer)?;
            built.insert(tag, Arc::clone(&outbound));
            kinds[index] = Some(outbound);
        }
        for (index, slot) in specs.iter_mut().enumerate() {
            let Some(spec) = slot.take() else {
                continue;
            };
            kinds[index] = Some(spec.build_selector(&built, Arc::clone(&metrics))?);
        }
        let kinds: Vec<Arc<dyn Outbound>> = kinds
            .into_iter()
            .map(|kind| kind.expect("every outbound is built"))
            .collect();

        let mut bound = Vec::with_capacity(inbounds.len());
        for spec in inbounds {
            let kind = spec.config.build(&spec.tag, &metrics)?;
            let quic = match &kind {
                InboundKind::Tuic {
                    tls, congestion, ..
                } => Some((tls, *congestion, None, None, 64)),
                InboundKind::Hysteria2 {
                    tls,
                    congestion,
                    brutal_rate,
                    obfs,
                    ..
                } => Some((
                    tls,
                    *congestion,
                    Some(Arc::clone(brutal_rate)),
                    obfs.as_ref().map(crate::config::Obfs::transport_options),
                    64,
                )),
                InboundKind::Vless {
                    h3: Some(_), tls, ..
                } => Some((tls, QuicCongestion::Cubic, None, None, 128)),
                InboundKind::Vmess {
                    h3: Some(_),
                    tls: Some(tls),
                    ..
                } => Some((tls, QuicCongestion::Cubic, None, None, 128)),
                _ => None,
            };
            if let Some((tls, congestion, brutal_rate, obfs, max_streams)) = quic {
                let endpoint = marmo_transport::quic::QuicServerEndpoint::bind(
                    spec.listen,
                    (limits.max_connections as usize).max(1),
                    tls.quic_options(congestion, brutal_rate, obfs, max_streams),
                )
                .map_err(|error| BindError::Inbound {
                    inbound: spec.tag.to_string(),
                    address: spec.listen.to_string(),
                    source: io::Error::other(error.to_string()),
                })?;
                let local_addr = endpoint.local_addr().map_err(|error| BindError::Inbound {
                    inbound: spec.tag.to_string(),
                    address: spec.listen.to_string(),
                    source: io::Error::other(error.to_string()),
                })?;
                bound.push(BoundInbound {
                    tag: spec.tag,
                    kind,
                    listener: BoundListener::Quic(endpoint),
                    local_addr,
                    udp: None,
                    sniffing: spec.sniffing,
                });
                continue;
            }
            // A `:0` listener needs a port free for both TCP and, for
            // Shadowsocks, UDP. Another process can take the ephemeral port
            // between the two binds, and Windows can return `PermissionDenied`
            // for a port in an excluded range. Retry a bounded number of times.
            let attempts = if spec.listen.port() == 0 { 8 } else { 1 };
            let mut pair = None;
            let mut last_error = None;
            for _ in 0..attempts {
                let listener = match TcpListener::bind(spec.listen).await {
                    Ok(listener) => listener,
                    Err(source) if attempts > 1 && retry_ephemeral_bind(&source) => {
                        last_error = Some(source);
                        continue;
                    }
                    Err(source) => {
                        return Err(BindError::Inbound {
                            inbound: spec.tag.to_string(),
                            address: spec.listen.to_string(),
                            source,
                        });
                    }
                };
                let local_addr = listener.local_addr().map_err(|source| BindError::Inbound {
                    inbound: spec.tag.to_string(),
                    address: spec.listen.to_string(),
                    source,
                })?;
                let udp = if matches!(kind, InboundKind::Shadowsocks { .. }) {
                    match UdpSocket::bind(local_addr).await {
                        Ok(socket) => Some(socket),
                        Err(source) if attempts > 1 && retry_ephemeral_bind(&source) => {
                            last_error = Some(source);
                            continue;
                        }
                        Err(source) => {
                            return Err(BindError::Inbound {
                                inbound: spec.tag.to_string(),
                                address: local_addr.to_string(),
                                source,
                            });
                        }
                    }
                } else {
                    None
                };
                pair = Some((listener, local_addr, udp));
                break;
            }
            let Some((listener, local_addr, udp)) = pair else {
                return Err(BindError::Inbound {
                    inbound: spec.tag.to_string(),
                    address: spec.listen.to_string(),
                    source: last_error.unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "could not bind a free TCP/UDP port pair",
                        )
                    }),
                });
            };
            bound.push(BoundInbound {
                tag: spec.tag,
                kind,
                listener: BoundListener::Tcp(listener),
                local_addr,
                udp,
                sniffing: spec.sniffing,
            });
        }

        Ok(BoundInstance {
            runtime,
            limits,
            supervisor,
            router,
            metrics,
            process,
            dialer,
            outbounds: kinds,
            inbounds: bound,
            ready,
        })
    }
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
