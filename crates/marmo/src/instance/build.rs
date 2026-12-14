//! Pure build steps: configuration compilation and listener binding.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::{CmdKey, Security as VmessCipher};
use marmo_transport::quic::QuicCongestion;
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Handle;

use crate::config::{Inbound, MasqueradeKind, Outbound as ConfigOutbound, VmessSecurity};
use crate::direct::Dialer;
#[cfg(feature = "dns")]
use crate::dns::DnsRuntime;
use crate::masquerade::{
    MAX_MASQUERADE_PROVIDERS, MasqueradeLimits, MasqueradeProvider, MasqueradeRuntime,
};
use crate::metrics::{Metrics, MetricsSink};
use crate::outbound::Outbound;
use crate::process::{ProcessResolver, ProcessRuntime};
use crate::routing::Router;
use crate::ruleset::{DomainSet, IpSet, RuleSets};
use crate::shadowsocks::credentials;
use crate::sniff::Policy;
use crate::supervisor::Supervisor;

use super::context::{
    Hysteria2AuthState, InboundConfig, InboundKind, InboundSpec, InboundTlsConfig, MasqueradeMode,
    OutboundConfig, OutboundSpec, TuicCredentials, client_transport, hysteria2_congestion,
    outbound_tls_config, quic_congestion, server_transport, transport_default_alpn,
};
use super::serve::{BoundInbound, BoundListener};
use super::{BindError, BoundInstance, BuildError, Instance, InstanceBuilder};

fn masquerade_mode(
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

impl InstanceBuilder {
    /// Supplies the runtime handle explicitly. Without this, `build` uses
    /// `Handle::try_current()`.
    #[must_use]
    pub fn runtime(mut self, handle: Handle) -> Self {
        self.runtime = Some(handle);
        self
    }

    /// Overrides the drain deadline from `Config::limits`.
    #[must_use]
    pub fn shutdown_grace(mut self, grace: Duration) -> Self {
        self.shutdown_grace = Some(grace);
        self
    }

    /// Installs an optional metrics sink.
    #[must_use]
    pub fn metrics(mut self, sink: Arc<dyn MetricsSink>) -> Self {
        self.metrics = Some(sink);
        self
    }

    /// Registers a domain set for rules that use `domain_set`.
    ///
    /// The set is supplied by the embedder; the library never loads or
    /// reloads its data. Duplicate or empty tags fail at [`build`](Self::build).
    #[must_use]
    pub fn domain_set(mut self, tag: impl Into<Arc<str>>, set: Arc<dyn DomainSet>) -> Self {
        self.domain_sets.push((tag.into(), set));
        self
    }

    /// Registers an IP set for rules that use `geoip`.
    ///
    /// The set is supplied by the embedder; the library never loads or
    /// reloads its data. Duplicate or empty tags fail at [`build`](Self::build).
    #[must_use]
    pub fn ip_set(mut self, tag: impl Into<Arc<str>>, set: Arc<dyn IpSet>) -> Self {
        self.ip_sets.push((tag.into(), set));
        self
    }

    /// Installs the resolver used by `process_name` and `process_path`.
    ///
    /// The resolver is embedder code and runs on a blocking thread. Without
    /// it, a config that contains process matchers fails to build.
    #[must_use]
    pub fn process_resolver(mut self, resolver: Arc<dyn ProcessResolver>) -> Self {
        self.process_resolver = Some(resolver);
        self
    }

    /// Registers a Hysteria2 masquerade provider for one inbound tag.
    ///
    /// The inbound must configure `masquerade.type = "provider"`. Duplicate
    /// tags, unknown inbounds, and invalid limits fail at [`build`](Self::build).
    #[must_use]
    pub fn masquerade_provider(
        mut self, inbound: impl Into<Arc<str>>, provider: Arc<dyn MasqueradeProvider>,
        limits: MasqueradeLimits,
    ) -> Self {
        self.masquerade_providers
            .push((inbound.into(), provider, limits));
        self
    }

    /// Installs an embedder DNS resolver.
    ///
    /// The resolver replaces the built-in hickory upstream. The library still
    /// applies its cache, timeout, in-flight limit, deduplication, and address
    /// cap. When this is set, `dns.servers`, `dns.fallback`, and `dns.tls` must
    /// be absent; the `dns` block may still supply policy fields.
    #[cfg(feature = "dns")]
    #[must_use]
    pub fn dns_resolver(mut self, resolver: Arc<dyn crate::dns::DnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Validates config, compiles rules, and rejects unsupported protocols.
    pub fn build(self) -> Result<Instance, BuildError> {
        let runtime = match self.runtime {
            Some(handle) => handle,
            None => Handle::try_current().map_err(|_| BuildError::NoRuntime)?,
        };

        let mut limits = self.config.limits();
        if let Some(grace) = self.shutdown_grace {
            limits.shutdown_grace = grace;
        }

        let mut sets = RuleSets::new();
        for (tag, set) in self.domain_sets {
            sets.add_domain(&tag, set)
                .map_err(|error| BuildError::RuleSet {
                    tag: tag.to_string(),
                    reason: error.to_string(),
                })?;
        }
        for (tag, set) in self.ip_sets {
            sets.add_ip(&tag, set)
                .map_err(|error| BuildError::RuleSet {
                    tag: tag.to_string(),
                    reason: error.to_string(),
                })?;
        }
        let router = Router::compile_with_sets(&self.config, &sets)?;
        if self.masquerade_providers.len() > MAX_MASQUERADE_PROVIDERS {
            return Err(BuildError::MasqueradeProvider {
                inbound: "<instance>".into(),
                reason: format!("at most {MAX_MASQUERADE_PROVIDERS} providers are allowed"),
            });
        }
        let mut masquerade_providers: HashMap<Arc<str>, Arc<MasqueradeRuntime>> =
            HashMap::with_capacity(self.masquerade_providers.len());
        for (tag, provider, limits) in self.masquerade_providers {
            if tag.is_empty() {
                return Err(BuildError::MasqueradeProvider {
                    inbound: tag.to_string(),
                    reason: "inbound tag must not be empty".into(),
                });
            }
            let configured = self
                .config
                .inbounds()
                .iter()
                .find(|inbound| inbound.tag() == &*tag);
            match configured {
                Some(Inbound::Hysteria2 {
                    masquerade: Some(masquerade),
                    ..
                }) if masquerade.kind == MasqueradeKind::Provider => {}
                Some(_) => {
                    return Err(BuildError::MasqueradeProvider {
                        inbound: tag.to_string(),
                        reason: "inbound is not a Hysteria2 provider masquerade".into(),
                    });
                }
                None => {
                    return Err(BuildError::MasqueradeProvider {
                        inbound: tag.to_string(),
                        reason: "no matching inbound".into(),
                    });
                }
            }
            let runtime = Arc::new(MasqueradeRuntime::new(provider, limits).map_err(|reason| {
                BuildError::MasqueradeProvider {
                    inbound: tag.to_string(),
                    reason: reason.to_string(),
                }
            })?);
            if masquerade_providers
                .insert(Arc::clone(&tag), runtime)
                .is_some()
            {
                return Err(BuildError::MasqueradeProvider {
                    inbound: tag.to_string(),
                    reason: "duplicate provider registration".into(),
                });
            }
        }
        if router.needs_process() && self.process_resolver.is_none() {
            return Err(BuildError::MissingProcessResolver);
        }
        let process = self
            .process_resolver
            .map(|resolver| Arc::new(ProcessRuntime::new(&self.config.inner.process, resolver)));

        let mut inbounds = Vec::with_capacity(self.config.inner.inbounds.len());
        for inbound in &self.config.inner.inbounds {
            let tag = inbound.tag();
            let config = match inbound {
                Inbound::Socks5 { .. } => InboundConfig::Socks5,
                Inbound::Http { .. } => InboundConfig::Http,
                Inbound::Shadowsocks {
                    method, password, ..
                } => {
                    let (method, key) = credentials(Some(method.as_str()), Some(password.expose()))
                        .map_err(|error| BuildError::Credentials {
                            tag: tag.to_owned(),
                            reason: error.to_string(),
                        })?;
                    InboundConfig::Shadowsocks { method, key }
                }
                Inbound::Trojan {
                    password,
                    tls,
                    fallback,
                    ..
                } => InboundConfig::Trojan {
                    password: Arc::new(PasswordHash::derive(password.expose())),
                    tls: InboundTlsConfig::new(tls),
                    fallback: fallback.clone(),
                },
                Inbound::Tuic {
                    users,
                    tls,
                    congestion_control,
                    auth_timeout_s,
                    ..
                } => {
                    let mut tls = InboundTlsConfig::new(tls);
                    if tls.alpn.is_empty() {
                        tls.alpn.push("h3".into());
                    }
                    InboundConfig::Tuic {
                        credentials: Arc::new(TuicCredentials::new(
                            users
                                .iter()
                                .map(|user| (user.uuid.clone(), user.password.clone())),
                        )),
                        tls,
                        congestion: quic_congestion(*congestion_control),
                        auth_timeout: Duration::from_secs(u64::from(*auth_timeout_s)),
                    }
                }
                Inbound::Hysteria2 {
                    auth,
                    tls,
                    congestion,
                    udp,
                    masquerade,
                    obfs,
                    ..
                } => {
                    let mut tls = InboundTlsConfig::new(tls);
                    if tls.alpn.is_empty() {
                        tls.alpn.push("h3".into());
                    }
                    let masquerade =
                        masquerade_mode(tag, masquerade.as_ref(), &masquerade_providers)?;
                    InboundConfig::Hysteria2 {
                        auth: Arc::new(Hysteria2AuthState::new(auth)),
                        tls,
                        congestion: hysteria2_congestion(*congestion),
                        udp: *udp,
                        masquerade,
                        obfs: obfs.clone(),
                    }
                }
                Inbound::Vless {
                    uuid,
                    tls,
                    transport,
                    ..
                } => {
                    let mut tls = InboundTlsConfig::new(tls);
                    let (ws, h2, h3) = server_transport(transport.as_ref(), &tls.alpn, tag)?;
                    if tls.alpn.is_empty() {
                        if h3.is_some() {
                            tls.alpn.push("h3".into());
                        } else if h2.is_some() {
                            tls.alpn.push("h2".into());
                        } else if ws.is_some() {
                            tls.alpn.push("http/1.1".into());
                        }
                    }
                    InboundConfig::Vless {
                        uuid: Arc::new(uuid.clone()),
                        tls,
                        ws,
                        h2,
                        h3,
                    }
                }
                Inbound::Vmess {
                    uuid,
                    tls,
                    transport,
                    ..
                } => {
                    let mut tls = tls.as_ref().map(InboundTlsConfig::new);
                    let alpn = tls
                        .as_ref()
                        .map(|tls| tls.alpn.as_slice())
                        .unwrap_or_default();
                    let (ws, h2, h3) = server_transport(transport.as_ref(), alpn, tag)?;
                    if let Some(tls) = tls.as_mut()
                        && tls.alpn.is_empty()
                    {
                        if h3.is_some() {
                            tls.alpn.push("h3".into());
                        } else if h2.is_some() {
                            tls.alpn.push("h2".into());
                        } else if ws.is_some() {
                            tls.alpn.push("http/1.1".into());
                        }
                    }
                    if (ws.is_some() || h2.is_some() || h3.is_some()) && tls.is_none() {
                        return Err(BuildError::InboundOption {
                            tag: tag.to_owned(),
                            reason: "tls is required for vmess ws/h2/grpc/xhttp".into(),
                        });
                    }
                    InboundConfig::Vmess {
                        cmd_key: Arc::new(CmdKey::derive(uuid)),
                        tls,
                        ws,
                        h2,
                        h3,
                    }
                }
            };
            let Some(listen) = inbound.listen().to_socket_addr() else {
                return Err(BuildError::InboundListen {
                    tag: tag.to_owned(),
                    listen: inbound.listen().to_string(),
                });
            };
            inbounds.push(InboundSpec {
                tag: Arc::from(tag),
                config,
                listen,
                sniffing: Policy::from_config(inbound.sniffing()),
            });
        }

        let mut outbounds = Vec::with_capacity(self.config.inner.outbounds.len());
        for outbound in &self.config.inner.outbounds {
            let tag = outbound.tag();
            let config = match outbound {
                ConfigOutbound::Direct { .. } => OutboundConfig::Direct,
                ConfigOutbound::Http { server, .. } => OutboundConfig::Http {
                    server: server.clone(),
                },
                ConfigOutbound::Shadowsocks {
                    server,
                    method,
                    password,
                    ..
                } => {
                    let (method, key) = credentials(Some(method.as_str()), Some(password.expose()))
                        .map_err(|error| BuildError::Credentials {
                            tag: tag.to_owned(),
                            reason: error.to_string(),
                        })?;
                    OutboundConfig::Shadowsocks {
                        server: server.clone(),
                        method,
                        key,
                    }
                }
                ConfigOutbound::Trojan {
                    server,
                    password,
                    tls,
                    ..
                } => OutboundConfig::Trojan {
                    server: server.clone(),
                    password: Arc::new(PasswordHash::derive(password.expose())),
                    tls: outbound_tls_config(tls, server, tag, None, None)?,
                },
                ConfigOutbound::Tuic {
                    server,
                    uuid,
                    password,
                    tls,
                    congestion_control,
                    udp_relay_mode,
                    heartbeat_s,
                    mux,
                    ..
                } => OutboundConfig::Tuic {
                    server: server.clone(),
                    uuid: Arc::new(uuid.clone()),
                    password: Arc::new(password.clone()),
                    tls: outbound_tls_config(tls, server, tag, Some("h3"), None)?,
                    congestion: quic_congestion(*congestion_control),
                    udp_relay_mode: *udp_relay_mode,
                    heartbeat: (*heartbeat_s != 0)
                        .then(|| Duration::from_secs(u64::from(*heartbeat_s))),
                    mux: *mux,
                },
                ConfigOutbound::Hysteria2 {
                    server,
                    password,
                    tls,
                    congestion,
                    bandwidth,
                    mux,
                    obfs,
                    ..
                } => OutboundConfig::Hysteria2 {
                    server: server.clone(),
                    password: Arc::new(password.clone()),
                    tls: outbound_tls_config(tls, server, tag, Some("h3"), None)?,
                    congestion: hysteria2_congestion(*congestion),
                    bandwidth: *bandwidth,
                    mux: *mux,
                    obfs: obfs.clone(),
                },
                ConfigOutbound::Vless {
                    server,
                    uuid,
                    tls,
                    transport,
                    mux,
                    ..
                } => {
                    let (ws, h2, h3, xmux) =
                        client_transport(transport.as_ref(), tls.as_ref(), server, tag)?;
                    let default_alpn =
                        transport_default_alpn(ws.as_ref(), h2.as_ref(), h3.as_ref());
                    let required_alpn = if h3.is_some() {
                        Some("h3")
                    } else if h2.is_some() {
                        Some("h2")
                    } else {
                        None
                    };
                    let tls = tls
                        .as_ref()
                        .map(|tls| {
                            outbound_tls_config(tls, server, tag, default_alpn, required_alpn)
                        })
                        .transpose()?;
                    OutboundConfig::Vless {
                        server: server.clone(),
                        uuid: Arc::new(uuid.clone()),
                        tls,
                        mux: *mux,
                        ws,
                        h2,
                        h3,
                        xmux,
                    }
                }
                ConfigOutbound::Vmess {
                    server,
                    uuid,
                    tls,
                    transport,
                    mux,
                    security,
                    ..
                } => {
                    let (ws, h2, h3, xmux) =
                        client_transport(transport.as_ref(), tls.as_ref(), server, tag)?;
                    let default_alpn =
                        transport_default_alpn(ws.as_ref(), h2.as_ref(), h3.as_ref());
                    let required_alpn = if h3.is_some() {
                        Some("h3")
                    } else if h2.is_some() {
                        Some("h2")
                    } else {
                        None
                    };
                    let tls = tls
                        .as_ref()
                        .map(|tls| {
                            outbound_tls_config(tls, server, tag, default_alpn, required_alpn)
                        })
                        .transpose()?;
                    let security = match security {
                        VmessSecurity::Aes128Gcm => VmessCipher::Aes128Gcm,
                        VmessSecurity::ChaCha20Poly1305 => VmessCipher::ChaCha20Poly1305,
                    };
                    OutboundConfig::Vmess {
                        server: server.clone(),
                        cmd_key: Arc::new(CmdKey::derive(uuid)),
                        security,
                        mux: *mux,
                        tls,
                        ws,
                        h2,
                        h3,
                        xmux,
                    }
                }
                ConfigOutbound::Selector {
                    nodes,
                    strategy,
                    health_check,
                    ..
                } => OutboundConfig::Selector {
                    nodes: nodes.clone(),
                    strategy: *strategy,
                    health_check: health_check.clone(),
                },
            };
            outbounds.push(OutboundSpec {
                tag: Arc::from(tag),
                config,
            });
        }

        let supervisor = Arc::new(Supervisor::new(limits.max_connections));
        let metrics = Arc::new(Metrics::new(self.metrics));
        #[cfg(feature = "dns")]
        let dns = DnsRuntime::build(
            self.config.inner.dns.as_ref(),
            self.dns_resolver,
            (*metrics).clone(),
        )
        .map_err(|error| match error {
            crate::dns::DnsBuildError::Conflict => BuildError::DnsResolverConflict,
            other => BuildError::Dns {
                reason: other.to_string(),
            },
        })?;
        #[cfg(not(feature = "dns"))]
        let dns = None;
        Ok(Instance {
            runtime,
            limits,
            supervisor,
            router: Arc::new(router),
            metrics,
            process,
            dns,
            outbounds,
            inbounds,
            ready: tokio::sync::watch::channel(false).0,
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
