//! Pure build steps: configuration compilation and listener binding.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "tls")]
use marmo_proto::trojan::PasswordHash;
use marmo_proto::vmess::{CmdKey, Security as VmessCipher};
use marmo_transport::stream::ByteBudget;
use tokio::runtime::Handle;

use crate::config::{Config, Inbound, MasqueradeKind, Outbound as ConfigOutbound, VmessSecurity};
#[cfg(feature = "dns")]
use crate::dns::DnsRuntime;
use crate::inbound::Policy;
#[cfg(feature = "http3")]
use crate::inbound::hysteria2::Hysteria2AuthState;
#[cfg(feature = "quic")]
use crate::inbound::tuic::TuicCredentials;
use crate::metrics::{Metrics, MetricsSink};
use crate::provider::masquerade::{
    MAX_MASQUERADE_PROVIDERS, MasqueradeLimits, MasqueradeProvider, MasqueradeRuntime,
};
use crate::provider::process::{ProcessResolver, ProcessRuntime};
use crate::provider::ruleset::{DomainSet, IpSet, RuleSets};
use crate::routing::Router;
use crate::runtime::Supervisor;

#[cfg(feature = "http3")]
use super::bind::masquerade_mode;
#[cfg(feature = "http3")]
use super::wiring::hysteria2_congestion;
#[cfg(feature = "quic")]
use super::wiring::quic_congestion;
use super::wiring::{
    InboundConfig, InboundSpec, InboundTlsConfig, OutboundConfig, OutboundSpec, client_transport,
    outbound_tls_config, server_transport, shadowsocks_credentials, transport_default_alpn,
    transport_required_alpn,
};
use super::{BuildError, Instance, InstanceBuilder};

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

        let supervisor = Arc::new(Supervisor::new(
            limits.max_connections,
            limits.session_memory_bytes,
            limits.max_outbound_connections,
            limits.max_outbound_sessions,
        ));
        let session_memory = supervisor.session_memory();
        let metrics = Arc::new(Metrics::new(self.metrics));
        let inbounds = compile_inbounds(
            &self.config,
            &masquerade_providers,
            &session_memory,
            &metrics,
        )?;

        let outbounds = compile_outbounds(&self.config, limits.shutdown_grace, &session_memory)?;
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
        crate::observability::log_info!(
            target: "marmo::instance",
            phase = "build",
            inbound_count = self.config.inbounds().len(),
            outbound_count = self.config.outbounds().len(),
        );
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

fn compile_inbounds(
    config: &Config, providers: &HashMap<Arc<str>, Arc<MasqueradeRuntime>>,
    session_memory: &ByteBudget, metrics: &Arc<Metrics>,
) -> Result<Vec<InboundSpec>, BuildError> {
    #[cfg(not(feature = "http3"))]
    let _ = (providers, session_memory, metrics);
    let mut inbounds = Vec::with_capacity(config.inner.inbounds.len());
    for inbound in &config.inner.inbounds {
        let tag = inbound.tag();
        let config = match inbound {
            Inbound::Socks5 { .. } => InboundConfig::Socks5,
            Inbound::Http { .. } => InboundConfig::Http,
            Inbound::Shadowsocks {
                method, password, ..
            } => {
                let (method, key) =
                    shadowsocks_credentials(Some(method.as_str()), Some(password.expose()))
                        .map_err(|error| BuildError::Credentials {
                            tag: tag.to_owned(),
                            reason: error.to_string(),
                        })?;
                InboundConfig::Shadowsocks { method, key }
            }
            #[cfg(feature = "tls")]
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
            #[cfg(not(feature = "tls"))]
            Inbound::Trojan { .. } => {
                return Err(capability_inbound(tag, "TLS", "tls"));
            }
            #[cfg(feature = "quic")]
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
            #[cfg(not(feature = "quic"))]
            Inbound::Tuic { .. } => {
                return Err(capability_inbound(tag, "QUIC", "quic"));
            }
            #[cfg(feature = "http3")]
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
                let masquerade = masquerade_mode(tag, masquerade.as_ref(), providers)?;
                InboundConfig::Hysteria2 {
                    auth: Arc::new(Hysteria2AuthState::new(auth)),
                    tls,
                    congestion: hysteria2_congestion(*congestion),
                    udp: *udp,
                    masquerade,
                    obfs: obfs.clone(),
                }
            }
            #[cfg(not(feature = "http3"))]
            Inbound::Hysteria2 { .. } => {
                return Err(capability_inbound(tag, "HTTP/3", "http3"));
            }
            Inbound::Vless {
                uuid,
                tls,
                transport,
                ..
            } => {
                #[cfg_attr(
                    not(any(feature = "ws", feature = "http2", feature = "http3")),
                    allow(unused_mut)
                )]
                let mut tls = InboundTlsConfig::new(tls);
                let server =
                    server_transport(transport.as_ref(), &tls.alpn, tag, session_memory, metrics)?;
                #[cfg(not(any(feature = "ws", feature = "http2", feature = "http3")))]
                let _ = &server;
                if tls.alpn.is_empty() {
                    #[cfg(feature = "http3")]
                    if server.h3.is_some() {
                        tls.alpn.push("h3".into());
                    }
                    #[cfg(feature = "http2")]
                    if server.h2.is_some() {
                        tls.alpn.push("h2".into());
                    }
                    #[cfg(feature = "ws")]
                    if server.ws.is_some() {
                        tls.alpn.push("http/1.1".into());
                    }
                }
                InboundConfig::Vless {
                    uuid: Arc::new(uuid.clone()),
                    tls,
                    #[cfg(feature = "ws")]
                    ws: server.ws,
                    #[cfg(feature = "http2")]
                    h2: server.h2,
                    #[cfg(feature = "http3")]
                    h3: server.h3,
                }
            }
            Inbound::Vmess {
                uuid,
                tls,
                transport,
                ..
            } => {
                #[cfg_attr(
                    not(any(feature = "ws", feature = "http2", feature = "http3")),
                    allow(unused_mut)
                )]
                let mut tls = tls.as_ref().map(InboundTlsConfig::new);
                let alpn = tls
                    .as_ref()
                    .map(|tls| tls.alpn.as_slice())
                    .unwrap_or_default();
                let server =
                    server_transport(transport.as_ref(), alpn, tag, session_memory, metrics)?;
                #[cfg(not(any(feature = "ws", feature = "http2", feature = "http3")))]
                let _ = &server;
                if let Some(tls) = tls.as_mut()
                    && tls.alpn.is_empty()
                {
                    #[cfg(feature = "http3")]
                    if server.h3.is_some() {
                        tls.alpn.push("h3".into());
                    }
                    #[cfg(feature = "http2")]
                    if server.h2.is_some() {
                        tls.alpn.push("h2".into());
                    }
                    #[cfg(feature = "ws")]
                    if server.ws.is_some() {
                        tls.alpn.push("http/1.1".into());
                    }
                }
                #[cfg_attr(
                    not(any(feature = "ws", feature = "http2", feature = "http3")),
                    allow(unused_mut)
                )]
                let mut has_transport = false;
                #[cfg(feature = "http3")]
                {
                    has_transport |= server.h3.is_some();
                }
                #[cfg(feature = "http2")]
                {
                    has_transport |= server.h2.is_some();
                }
                #[cfg(feature = "ws")]
                {
                    has_transport |= server.ws.is_some();
                }
                if has_transport && tls.is_none() {
                    return Err(BuildError::InboundOption {
                        tag: tag.to_owned(),
                        reason: "tls is required for vmess ws/h2/grpc/xhttp".into(),
                    });
                }
                InboundConfig::Vmess {
                    cmd_key: Arc::new(CmdKey::derive(uuid)),
                    tls,
                    #[cfg(feature = "ws")]
                    ws: server.ws,
                    #[cfg(feature = "http2")]
                    h2: server.h2,
                    #[cfg(feature = "http3")]
                    h3: server.h3,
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

    Ok(inbounds)
}

#[cfg(not(all(feature = "tls", feature = "quic", feature = "http3")))]
fn capability_inbound(tag: &str, capability: &str, feature: &str) -> BuildError {
    BuildError::InboundOption {
        tag: tag.to_owned(),
        reason: format!("{capability} support is not compiled in; enable the `{feature}` feature"),
    }
}

#[cfg(not(all(feature = "tls", feature = "quic", feature = "http3")))]
fn capability_outbound(tag: &str, capability: &str, feature: &str) -> BuildError {
    BuildError::OutboundOption {
        tag: tag.to_owned(),
        reason: format!("{capability} support is not compiled in; enable the `{feature}` feature"),
    }
}

fn compile_outbounds(
    config: &Config, shutdown_grace: Duration, session_memory: &ByteBudget,
) -> Result<Vec<OutboundSpec>, BuildError> {
    let _ = session_memory;
    #[cfg(not(any(feature = "http2", feature = "http3", feature = "quic")))]
    let _ = shutdown_grace;
    let mut outbounds = Vec::with_capacity(config.inner.outbounds.len());
    for outbound in &config.inner.outbounds {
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
                let (method, key) =
                    shadowsocks_credentials(Some(method.as_str()), Some(password.expose()))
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
            #[cfg(feature = "tls")]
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
            #[cfg(not(feature = "tls"))]
            ConfigOutbound::Trojan { .. } => {
                return Err(capability_outbound(tag, "TLS", "tls"));
            }
            #[cfg(feature = "quic")]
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
                shutdown_grace,
            },
            #[cfg(not(feature = "quic"))]
            ConfigOutbound::Tuic { .. } => {
                return Err(capability_outbound(tag, "QUIC", "quic"));
            }
            #[cfg(feature = "http3")]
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
                shutdown_grace,
            },
            #[cfg(not(feature = "http3"))]
            ConfigOutbound::Hysteria2 { .. } => {
                return Err(capability_outbound(tag, "HTTP/3", "http3"));
            }
            ConfigOutbound::Vless {
                server,
                uuid,
                tls,
                transport,
                mux,
                ..
            } => {
                #[allow(unused_mut)]
                let mut client = client_transport(transport.as_ref(), tls.as_ref(), server, tag)?;
                #[cfg(feature = "http2")]
                {
                    client.h2_pool.shutdown_grace = shutdown_grace;
                }
                #[cfg(feature = "http3")]
                {
                    client.h3_pool.shutdown_grace = shutdown_grace;
                }
                let default_alpn = transport_default_alpn(&client);
                let required_alpn = transport_required_alpn(&client);
                let tls = tls
                    .as_ref()
                    .map(|tls| outbound_tls_config(tls, server, tag, default_alpn, required_alpn))
                    .transpose()?;
                OutboundConfig::Vless {
                    server: server.clone(),
                    uuid: Arc::new(uuid.clone()),
                    tls,
                    mux: *mux,
                    #[cfg(feature = "ws")]
                    ws: client.ws,
                    #[cfg(feature = "http2")]
                    h2: client.h2,
                    #[cfg(feature = "http3")]
                    h3: client.h3,
                    #[cfg(feature = "http2")]
                    h2_pool: client.h2_pool,
                    #[cfg(feature = "http3")]
                    h3_pool: client.h3_pool,
                    #[cfg(feature = "http3")]
                    h3_keep_alive: client.h3_keep_alive,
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
                #[allow(unused_mut)]
                let mut client = client_transport(transport.as_ref(), tls.as_ref(), server, tag)?;
                #[cfg(feature = "http2")]
                {
                    client.h2_pool.shutdown_grace = shutdown_grace;
                }
                #[cfg(feature = "http3")]
                {
                    client.h3_pool.shutdown_grace = shutdown_grace;
                }
                let default_alpn = transport_default_alpn(&client);
                let required_alpn = transport_required_alpn(&client);
                let tls = tls
                    .as_ref()
                    .map(|tls| outbound_tls_config(tls, server, tag, default_alpn, required_alpn))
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
                    #[cfg(feature = "ws")]
                    ws: client.ws,
                    #[cfg(feature = "http2")]
                    h2: client.h2,
                    #[cfg(feature = "http3")]
                    h3: client.h3,
                    #[cfg(feature = "http2")]
                    h2_pool: client.h2_pool,
                    #[cfg(feature = "http3")]
                    h3_pool: client.h3_pool,
                    #[cfg(feature = "http3")]
                    h3_keep_alive: client.h3_keep_alive,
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

    Ok(outbounds)
}
