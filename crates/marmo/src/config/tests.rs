use super::*;
#[cfg(all(feature = "tls", feature = "ws"))]
use marmo_net::Network;

#[cfg(all(feature = "tls", feature = "ws"))]
const FULL: &str = r#"
    {
      "version": 3,
      "limits": {
        "max_connections": 16,
        "handshake_timeout_s": 3,
        "idle_timeout_s": 0,
        "uplink_only_s": 2,
        "downlink_only_s": 4
      },
      "inbounds": [
        {
          "tag": "in-vless",
          "protocol": "vless",
          "listen": "127.0.0.1:443",
          "uuid": "00000000-0000-0000-0000-000000000001",
          "tls": {
            "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
            "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----",
            "alpn": ["h2", "http/1.1"],
            "client_ca": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
            "client_auth": "required"
          },
          "transport": {
            "network": "ws",
            "path": "/vless",
            "host": "example.com",
            "compression": true,
            "subprotocols": ["vless"]
          },
          "sniffing": { "enabled": true, "protocols": ["tls", "http2"] }
        }
      ],
      "outbounds": [
        { "tag": "direct", "protocol": "direct" },
        {
          "tag": "group",
          "protocol": "selector",
          "nodes": ["direct"],
          "strategy": "least_latency",
          "health_check": { "target": "example.com:443", "interval_s": 10 }
        }
      ],
      "route": {
        "rules": [
          {
            "domain_suffix": ["example.com"],
            "port": [443],
            "network": "tcp",
            "outbound": "group"
          }
        ],
        "final": "direct"
      }
    }
    "#;

#[cfg(feature = "quic")]
#[test]
fn parses_tuic_inbound_and_outbound() {
    let text = r#"{
      "inbounds": [{
        "tag": "tuic-in",
        "protocol": "tuic",
        "listen": "127.0.0.1:443",
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "secret",
        "tls": {
          "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
          "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
        }
      }],
      "outbounds": [{
        "tag": "tuic-out",
        "protocol": "tuic",
        "server": "proxy.example:443",
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "secret",
        "congestion_control": "bbr",
        "udp_relay_mode": "quic",
        "heartbeat_s": 5,
        "tls": { "alpn": ["h3"] }
      }]
    }"#;
    let config = Config::from_json(text).expect("parse");
    let Inbound::Tuic {
        users,
        congestion_control,
        auth_timeout_s,
        ..
    } = &config.inbounds()[0]
    else {
        panic!("expected tuic inbound");
    };
    assert_eq!(users.len(), 1);
    assert_eq!(
        users[0].uuid.to_string(),
        "00000000-0000-0000-0000-000000000001"
    );
    assert_eq!(users[0].password.expose(), "secret");
    assert_eq!(*congestion_control, CongestionControl::Cubic);
    assert_eq!(*auth_timeout_s, 3);
    let Outbound::Tuic {
        congestion_control,
        udp_relay_mode,
        heartbeat_s,
        ..
    } = &config.outbounds()[0]
    else {
        panic!("expected tuic outbound");
    };
    assert_eq!(*congestion_control, CongestionControl::Bbr);
    assert_eq!(*udp_relay_mode, UdpRelayMode::Quic);
    assert_eq!(*heartbeat_s, 5);
}

#[cfg(feature = "quic")]
#[test]
fn parses_tuic_multi_user_inbound() {
    let text = r#"{
      "inbounds": [{
        "tag": "tuic-in",
        "protocol": "tuic",
        "listen": "127.0.0.1:443",
        "users": [
          { "uuid": "00000000-0000-0000-0000-000000000001", "password": "one" },
          { "uuid": "00000000-0000-0000-0000-000000000002", "password": "two" }
        ],
        "tls": {
          "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
          "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
        }
      }]
    }"#;
    let config = Config::from_json(text).expect("parse");
    let Inbound::Tuic { users, .. } = &config.inbounds()[0] else {
        panic!("expected tuic inbound");
    };
    assert_eq!(users.len(), 2);
    assert_eq!(
        users[0].uuid.to_string(),
        "00000000-0000-0000-0000-000000000001"
    );
    assert_eq!(users[0].password.expose(), "one");
    assert_eq!(
        users[1].uuid.to_string(),
        "00000000-0000-0000-0000-000000000002"
    );
    assert_eq!(users[1].password.expose(), "two");
}

#[cfg(feature = "http3")]
#[test]
fn parses_hysteria2_multi_user_inbound() {
    let text = r#"{
      "inbounds": [{
        "tag": "hy2-in",
        "protocol": "hysteria2",
        "listen": "127.0.0.1:443",
        "users": [
          { "id": "alice", "password": "one" },
          { "id": "bob", "password": "a:b" }
        ],
        "tls": {
          "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
          "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
        }
      }]
    }"#;
    let config = Config::from_json(text).expect("parse");
    let Inbound::Hysteria2 {
        auth: Hysteria2Auth::Users(users),
        ..
    } = &config.inbounds()[0]
    else {
        panic!("expected hysteria2 multi-user inbound");
    };
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].id, "alice");
    assert_eq!(users[0].password.expose(), "one");
    assert_eq!(users[1].id, "bob");
    assert_eq!(users[1].password.expose(), "a:b");
}

#[cfg(feature = "http3")]
#[test]
fn parses_hysteria2_inbound_and_outbound() {
    let text = r#"{
      "inbounds": [{
        "tag": "hy2-in",
        "protocol": "hysteria2",
        "listen": "127.0.0.1:443",
        "password": "secret",
        "congestion": "brutal",
        "udp": false,
        "masquerade": {
          "type": "string",
          "content": "hello",
          "status_code": 200,
          "headers": { "content-type": "text/plain" }
        },
        "obfs": { "type": "salamander", "password": "obfs-secret" },
        "tls": {
          "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
          "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
        }
      }],
      "outbounds": [{
        "tag": "hy2-out",
        "protocol": "hysteria2",
        "server": "proxy.example:443",
        "password": "secret",
        "congestion": "bbr",
        "bandwidth": { "up_bps": 1000, "down_bps": 2000 },
        "obfs": { "type": "salamander", "password": "obfs-secret" },
        "tls": { "alpn": ["h3"] }
      }]
    }"#;
    let config = Config::from_json(text).expect("parse");
    let Inbound::Hysteria2 {
        auth,
        congestion,
        udp,
        masquerade,
        obfs,
        ..
    } = &config.inbounds()[0]
    else {
        panic!("expected hysteria2 inbound");
    };
    assert!(matches!(auth, Hysteria2Auth::Password(password) if password.expose() == "secret"));
    assert_eq!(*congestion, Hysteria2Congestion::Brutal);
    assert!(!udp);
    assert_eq!(
        masquerade.as_ref().map(|value| value.content.as_str()),
        Some("hello")
    );
    assert!(matches!(
        obfs,
        Some(Obfs::Salamander { password }) if password.expose() == "obfs-secret"
    ));
    let Outbound::Hysteria2 {
        congestion,
        bandwidth,
        obfs,
        ..
    } = &config.outbounds()[0]
    else {
        panic!("expected hysteria2 outbound");
    };
    assert_eq!(*congestion, Hysteria2Congestion::Bbr);
    assert_eq!(bandwidth.up_bps, 1000);
    assert_eq!(bandwidth.down_bps, 2000);
    assert!(matches!(
        obfs,
        Some(Obfs::Salamander { password }) if password.expose() == "obfs-secret"
    ));
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn resolves_auto_mux() {
    let tcp = Config::from_json(
        r#"{"outbounds":[{"tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001","mux":{"mode":"auto"}}]}"#,
    )
    .expect("tcp auto");
    let Outbound::Vless { mux, .. } = &tcp.outbounds()[0] else {
        panic!("expected vless");
    };
    assert_eq!(mux.mode, MuxMode::Protocol);
    assert_eq!(mux.udp, MuxUdp::Mux);

    let h2 = Config::from_json(
        r#"{"outbounds":[{"tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001","tls":{"sni":"example.com"},
            "transport":{"network":"h2"},"mux":{"mode":"auto"}}]}"#,
    )
    .expect("h2 auto");
    let Outbound::Vless { mux, .. } = &h2.outbounds()[0] else {
        panic!("expected vless");
    };
    assert_eq!(mux.mode, MuxMode::Transport);
    assert_eq!(mux.udp, MuxUdp::Stream);

    let xudp = Config::from_json(
        r#"{"outbounds":[{"tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"auto","udp":"xudp"}}]}"#,
    )
    .expect("xudp auto");
    let Outbound::Vless { mux, .. } = &xudp.outbounds()[0] else {
        panic!("expected vless");
    };
    assert_eq!(mux.mode, MuxMode::Off);
    assert_eq!(mux.udp, MuxUdp::Xudp);
}

#[cfg(feature = "quic")]
#[test]
fn resolves_tuic_mux() {
    let pooled = Config::from_json(
        r#"{"outbounds":[{"tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]},"mux":{"mode":"auto"}}]}"#,
    )
    .expect("tuic auto");
    let Outbound::Tuic { mux, .. } = &pooled.outbounds()[0] else {
        panic!("expected tuic");
    };
    assert_eq!(mux.mode, MuxMode::Transport);
    assert_eq!(mux.udp, MuxUdp::Auto);

    let single = Config::from_json(
        r#"{"outbounds":[{"tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]}}]}"#,
    )
    .expect("tuic single");
    let Outbound::Tuic { mux, .. } = &single.outbounds()[0] else {
        panic!("expected tuic");
    };
    assert_eq!(mux.mode, MuxMode::Off);
}

#[cfg(feature = "http3")]
#[test]
fn resolves_hysteria2_mux() {
    let pooled = Config::from_json(
        r#"{"outbounds":[{"tag":"hy","protocol":"hysteria2","server":"proxy.example:443",
            "password":"secret","congestion":"bbr",
            "bandwidth":{"up_bps":1000,"down_bps":2000},
            "tls":{"alpn":["h3"]},"mux":{"mode":"transport"}}]}"#,
    )
    .expect("hysteria2 transport");
    let Outbound::Hysteria2 { mux, .. } = &pooled.outbounds()[0] else {
        panic!("expected hysteria2");
    };
    assert_eq!(mux.mode, MuxMode::Transport);
    assert_eq!(mux.udp, MuxUdp::Auto);

    let single = Config::from_json(
        r#"{"outbounds":[{"tag":"hy","protocol":"hysteria2","server":"proxy.example:443",
            "password":"secret","congestion":"bbr",
            "bandwidth":{"up_bps":1000,"down_bps":2000},
            "tls":{"alpn":["h3"]}}]}"#,
    )
    .expect("hysteria2 single");
    let Outbound::Hysteria2 { mux, .. } = &single.outbounds()[0] else {
        panic!("expected hysteria2");
    };
    assert_eq!(mux.mode, MuxMode::Off);
}

#[test]
fn parses_defaults() {
    let config = Config::from_json("{}").expect("parse");
    assert_eq!(config.version(), 3);
    assert_eq!(config.limits().max_connections, 1024);
    assert_eq!(config.limits().session_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(config.limits().max_outbound_connections, 1024);
    assert_eq!(config.limits().max_outbound_sessions, 2048);
    assert_eq!(config.process(), &Process::default());
    assert!(config.dns().is_none());
    assert!(config.inbounds().is_empty());
    assert!(config.outbounds().is_empty());
    assert_eq!(config.route().final_outbound, "direct");
}

#[cfg(feature = "dns")]
#[test]
fn parses_dns_config() {
    let text = r#"{
          "dns": {
            "servers": [
              {
                "protocol": "https",
                "address": "1.1.1.1:443",
                "server_name": "cloudflare-dns.com",
                "path": "/dns-query"
              },
              { "protocol": "tls", "address": "8.8.8.8:853" }
            ],
            "fallback": [{ "protocol": "udp", "address": "1.0.0.1:53" }],
            "timeout_ms": 1500,
            "cache_capacity": 0,
            "tls": { "ca": "cert" }
          }
        }"#;
    let config = Config::from_json(text).expect("parse");
    let dns = config.dns().expect("dns");
    assert_eq!(dns.servers.len(), 2);
    assert_eq!(dns.servers[0].protocol, DnsProtocol::Https);
    assert_eq!(dns.servers[0].path.as_deref(), Some("/dns-query"));
    assert_eq!(dns.fallback[0].protocol, DnsProtocol::Udp);
    assert_eq!(dns.timeout_ms, 1500);
    assert_eq!(dns.cache_capacity, 0);
    assert_eq!(
        dns.tls.as_ref().and_then(|tls| tls.ca.as_deref()),
        Some("cert")
    );
}

#[cfg(not(feature = "dns"))]
#[test]
fn rejects_dns_when_feature_is_disabled() {
    let error = Config::from_json(r#"{"dns":{"servers":[]}}"#).expect_err("reject");
    match error {
        ConfigError::Validate { path, message } => {
            assert_eq!(path, "dns");
            assert!(message.contains("dns support is not compiled in"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[cfg(all(feature = "tls", feature = "ws"))]
#[test]
fn parses_full_config() {
    let config = Config::from_json(FULL).expect("parse");
    assert_eq!(config.limits().max_connections, 16);
    assert_eq!(config.limits().idle_timeout, None);

    let Inbound::Vless {
        tag,
        tls,
        transport,
        sniffing,
        ..
    } = &config.inbounds()[0]
    else {
        panic!("expected a VLESS inbound");
    };
    assert_eq!(tag, "in-vless");
    assert_eq!(
        transport.as_ref().expect("transport").network,
        StreamNetwork::Ws
    );
    assert!(transport.as_ref().expect("transport").compression);
    assert_eq!(tls.client_auth, ClientAuth::Required);
    let sniffing = sniffing.as_ref().expect("sniffing");
    assert!(sniffing.enabled);
    assert_eq!(
        sniffing.protocols.as_deref(),
        Some([SniffProtocol::Tls, SniffProtocol::Http2].as_slice())
    );

    let Outbound::Selector {
        strategy,
        health_check,
        ..
    } = &config.outbounds()[1]
    else {
        panic!("expected a selector outbound");
    };
    assert_eq!(*strategy, Strategy::LeastLatency);
    assert_eq!(health_check.as_ref().expect("health").interval_s, 10);
    assert_eq!(health_check.as_ref().expect("health").timeout_s, 5);

    let rule = &config.route().rules[0];
    assert_eq!(rule.network, Some(Network::Tcp));
    assert_eq!(rule.port.as_deref(), Some([443_u16].as_slice()));
    assert_eq!(rule.outbound, "group");
}

#[test]
fn redacts_tls_private_key_in_debug() {
    let mut tls = Tls::default();
    tls.client_private_key = Some("SECRET-KEY".into());
    tls.client_certificate = Some("SECRET-CERT".into());
    let text = format!("{tls:?}");
    assert!(!text.contains("SECRET-KEY"));
    assert!(!text.contains("SECRET-CERT"));
    assert!(text.contains("<redacted>"));
}

#[cfg(feature = "tls")]
#[test]
fn redacts_config_credentials_in_debug() {
    let text = r#"{
      "inbounds": [
        {
          "tag": "ss",
          "protocol": "shadowsocks",
          "listen": "127.0.0.1:1",
          "method": "2022-blake3-aes-128-gcm",
          "password": "MDEyMzQ1Njc4OWFiY2RlZg=="
        },
        {
          "tag": "vless",
          "protocol": "vless",
          "listen": "127.0.0.1:2",
          "uuid": "00112233-4455-6677-8899-aabbccddeeff",
          "tls": {
            "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
            "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
          }
        }
      ],
      "route": { "final": "direct" }
    }"#;
    let config = Config::from_json(text).expect("config");
    let debug = format!("{config:?}");
    assert!(!debug.contains("MDEyMzQ1Njc4OWFiY2RlZg=="));
    assert!(!debug.contains("00112233-4455-6677-8899-aabbccddeeff"));
    assert!(debug.contains("Config"));
}

#[test]
fn rejects_unknown_fields() {
    let error = Config::from_json(r#"{"unknown": true}"#).expect_err("unknown");
    match error {
        ConfigError::Json { path, .. } => assert!(path.contains("unknown")),
        other => panic!("unexpected error: {other:?}"),
    }

    let error = Config::from_json(
            r#"{"inbounds":[{"tag":"x","protocol":"http","listen":"127.0.0.1:1","tls":null,"extra":1}]}"#,
        )
        .expect_err("unknown nested");
    match error {
        ConfigError::Json { path, .. } => assert!(path.contains("inbounds[0]")),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn rejects_duplicate_fields() {
    let error = Config::from_json(r#"{"version":3,"version":3}"#).expect_err("duplicate");
    assert!(matches!(error, ConfigError::Json { .. }));
}

#[test]
fn rejects_bad_enum() {
    let error =
        Config::from_json(r#"{"inbounds":[{"tag":"x","protocol":"nope","listen":"127.0.0.1:1"}]}"#)
            .expect_err("bad enum");
    assert!(matches!(error, ConfigError::Json { .. }));
}

#[test]
fn rejects_trailing_data() {
    let error = Config::from_json(r#"{} {}"#).expect_err("trailing");
    assert!(matches!(error, ConfigError::Json { .. }));
}

#[test]
fn rejects_oversized_documents() {
    let text = " ".repeat(MAX_CONFIG_BYTES + 1);
    assert!(matches!(
        Config::from_json(&text),
        Err(ConfigError::TooLarge)
    ));
}

#[test]
fn reports_nested_path() {
    let error =
        Config::from_json(r#"{"limits":{"max_connections":"many"}}"#).expect_err("type error");
    match error {
        ConfigError::Json { path, .. } => assert!(path.contains("max_connections")),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn from_str_matches_from_json() {
    let config: Config = "{}".parse().expect("parse");
    assert_eq!(config.version(), 3);
}

#[cfg(all(feature = "tls", feature = "ws"))]
#[test]
fn parses_json_and_typed_accessors_agree() {
    let config = Config::from_json(FULL).expect("parse");
    assert_eq!(config.inbounds().len(), 1);
    assert_eq!(config.outbounds().len(), 2);
    assert_eq!(config.outbounds()[1].tag(), "group");
    assert_eq!(config.inbounds()[0].tag(), "in-vless");
}

#[test]
fn xhttp_mode_defaults_to_auto() {
    assert_eq!(XhttpMode::default(), XhttpMode::Auto);
    let mode: XhttpMode = serde_json::from_str("\"auto\"").expect("mode");
    assert_eq!(mode, XhttpMode::Auto);
}

#[test]
fn xmux_ranges_round_trip() {
    let xmux = Xmux {
        max_connections: Some(XmuxRange::range(1, 3)),
        max_concurrency: None,
        c_max_reuse_times: Some(XmuxRange::exact(64)),
        h_max_request_times: Some(XmuxRange::range(600, 900)),
        h_max_reusable_secs: Some(XmuxRange::range(1800, 3000)),
        h_keep_alive_period: Some(30),
    };
    let text = serde_json::to_string(&xmux).expect("serialize");
    assert_eq!(
        text,
        r#"{"maxConnections":"1-3","cMaxReuseTimes":64,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":30}"#
    );
    let parsed: Xmux = serde_json::from_str(&text).expect("deserialize");
    assert_eq!(parsed, xmux);
    assert_eq!(XmuxRange::range(3, 1), XmuxRange::range(1, 3));
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn parses_xmux_transport_into_typed_outbound() {
    let config = Config::from_json(
        r#"{
          "outbounds": [{
            "tag": "vl", "protocol": "vless", "server": "example.com:443",
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": { "sni": "example.com", "alpn": ["h2"],
                     "required_alpn": "h2" },
            "transport": {
              "network": "xhttp", "path": "/xhttp",
              "xmux": {
                "maxConnections": "1-3",
                "cMaxReuseTimes": 64,
                "hMaxRequestTimes": "600-900",
                "hMaxReusableSecs": "1800-3000",
                "hKeepAlivePeriod": 30
              }
            }
          }]
        }"#,
    )
    .expect("parse");
    let Outbound::Vless {
        transport: Some(transport),
        ..
    } = &config.outbounds()[0]
    else {
        panic!("expected VLESS transport");
    };
    let xmux = transport.xmux.expect("xmux");
    assert_eq!(xmux.max_connections, Some(XmuxRange::range(1, 3)));
    assert_eq!(xmux.max_concurrency, None);
    assert_eq!(xmux.c_max_reuse_times, Some(XmuxRange::exact(64)));
    assert_eq!(xmux.h_max_request_times, Some(XmuxRange::range(600, 900)));
    assert_eq!(xmux.h_max_reusable_secs, Some(XmuxRange::range(1800, 3000)));
    assert_eq!(xmux.h_keep_alive_period, Some(30));
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn parses_grpc_multi_mode_into_typed_outbound() {
    let config = Config::from_json(
        r#"{
          "outbounds": [{
            "tag": "vl", "protocol": "vless", "server": "example.com:443",
            "uuid": "00000000-0000-0000-0000-000000000001",
            "tls": { "sni": "example.com", "alpn": ["h2"],
                     "required_alpn": "h2" },
            "transport": {
              "network": "grpc", "service_name": "svc", "multi_mode": true
            }
          }]
        }"#,
    )
    .expect("parse");
    let Outbound::Vless {
        transport: Some(transport),
        ..
    } = &config.outbounds()[0]
    else {
        panic!("expected VLESS transport");
    };
    assert!(transport.multi_mode);
}

#[test]
fn resolves_xmux_defaults_and_bounds() {
    let defaults = XmuxPolicy::resolve(None);
    assert_eq!(defaults.sample_connections(), 3);
    assert_eq!(defaults.sample_concurrency(), 0);
    assert_eq!(
        defaults.h_max_request_times,
        Some(XmuxRange::range(600, 900))
    );
    assert_eq!(
        defaults.h_max_reusable_secs,
        Some(XmuxRange::range(1800, 3000))
    );
    assert_eq!(
        defaults.h2_keep_alive(),
        Some(std::time::Duration::from_secs(45))
    );
    assert_eq!(
        defaults.h3_keep_alive(),
        Some(std::time::Duration::from_secs(10))
    );

    let explicit = XmuxPolicy::resolve(Some(Xmux {
        h_keep_alive_period: Some(-1),
        ..Xmux::default()
    }));
    assert_eq!(explicit.sample_connections(), 0);
    assert_eq!(explicit.h_max_request_times, None);
    assert_eq!(explicit.h2_keep_alive(), None);
    assert_eq!(explicit.h3_keep_alive(), None);
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn builder_preserves_xmux_transport() {
    let transport = StreamTransport {
        network: StreamNetwork::Xhttp,
        path: "/xhttp".into(),
        xmux: Some(Xmux {
            max_connections: Some(XmuxRange::exact(2)),
            ..Xmux::default()
        }),
        ..StreamTransport::default()
    };
    let mut tls = Tls::default();
    tls.sni = Some("example.com".into());
    tls.alpn = Some(vec!["h2".into()]);
    tls.required_alpn = Some("h2".into());
    let outbound = Outbound::Vless {
        tag: "vl".into(),
        server: "example.com:443".parse().expect("server"),
        uuid: marmo_proto::id::Uuid::parse("00000000-0000-0000-0000-000000000001").expect("uuid"),
        tls: Some(tls),
        transport: Some(transport),
        mux: Mux::default(),
    };
    let config = ConfigBuilder::new()
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .outbound(outbound)
        .build()
        .expect("build");
    let Outbound::Vless {
        transport: Some(transport),
        ..
    } = &config.outbounds()[1]
    else {
        panic!("expected VLESS transport");
    };
    assert_eq!(
        transport.xmux.and_then(|xmux| xmux.max_connections),
        Some(XmuxRange::exact(2))
    );
}

#[cfg(not(feature = "tls"))]
#[test]
fn builder_rejects_disabled_tls_capability() {
    let mut tls = Tls::default();
    tls.sni = Some("example.com".into());
    let error = Config::builder()
        .outbound(Outbound::Trojan {
            tag: "tj".into(),
            server: "example.com:443".parse().expect("server"),
            password: SecretString::new("secret"),
            tls,
        })
        .build()
        .expect_err("disabled tls");
    match error {
        ConfigError::Validate { path, message } => {
            assert_eq!(path, "outbounds[0].tls");
            assert!(message.contains("TLS support is not compiled in"));
            assert!(message.contains("enable the `tls` feature"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}
