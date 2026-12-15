//! Public API construction checks.
//!
//! These tests use only public concept paths. They check that a
//! complete typed configuration can be built without JSON and that the builder
//! rejects the same invalid documents as `Config::from_json`.

use marmo::{
    config::{Config, Inbound, Limits, Mux, MuxMode, MuxUdp, Outbound, Route},
    net::Endpoint,
    protocol::Uuid,
    routing::Router,
};

#[cfg(feature = "quic")]
use marmo::config::{ClientAuth, CongestionControl, InboundTls, SecretString, TuicUser};
#[cfg(feature = "http3")]
use marmo::config::{Hysteria2Auth, Hysteria2Congestion, Hysteria2User};

#[test]
fn builds_a_config_programmatically() {
    let config = Config::builder()
        .limits(Limits {
            max_connections: 8,
            handshake_timeout_s: 2,
            idle_timeout_s: 10,
            uplink_only_s: 1,
            downlink_only_s: 1,
            ..Limits::default()
        })
        .inbound(Inbound::Socks5 {
            tag: "socks".into(),
            listen: Endpoint::parse("127.0.0.1:0").expect("listen"),
            sniffing: None,
        })
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .route(Route {
            rules: Vec::new(),
            final_outbound: "direct".into(),
        })
        .build()
        .expect("valid config");

    assert_eq!(config.limits().max_connections, 8);
    assert_eq!(config.inbounds()[0].tag(), "socks");
    Router::compile(&config).expect("router");
}

#[cfg(feature = "quic")]
#[test]
fn builder_accepts_tuic_multi_user() {
    let config = Config::builder()
        .inbound(Inbound::Tuic {
            tag: "tuic".into(),
            listen: Endpoint::parse("127.0.0.1:0").expect("listen"),
            users: vec![
                TuicUser {
                    uuid: Uuid::parse("00000000-0000-0000-0000-000000000001").expect("uuid"),
                    password: SecretString::new("one"),
                },
                TuicUser {
                    uuid: Uuid::parse("00000000-0000-0000-0000-000000000002").expect("uuid"),
                    password: SecretString::new("two"),
                },
            ],
            tls: InboundTls {
                certificate: "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----".into(),
                private_key: "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----".into(),
                alpn: Some(vec!["h3".into()]),
                client_ca: None,
                client_auth: ClientAuth::None,
                handshake_timeout_s: 10,
            },
            congestion_control: CongestionControl::Cubic,
            auth_timeout_s: 3,
            sniffing: None,
        })
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .route(Route {
            rules: Vec::new(),
            final_outbound: "direct".into(),
        })
        .build()
        .expect("valid config");

    let Inbound::Tuic { users, .. } = &config.inbounds()[0] else {
        panic!("expected tuic inbound");
    };
    assert_eq!(users.len(), 2);
}

#[cfg(feature = "http3")]
#[test]
fn builder_accepts_hysteria2_multi_user() {
    let config = Config::builder()
        .inbound(Inbound::Hysteria2 {
            tag: "hy2".into(),
            listen: Endpoint::parse("127.0.0.1:0").expect("listen"),
            auth: Hysteria2Auth::Users(vec![
                Hysteria2User {
                    id: "alice".into(),
                    password: SecretString::new("one"),
                },
                Hysteria2User {
                    id: "bob".into(),
                    password: SecretString::new("two"),
                },
            ]),
            tls: InboundTls {
                certificate: "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----".into(),
                private_key: "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----".into(),
                alpn: Some(vec!["h3".into()]),
                client_ca: None,
                client_auth: ClientAuth::None,
                handshake_timeout_s: 10,
            },
            congestion: Hysteria2Congestion::Bbr,
            udp: true,
            masquerade: None,
            obfs: None,
        })
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .route(Route {
            rules: Vec::new(),
            final_outbound: "direct".into(),
        })
        .build()
        .expect("valid config");

    let Inbound::Hysteria2 {
        auth: Hysteria2Auth::Users(users),
        ..
    } = &config.inbounds()[0]
    else {
        panic!("expected hysteria2 multi-user inbound");
    };
    assert_eq!(users.len(), 2);
}

#[test]
fn builder_resolves_auto_mux() {
    let config = Config::builder()
        .outbound(Outbound::Vless {
            tag: "vl".into(),
            server: Endpoint::parse("127.0.0.1:443").expect("server"),
            uuid: Uuid::parse("00112233-4455-6677-8899-aabbccddeeff").expect("uuid"),
            tls: None,
            transport: None,
            mux: Mux {
                mode: MuxMode::Auto,
                udp: MuxUdp::Auto,
            },
        })
        .route(Route {
            rules: Vec::new(),
            final_outbound: "vl".into(),
        })
        .build()
        .expect("valid config");

    let Outbound::Vless { mux, .. } = &config.outbounds()[0] else {
        panic!("expected vless outbound");
    };
    assert_eq!(mux.mode, MuxMode::Protocol);
    assert_eq!(mux.udp, MuxUdp::Mux);
}

#[test]
fn builder_rejects_semantically_invalid_config() {
    let error = Config::builder()
        .inbound(Inbound::Http {
            tag: String::new(),
            listen: Endpoint::parse("127.0.0.1:0").expect("listen"),
            sniffing: None,
        })
        .build()
        .expect_err("empty tag");
    assert!(error.to_string().contains("inbounds[0].tag"));
}

#[test]
fn builder_rejects_duplicate_tags_and_unknown_targets() {
    let duplicate = Config::builder()
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .build()
        .expect_err("duplicate tag");
    assert!(duplicate.to_string().contains("duplicate 'direct'"));

    let unknown = Config::builder()
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .route(Route {
            rules: vec![marmo::config::Rule {
                domain: None,
                domain_suffix: None,
                domain_keyword: None,
                domain_set: None,
                ip_cidr: None,
                geoip: None,
                port: None,
                port_range: None,
                network: None,
                inbound: None,
                process_name: None,
                process_path: None,
                outbound: "missing".into(),
            }],
            final_outbound: "direct".into(),
        })
        .build()
        .expect_err("unknown target");
    assert!(unknown.to_string().contains("unknown 'missing'"));
}

#[test]
fn from_json_and_builder_agree() {
    let json = r#"{
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "outbounds": [ { "tag": "direct", "protocol": "direct" } ],
      "route": { "final": "direct" }
    }"#;
    let parsed = Config::from_json(json).expect("parse");
    let built = Config::builder()
        .inbound(Inbound::Socks5 {
            tag: "socks".into(),
            listen: Endpoint::parse("127.0.0.1:0").expect("listen"),
            sniffing: None,
        })
        .outbound(Outbound::Direct {
            tag: "direct".into(),
        })
        .route(Route {
            rules: Vec::new(),
            final_outbound: "direct".into(),
        })
        .build()
        .expect("build");
    assert_eq!(parsed.inbounds()[0].tag(), built.inbounds()[0].tag());
    assert_eq!(parsed.outbounds()[0].tag(), built.outbounds()[0].tag());
    assert_eq!(parsed.route(), built.route());
}
