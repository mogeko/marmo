use super::*;
use crate::config::Config;
#[cfg(any(feature = "quic", feature = "http3"))]
use serde_json::json;

fn parse(text: &str) -> Result<Config, ConfigError> {
    Config::from_json(text)
}

fn error(text: &str) -> ConfigError {
    parse(text).expect_err("config should be rejected")
}

fn assert_path(error: ConfigError, expected: &str) {
    match error {
        ConfigError::Validate { path, .. } => assert_eq!(path, expected),
        other => panic!("unexpected error: {other:?}"),
    }
}

fn assert_json_path(error: ConfigError, expected: &str) {
    match error {
        ConfigError::Json { path, .. } => assert_eq!(path, expected),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn default_config_is_valid() {
    assert!(parse("{}").is_ok());
}

#[test]
fn validates_resource_budget_fields() {
    assert_path(
        error(r#"{"limits":{"session_memory_bytes":4194303}}"#),
        "limits.session_memory_bytes",
    );
    assert_path(
        error(r#"{"limits":{"session_memory_bytes":1073741825}}"#),
        "limits.session_memory_bytes",
    );
    assert_path(
        error(r#"{"limits":{"max_outbound_connections":65536}}"#),
        "limits.max_outbound_connections",
    );
    assert_path(
        error(r#"{"limits":{"max_outbound_sessions":65536}}"#),
        "limits.max_outbound_sessions",
    );
    assert!(
        parse(r#"{"limits":{"max_outbound_connections":0,"max_outbound_sessions":0}}"#).is_ok()
    );
}

#[test]
fn rejects_invalid_outbound_shapes() {
    let cases = [
        (
            r#"{"outbounds":[{"tag":"h","protocol":"http"}]}"#,
            "outbounds[0].server",
        ),
        (
            r#"{"outbounds":[{"tag":"h","protocol":"http","server":"not-an-endpoint"}]}"#,
            "outbounds[0].server",
        ),
        (
            r#"{"outbounds":[{"tag":"h","protocol":"http","server":"127.0.0.1:1","password":"x"}]}"#,
            "outbounds[0]",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks"}]}"#,
            "outbounds[0].server",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks","server":"127.0.0.1:1"}]}"#,
            "outbounds[0].method",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks","server":"127.0.0.1:1","method":"bogus"}]}"#,
            "outbounds[0].method",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks","server":"127.0.0.1:1","method":"2022-blake3-aes-128-gcm"}]}"#,
            "outbounds[0].password",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks","server":"127.0.0.1:1","method":"2022-blake3-aes-128-gcm","password":"short"}]}"#,
            "outbounds[0].password",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector"}]}"#,
            "outbounds[0].nodes",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":[]}]}"#,
            "outbounds[0].nodes",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":["g"],"strategy":"manual"}]}"#,
            "outbounds[0].nodes[0]",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":["missing"],"strategy":"manual"}]}"#,
            "outbounds[0].nodes[0]",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":["d"],"strategy":"manual","health_check":{"target":"bad","interval_s":1,"timeout_s":1}},{"tag":"d","protocol":"direct"}]}"#,
            "outbounds[0].health_check.target",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":["d"],"strategy":"manual","health_check":{"target":"127.0.0.1:1","interval_s":0,"timeout_s":1}},{"tag":"d","protocol":"direct"}]}"#,
            "outbounds[0].health_check",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","nodes":["d"],"strategy":"manual","health_check":{"target":"127.0.0.1:1","interval_s":1,"timeout_s":2}},{"tag":"d","protocol":"direct"}]}"#,
            "outbounds[0].health_check",
        ),
    ];

    for (text, path) in cases {
        assert_path(error(text), path);
    }
}

#[test]
fn rejects_unsupported_version() {
    assert_path(error(r#"{"version":1}"#), "version");
    assert_path(error(r#"{"version":2}"#), "version");
    assert_path(error(r#"{"version":4}"#), "version");
    assert!(parse(r#"{"version":3}"#).is_ok());
}

#[test]
fn rejects_invalid_limits() {
    assert_path(
        error(r#"{"limits":{"max_connections":70000}}"#),
        "limits.max_connections",
    );
    assert_path(
        error(r#"{"limits":{"handshake_timeout_s":0}}"#),
        "limits.handshake_timeout_s",
    );
    assert_path(
        error(r#"{"limits":{"idle_timeout_s":86401}}"#),
        "limits.idle_timeout_s",
    );
}

#[test]
fn rejects_duplicate_inbound_tags() {
    let text = r#"{"inbounds":[
            {"tag":"a","protocol":"socks5","listen":"127.0.0.1:1"},
            {"tag":"a","protocol":"socks5","listen":"127.0.0.1:2"}
        ]}"#;
    assert_path(error(text), "inbounds[1].tag");
}

#[test]
fn rejects_domain_listen() {
    let text = r#"{"inbounds":[
            {"tag":"a","protocol":"socks5","listen":"localhost:1080"}
        ]}"#;
    assert_path(error(text), "inbounds[0].listen");
}

#[test]
fn rejects_socks5_credentials() {
    let text = r#"{"inbounds":[
            {"tag":"a","protocol":"socks5","listen":"127.0.0.1:1080","password":"x"}
        ]}"#;
    assert_path(error(text), "inbounds[0]");
}

#[test]
fn validates_shadowsocks_inbound() {
    let good = r#"{"inbounds":[{
            "tag":"ss","protocol":"shadowsocks","listen":"127.0.0.1:8388",
            "method":"2022-blake3-aes-128-gcm",
            "password":"MDEyMzQ1Njc4OWFiY2RlZg=="
        }]}"#;
    assert!(parse(good).is_ok());

    let bad_method = r#"{"inbounds":[{
            "tag":"ss","protocol":"shadowsocks","listen":"127.0.0.1:8388",
            "method":"aes-128-gcm","password":"MDEyMzQ1Njc4OWFiY2RlZg=="
        }]}"#;
    assert_path(error(bad_method), "inbounds[0].method");

    let bad_key = r#"{"inbounds":[{
            "tag":"ss","protocol":"shadowsocks","listen":"127.0.0.1:8388",
            "method":"2022-blake3-aes-128-gcm","password":"short"
        }]}"#;
    assert_path(error(bad_key), "inbounds[0].password");
}

#[cfg(feature = "tls")]
#[test]
fn rejects_file_paths_as_credentials() {
    let inbound_path = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"/etc/marmo/server.pem",
                   "private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(inbound_path), "inbounds[0].tls.certificate");

    let outbound_path = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"client_certificate":"/etc/marmo/client.pem",
                   "client_private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(outbound_path), "outbounds[0].tls.client_certificate");
}

#[cfg(feature = "tls")]
#[test]
fn validates_trojan_inbound() {
    let good = r#"{"inbounds":[{
            "tag":"tj","protocol":"trojan","listen":"127.0.0.1:443",
            "password":"secret",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert!(parse(good).is_ok());

    let missing_tls = r#"{"inbounds":[{
            "tag":"tj","protocol":"trojan","listen":"127.0.0.1:443",
            "password":"secret"
        }]}"#;
    assert_path(error(missing_tls), "inbounds[0].tls");

    let bad_fallback = r#"{"inbounds":[{
            "tag":"tj","protocol":"trojan","listen":"127.0.0.1:443",
            "password":"secret","fallback":"not-an-endpoint",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(bad_fallback), "inbounds[0].fallback");
}

#[cfg(feature = "quic")]
#[test]
fn validates_tuic() {
    let good_inbound = r#"{"inbounds":[{
            "tag":"tu","protocol":"tuic","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "password":"secret","auth_timeout_s":3,"congestion_control":"bbr",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","alpn":["h3"]}
        }]}"#;
    assert!(parse(good_inbound).is_ok());

    let missing_tls = r#"{"inbounds":[{
            "tag":"tu","protocol":"tuic","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret"
        }]}"#;
    assert_path(error(missing_tls), "inbounds[0].tls");

    let bad_timeout = r#"{"inbounds":[{
            "tag":"tu","protocol":"tuic","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret","auth_timeout_s":0,
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(bad_timeout), "inbounds[0].auth_timeout_s");

    let empty_alpn = r#"{"inbounds":[{
            "tag":"tu","protocol":"tuic","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","alpn":[]}
        }]}"#;
    assert_path(error(empty_alpn), "inbounds[0].tls.alpn");

    let good_outbound = r#"{"outbounds":[{
            "tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]}
        }]}"#;
    assert!(parse(good_outbound).is_ok());

    let pooled_outbound = r#"{"outbounds":[{
            "tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]},"mux":{"mode":"auto"}
        }]}"#;
    assert!(parse(pooled_outbound).is_ok());

    let protocol_mux = r#"{"outbounds":[{
            "tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]},"mux":{"mode":"protocol"}
        }]}"#;
    assert_path(error(protocol_mux), "outbounds[0].mux.mode");

    let explicit_udp = r#"{"outbounds":[{
            "tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
            "tls":{"alpn":["h3"]},"mux":{"udp":"stream"}
        }]}"#;
    assert_path(error(explicit_udp), "outbounds[0].mux.udp");

    let missing_outbound_tls = r#"{"outbounds":[{
            "tag":"tu","protocol":"tuic","server":"proxy.example:443",
            "uuid":"00000000-0000-0000-0000-000000000001","password":"secret"
        }]}"#;
    assert_path(error(missing_outbound_tls), "outbounds[0].tls");

    let tuic_field_on_trojan = r#"{"inbounds":[{
            "tag":"tj","protocol":"trojan","listen":"127.0.0.1:443","password":"secret",
            "congestion_control":"bbr",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(tuic_field_on_trojan), "inbounds[0]");
}

#[cfg(feature = "quic")]
#[test]
fn validates_tuic_multi_user() {
    fn inbound(users: serde_json::Value) -> String {
        json!({
            "inbounds": [{
                "tag": "tu",
                "protocol": "tuic",
                "listen": "127.0.0.1:443",
                "users": users,
                "tls": {
                    "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
                    "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
                }
            }]
        })
        .to_string()
    }

    let good = inbound(json!([
        { "uuid": "00000000-0000-0000-0000-000000000001", "password": "one" },
        { "uuid": "00000000-0000-0000-0000-000000000002", "password": "two" }
    ]));
    assert!(parse(&good).is_ok());

    let empty = inbound(json!([]));
    assert_path(error(&empty), "inbounds[0].users");

    let duplicate = inbound(json!([
        { "uuid": "00000000-0000-0000-0000-000000000001", "password": "one" },
        { "uuid": "00000000000000000000000000000001", "password": "two" }
    ]));
    assert_path(error(&duplicate), "inbounds[0].users[1].uuid");

    let invalid_uuid = inbound(json!([{ "uuid": "not-a-uuid", "password": "one" }]));
    assert_path(error(&invalid_uuid), "inbounds[0].users[0].uuid");

    let empty_password = inbound(json!([{
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": ""
    }]));
    assert_path(error(&empty_password), "inbounds[0].users[0].password");

    let unknown_field = inbound(json!([{
        "name": "alice",
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "one"
    }]));
    assert_json_path(error(&unknown_field), "inbounds[0].users[0].name");

    let id_on_tuic = inbound(json!([{
        "uuid": "00000000-0000-0000-0000-000000000001",
        "id": "alice",
        "password": "one"
    }]));
    assert_path(error(&id_on_tuic), "inbounds[0].users[0].id");

    let both = json!({
        "inbounds": [{
            "tag": "tu",
            "protocol": "tuic",
            "listen": "127.0.0.1:443",
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "secret",
            "users": [{
                "uuid": "00000000-0000-0000-0000-000000000002",
                "password": "two"
            }],
            "tls": {
                "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
                "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
            }
        }]
    })
    .to_string();
    assert_path(error(&both), "inbounds[0].users");

    let non_tuic = json!({
        "inbounds": [{
            "tag": "socks",
            "protocol": "socks5",
            "listen": "127.0.0.1:1080",
            "users": [{
                "uuid": "00000000-0000-0000-0000-000000000001",
                "password": "one"
            }]
        }]
    })
    .to_string();
    assert_path(error(&non_tuic), "inbounds[0].users");

    let at_cap: Vec<_> = (0..MAX_TUIC_USERS)
        .map(|index| json!({ "uuid": format!("{index:032x}"), "password": "p" }))
        .collect();
    assert!(parse(&inbound(json!(at_cap))).is_ok());

    let over_cap: Vec<_> = (0..=MAX_TUIC_USERS)
        .map(|index| json!({ "uuid": format!("{index:032x}"), "password": "p" }))
        .collect();
    assert_path(error(&inbound(json!(over_cap))), "inbounds[0].users");
}

#[cfg(feature = "http3")]
#[test]
fn validates_hysteria2() {
    let good_inbound = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443",
            "password":"secret","congestion":"brutal","udp":true,
            "masquerade":{"type":"string","content":"hello","status_code":200},
            "obfs":{"type":"salamander","password":"obfs-secret"},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","alpn":["h3"]}
        }]}"#;
    assert!(parse(good_inbound).is_ok());

    let missing_tls = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret"
        }]}"#;
    assert_path(error(missing_tls), "inbounds[0].tls");

    let bad_masquerade = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "masquerade":{"type":"string","status_code":99},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(bad_masquerade), "inbounds[0].masquerade.status_code");

    let provider_masquerade = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "masquerade":{"type":"provider"},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert!(parse(provider_masquerade).is_ok());

    let provider_with_content = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "masquerade":{"type":"provider","content":"x"},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(
        error(provider_with_content),
        "inbounds[0].masquerade.content",
    );

    let provider_with_headers = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "masquerade":{"type":"provider","headers":{"x-test":"v"}},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(
        error(provider_with_headers),
        "inbounds[0].masquerade.headers",
    );

    let provider_with_status = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "masquerade":{"type":"provider","status_code":201},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(
        error(provider_with_status),
        "inbounds[0].masquerade.status_code",
    );

    let good_outbound = r#"{"outbounds":[{
            "tag":"hy","protocol":"hysteria2","server":"proxy.example:443","password":"secret",
            "congestion":"bbr","bandwidth":{"up_bps":1000,"down_bps":2000},
            "obfs":{"type":"salamander","password":"obfs-secret"},
            "tls":{"alpn":["h3"]}
        }]}"#;
    assert!(parse(good_outbound).is_ok());

    let short_obfs = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "obfs":{"type":"salamander","password":"abc"},
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(short_obfs), "inbounds[0].obfs.password");

    let obfs_on_socks = r#"{"inbounds":[{
            "tag":"socks","protocol":"socks5","listen":"127.0.0.1:1080",
            "obfs":{"type":"salamander","password":"obfs-secret"}
        }]}"#;
    assert_path(error(obfs_on_socks), "inbounds[0]");

    let pooled_outbound = r#"{"outbounds":[{
            "tag":"hy","protocol":"hysteria2","server":"proxy.example:443","password":"secret",
            "congestion":"bbr","bandwidth":{"up_bps":1000,"down_bps":2000},
            "tls":{"alpn":["h3"]},"mux":{"mode":"auto"}
        }]}"#;
    assert!(parse(pooled_outbound).is_ok());

    let protocol_mux = r#"{"outbounds":[{
            "tag":"hy","protocol":"hysteria2","server":"proxy.example:443","password":"secret",
            "congestion":"bbr","bandwidth":{"up_bps":1000,"down_bps":2000},
            "tls":{"alpn":["h3"]},"mux":{"mode":"protocol"}
        }]}"#;
    assert_path(error(protocol_mux), "outbounds[0].mux.mode");

    let explicit_udp = r#"{"outbounds":[{
            "tag":"hy","protocol":"hysteria2","server":"proxy.example:443","password":"secret",
            "congestion":"bbr","bandwidth":{"up_bps":1000,"down_bps":2000},
            "tls":{"alpn":["h3"]},"mux":{"udp":"stream"}
        }]}"#;
    assert_path(error(explicit_udp), "outbounds[0].mux.udp");

    let brutal_without_bandwidth = r#"{"outbounds":[{
            "tag":"hy","protocol":"hysteria2","server":"proxy.example:443","password":"secret",
            "congestion":"brutal","tls":{"alpn":["h3"]}
        }]}"#;
    assert_path(error(brutal_without_bandwidth), "outbounds[0].bandwidth");

    let tuic_field_on_hysteria2 = r#"{"inbounds":[{
            "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443","password":"secret",
            "congestion_control":"bbr",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(tuic_field_on_hysteria2), "inbounds[0]");
}

#[cfg(feature = "http3")]
#[test]
fn validates_hysteria2_multi_user() {
    fn inbound(users: serde_json::Value) -> String {
        json!({
            "inbounds": [{
                "tag": "hy",
                "protocol": "hysteria2",
                "listen": "127.0.0.1:443",
                "users": users,
                "tls": {
                    "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
                    "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
                }
            }]
        })
        .to_string()
    }

    let good = inbound(json!([
        { "id": "alice", "password": "one" },
        { "id": "bob", "password": "a:b" }
    ]));
    assert!(parse(&good).is_ok());

    let empty = inbound(json!([]));
    assert_path(error(&empty), "inbounds[0].users");

    let at_cap: Vec<_> = (0..MAX_HYSTERIA2_USERS)
        .map(|index| json!({ "id": format!("user{index}"), "password": "p" }))
        .collect();
    assert!(parse(&inbound(json!(at_cap))).is_ok());

    let over_cap: Vec<_> = (0..=MAX_HYSTERIA2_USERS)
        .map(|index| json!({ "id": format!("user{index}"), "password": "p" }))
        .collect();
    assert_path(error(&inbound(json!(over_cap))), "inbounds[0].users");

    let duplicate = inbound(json!([
        { "id": "Alice", "password": "one" },
        { "id": "alice", "password": "two" }
    ]));
    assert_path(error(&duplicate), "inbounds[0].users[1].id");

    let empty_id = inbound(json!([{ "id": "", "password": "one" }]));
    assert_path(error(&empty_id), "inbounds[0].users[0].id");

    let colon_id = inbound(json!([{ "id": "a:b", "password": "one" }]));
    assert_path(error(&colon_id), "inbounds[0].users[0].id");

    let non_ascii_id = inbound(json!([{ "id": "álice", "password": "one" }]));
    assert_path(error(&non_ascii_id), "inbounds[0].users[0].id");

    let empty_password = inbound(json!([{ "id": "alice", "password": "" }]));
    assert_path(error(&empty_password), "inbounds[0].users[0].password");

    let uuid_on_hysteria2 = inbound(json!([{
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "one"
    }]));
    assert_path(error(&uuid_on_hysteria2), "inbounds[0].users[0].uuid");

    let name = inbound(json!([{ "name": "alice", "password": "one" }]));
    assert_json_path(error(&name), "inbounds[0].users[0].name");

    let both = json!({
        "inbounds": [{
            "tag": "hy",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:443",
            "password": "secret",
            "users": [{ "id": "alice", "password": "one" }],
            "tls": {
                "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
                "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
            }
        }]
    })
    .to_string();
    assert_path(error(&both), "inbounds[0].users");

    let neither = json!({
        "inbounds": [{
            "tag": "hy",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:443",
            "tls": {
                "certificate": "-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
                "private_key": "-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"
            }
        }]
    })
    .to_string();
    assert_path(error(&neither), "inbounds[0].password");

    let users_on_socks = json!({
        "inbounds": [{
            "tag": "socks",
            "protocol": "socks5",
            "listen": "127.0.0.1:1080",
            "users": [{ "id": "alice", "password": "one" }]
        }]
    })
    .to_string();
    assert_path(error(&users_on_socks), "inbounds[0].users");
}

#[cfg(feature = "tls")]
#[test]
fn validates_vless_inbound() {
    let good = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert!(parse(good).is_ok());

    let bad_uuid = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"nope",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
        }]}"#;
    assert_path(error(bad_uuid), "inbounds[0].uuid");

    let missing_ca = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","client_auth":"required"}
        }]}"#;
    assert_path(error(missing_ca), "inbounds[0].tls.client_ca");
}

#[cfg(all(feature = "tls", feature = "ws", feature = "http2"))]
#[test]
fn validates_vmess() {
    let good = r#"{"inbounds":[{
            "tag":"vm","protocol":"vmess","listen":"127.0.0.1:1080",
            "uuid":"00000000-0000-0000-0000-000000000001"
        }],"outbounds":[{
            "tag":"vm","protocol":"vmess","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "security":"chacha20-poly1305"
        }]}"#;
    assert!(parse(good).is_ok());

    let ws_without_tls = r#"{"inbounds":[{
            "tag":"vm","protocol":"vmess","listen":"127.0.0.1:1080",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"ws","path":"/ws"}
        }]}"#;
    assert_path(error(ws_without_tls), "inbounds[0].tls");

    let missing_uuid = r#"{"inbounds":[{
            "tag":"vm","protocol":"vmess","listen":"127.0.0.1:1080"
        }]}"#;
    assert_path(error(missing_uuid), "inbounds[0].uuid");

    let bad_security = r#"{"outbounds":[{
            "tag":"vm","protocol":"vmess","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "security":"none"
        }]}"#;
    assert_json_path(error(bad_security), "outbounds[0].security");

    let vless_security = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "security":"aes-128-gcm"
        }]}"#;
    assert_path(error(vless_security), "outbounds[0].security");

    let vmess_xudp = r#"{"outbounds":[{
            "tag":"vm","protocol":"vmess","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"udp":"xudp"}
        }]}"#;
    assert_path(error(vmess_xudp), "outbounds[0].mux.udp");

    let h2_without_tls = r#"{"outbounds":[{
            "tag":"vm","protocol":"vmess","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"h2"}
        }]}"#;
    assert_path(error(h2_without_tls), "outbounds[0].tls");
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn validates_mux_option() {
    let vless = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"protocol"}
        }]}"#;
    assert!(parse(vless).is_ok());

    let vmess = r#"{"outbounds":[{
            "tag":"vm","protocol":"vmess","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"protocol"}
        }]}"#;
    assert!(parse(vmess).is_ok());

    let xudp = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"off","udp":"xudp"}
        }]}"#;
    assert!(parse(xudp).is_ok());

    let protocol_xudp = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"protocol","udp":"xudp"}
        }]}"#;
    assert_path(error(protocol_xudp), "outbounds[0].mux.udp");

    let off_mux_udp = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"off","udp":"mux"}
        }]}"#;
    assert_path(error(off_mux_udp), "outbounds[0].mux.udp");

    let transport_tcp = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "mux":{"mode":"transport"}
        }]}"#;
    assert_path(error(transport_tcp), "outbounds[0].mux.mode");

    let xhttp_protocol = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp"},
            "mux":{"mode":"protocol"}
        }]}"#;
    assert_path(error(xhttp_protocol), "outbounds[0].mux.mode");

    let trojan = r#"{"outbounds":[{
            "tag":"tr","protocol":"trojan","server":"example.com:443",
            "password":"secret","tls":{"insecure":true},"mux":{"mode":"protocol"}
        }]}"#;
    assert_path(error(trojan), "outbounds[0]");

    let direct = r#"{"outbounds":[{
            "tag":"d","protocol":"direct","mux":{"mode":"off"}
        }]}"#;
    assert_path(error(direct), "outbounds[0]");
}

#[cfg(all(feature = "tls", feature = "ws", feature = "http2"))]
#[test]
fn validates_transport_shapes() {
    let tcp_with_path = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"tcp","path":"/x"}
        }]}"#;
    assert_path(error(tcp_with_path), "inbounds[0].transport");

    let h2_without_tls = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"h2"}
        }]}"#;
    assert_path(error(h2_without_tls), "outbounds[0].tls");

    let h2_without_alpn = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2"}
        }]}"#;
    // No alpn list is allowed; only a present list must contain h2.
    let result = parse(h2_without_alpn);
    assert!(result.is_ok(), "unexpected error: {result:?}");

    let bad_ws_subprotocol = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"ws","subprotocols":["bad token"]}
        }]}"#;
    assert_path(
        error(bad_ws_subprotocol),
        "outbounds[0].transport.subprotocols[0]",
    );
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn validates_grpc_transport() {
    let outbound = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"grpc","service_name":"svc"}
        }]}"#;
    assert!(parse(outbound).is_ok());

    let multi = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"grpc","service_name":"svc","multi_mode":true}
        }]}"#;
    assert!(parse(multi).is_ok());

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"grpc","service_name":"a/b"}
        }]}"#;
    assert!(parse(inbound).is_ok());

    let missing_tls = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"grpc"}
        }]}"#;
    assert_path(error(missing_tls), "outbounds[0].tls");

    let non_root_path = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"grpc","path":"/Tun"}
        }]}"#;
    assert_path(error(non_root_path), "outbounds[0].transport.path");

    let bad_service = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"grpc","service_name":"../x"}
        }]}"#;
    assert_path(error(bad_service), "outbounds[0].transport.service_name");

    let service_on_h2 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2","service_name":"svc"}
        }]}"#;
    assert_path(error(service_on_h2), "outbounds[0].transport.service_name");

    let multi_on_h2 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2","multi_mode":true}
        }]}"#;
    assert_path(error(multi_on_h2), "outbounds[0].transport.multi_mode");

    let alpn_mismatch = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["http/1.1"]},
            "transport":{"network":"grpc"}
        }]}"#;
    assert_path(error(alpn_mismatch), "outbounds[0].tls.alpn");

    let compression = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"grpc","compression":true}
        }]}"#;
    assert_path(error(compression), "outbounds[0].transport");
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn validates_xhttp_transport() {
    let outbound = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"xhttp","path":"/xhttp"}
        }]}"#;
    assert!(parse(outbound).is_ok());

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"xhttp","path":"/xhttp?token=1"}
        }]}"#;
    assert!(parse(inbound).is_ok());

    let missing_tls = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(missing_tls), "outbounds[0].tls");

    let alpn_mismatch = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["http/1.1"]},
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(alpn_mismatch), "outbounds[0].tls.alpn");

    let bad_required_alpn = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"http/1.1"},
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(bad_required_alpn), "outbounds[0].tls.required_alpn");

    let service_name = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","service_name":"svc"}
        }]}"#;
    assert_path(error(service_name), "outbounds[0].transport.service_name");

    let mux = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp"},
            "mux":{"mode":"protocol"}
        }]}"#;
    assert_path(error(mux), "outbounds[0].mux.mode");

    let bad_path = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","path":"/x#y"}
        }]}"#;
    assert_path(error(bad_path), "outbounds[0].transport.path");

    let compression = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","compression":true}
        }]}"#;
    assert_path(error(compression), "outbounds[0].transport");
}

#[cfg(all(feature = "tls", feature = "ws", feature = "http2"))]
#[test]
fn validates_xmux_transport() {
    let valid = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{
                "maxConnections":"1-3",
                "cMaxReuseTimes":64,
                "hMaxRequestTimes":"600-900",
                "hMaxReusableSecs":"1800-3000",
                "hKeepAlivePeriod":30
            }}
        }]}"#;
    assert!(parse(valid).is_ok());

    let concurrency = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{"maxConcurrency":8}}
        }]}"#;
    assert!(parse(concurrency).is_ok());

    let ws = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"ws","xmux":{"maxConnections":3}}
        }]}"#;
    assert_path(error(ws), "outbounds[0].transport.xmux");

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"xhttp","xmux":{"maxConnections":3}}
        }]}"#;
    assert_path(error(inbound), "inbounds[0].transport.xmux");

    let too_many_connections = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{"maxConnections":17}}
        }]}"#;
    assert_path(
        error(too_many_connections),
        "outbounds[0].transport.xmux.maxConnections",
    );

    let too_many_concurrent = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{"maxConcurrency":65}}
        }]}"#;
    assert_path(
        error(too_many_concurrent),
        "outbounds[0].transport.xmux.maxConcurrency",
    );

    let both = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{
                "maxConnections":3,"maxConcurrency":8
            }}
        }]}"#;
    assert_path(error(both), "outbounds[0].transport.xmux");

    let bad_keepalive = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{"hKeepAlivePeriod":3601}}
        }]}"#;
    assert_path(
        error(bad_keepalive),
        "outbounds[0].transport.xmux.hKeepAlivePeriod",
    );

    let negative_range = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"xhttp","xmux":{"maxConnections":"-1-2"}}
        }]}"#;
    assert_json_path(
        error(negative_range),
        "outbounds[0].transport.xmux.maxConnections",
    );
}

#[cfg(feature = "http3")]
#[test]
fn validates_xhttp_h3_transport() {
    let outbound = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h3"],"required_alpn":"h3"},
            "transport":{"network":"xhttp","path":"/xhttp"}
        }]}"#;
    assert!(parse(outbound).is_ok());

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","alpn":["h3"]},
            "transport":{"network":"xhttp","path":"/xhttp"}
        }]}"#;
    assert!(parse(inbound).is_ok());

    let missing_required = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h3"]},
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(missing_required), "outbounds[0].tls.required_alpn");

    let mixed = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2","h3"],"required_alpn":"h3"},
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(mixed), "outbounds[0].tls.alpn");

    let inbound_mixed = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----","alpn":["h2","h3"]},
            "transport":{"network":"xhttp"}
        }]}"#;
    assert_path(error(inbound_mixed), "inbounds[0].tls.alpn");
}

#[cfg(all(feature = "http2", feature = "http3"))]
#[test]
fn validates_xhttp_stream_up_mode() {
    let outbound = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"xhttp","mode":"stream-up","path":"/xhttp"}
        }]}"#;
    assert!(parse(outbound).is_ok());

    let h3 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h3"],"required_alpn":"h3"},
            "transport":{"network":"xhttp","mode":"stream-up","path":"/xhttp"}
        }]}"#;
    assert!(parse(h3).is_ok());

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"xhttp","mode":"stream-up","path":"/xhttp"}
        }]}"#;
    assert!(parse(inbound).is_ok());

    let mode_on_h2 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2","mode":"stream-up","path":"/h2"}
        }]}"#;
    assert_path(error(mode_on_h2), "outbounds[0].transport.mode");

    let mode_on_tcp = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"tcp","mode":"stream-up"}
        }]}"#;
    assert_path(error(mode_on_tcp), "outbounds[0].transport");

    let auto = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"xhttp","mode":"auto"}
        }]}"#;
    assert!(parse(auto).is_ok());

    let auto_on_h2 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2","mode":"auto"}
        }]}"#;
    assert_path(error(auto_on_h2), "outbounds[0].transport.mode");
}

#[cfg(all(feature = "tls", feature = "http2"))]
#[test]
fn validates_xhttp_packet_up_mode() {
    let outbound = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"xhttp","mode":"packet-up","path":"/xhttp"}
        }]}"#;
    assert!(parse(outbound).is_ok());

    let inbound = r#"{"inbounds":[{
            "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"},
            "transport":{"network":"xhttp","mode":"packet-up","path":"/xhttp"}
        }]}"#;
    assert!(parse(inbound).is_ok());

    let auto = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com","alpn":["h2"],"required_alpn":"h2"},
            "transport":{"network":"xhttp","mode":"auto"}
        }]}"#;
    assert!(parse(auto).is_ok());

    let auto_on_h2 = r#"{"outbounds":[{
            "tag":"vl","protocol":"vless","server":"example.com:443",
            "uuid":"00000000-0000-0000-0000-000000000001",
            "tls":{"sni":"example.com"},
            "transport":{"network":"h2","mode":"auto"}
        }]}"#;
    assert_path(error(auto_on_h2), "outbounds[0].transport.mode");
}

#[test]
fn rejects_reserved_outbound_tags() {
    assert_path(
        error(r#"{"outbounds":[{"tag":"reject","protocol":"direct"}]}"#),
        "outbounds[0].tag",
    );
    assert_path(
        error(r#"{"outbounds":[{"tag":"direct","protocol":"http","server":"example.com:80"}]}"#),
        "outbounds[0].tag",
    );
}

#[test]
fn validates_direct_and_http() {
    assert_path(
        error(r#"{"outbounds":[{"tag":"d","protocol":"direct","server":"example.com:80"}]}"#),
        "outbounds[0]",
    );
    assert_path(
        error(r#"{"outbounds":[{"tag":"h","protocol":"http"}]}"#),
        "outbounds[0].server",
    );
    assert!(
        parse(r#"{"outbounds":[{"tag":"h","protocol":"http","server":"example.com:80"}]}"#).is_ok()
    );
}

#[test]
fn validates_sniffing_options() {
    let all = r#"{"inbounds":[{
            "tag":"s","protocol":"socks5","listen":"127.0.0.1:1080",
            "sniffing":{"enabled":true}
        }]}"#;
    assert!(parse(all).is_ok());

    let none = r#"{"inbounds":[{
            "tag":"s","protocol":"socks5","listen":"127.0.0.1:1080",
            "sniffing":{"enabled":false,"protocols":["tls"]}
        }]}"#;
    assert_path(error(none), "inbounds[0].sniffing.protocols");

    let empty = r#"{"inbounds":[{
            "tag":"s","protocol":"socks5","listen":"127.0.0.1:1080",
            "sniffing":{"enabled":true,"protocols":[]}
        }]}"#;
    assert_path(error(empty), "inbounds[0].sniffing.protocols");

    let duplicate = r#"{"inbounds":[{
            "tag":"s","protocol":"socks5","listen":"127.0.0.1:1080",
            "sniffing":{"enabled":true,"protocols":["tls","tls"]}
        }]}"#;
    assert_path(error(duplicate), "inbounds[0].sniffing.protocols[1]");

    let unknown = r#"{"inbounds":[{
            "tag":"s","protocol":"socks5","listen":"127.0.0.1:1080",
            "sniffing":{"enabled":true,"unknown":true}
        }]}"#;
    assert_json_path(error(unknown), "inbounds[0].sniffing.unknown");
}

#[test]
fn validates_selectors() {
    let unknown = r#"{"outbounds":[
            {"tag":"s","protocol":"selector","nodes":["missing"],"strategy":"manual"}
        ]}"#;
    assert_path(error(unknown), "outbounds[0].nodes[0]");

    let self_ref = r#"{"outbounds":[
            {"tag":"s","protocol":"selector","nodes":["s"],"strategy":"manual"}
        ]}"#;
    assert_path(error(self_ref), "outbounds[0].nodes[0]");

    let nested = r#"{"outbounds":[
            {"tag":"a","protocol":"selector","nodes":["b"],"strategy":"manual"},
            {"tag":"b","protocol":"selector","nodes":["a"],"strategy":"manual"}
        ]}"#;
    assert_path(error(nested), "outbounds[0].nodes[0]");

    let bad_health = r#"{"outbounds":[
            {"tag":"a","protocol":"direct"},
            {"tag":"s","protocol":"selector","nodes":["a"],"strategy":"manual",
             "health_check":{"target":"example.com:443","interval_s":5,"timeout_s":10}}
        ]}"#;
    assert_path(error(bad_health), "outbounds[1].health_check");
}

#[cfg(feature = "tls")]
#[test]
fn restricts_insecure_tls_to_loopback() {
    let loopback = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"127.0.0.1:443",
            "password":"secret","tls":{"insecure":true}
        }]}"#;
    assert!(parse(loopback).is_ok());

    let public = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"example.com:443",
            "password":"secret","tls":{"insecure":true}
        }]}"#;
    assert_path(error(public), "outbounds[0].tls.insecure");

    let name = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"localhost:443",
            "password":"secret","tls":{"insecure":true}
        }]}"#;
    assert_path(error(name), "outbounds[0].tls.insecure");
}

#[cfg(feature = "tls")]
#[test]
fn validates_tls_and_alpn() {
    let certificate_without_key = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"example.com:443",
            "password":"secret","tls":{"client_certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----"}
        }]}"#;
    assert_path(
        error(certificate_without_key),
        "outbounds[0].tls.client_certificate",
    );

    let missing_sni = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"192.0.2.1:443",
            "password":"secret","tls":{}
        }]}"#;
    assert_path(error(missing_sni), "outbounds[0].tls.sni");

    let duplicate_alpn = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"example.com:443",
            "password":"secret","tls":{"alpn":["h2","h2"]}
        }]}"#;
    assert_path(error(duplicate_alpn), "outbounds[0].tls.alpn[1]");

    let required_missing = r#"{"outbounds":[{
            "tag":"t","protocol":"trojan","server":"example.com:443",
            "password":"secret","tls":{"alpn":["h2"],"required_alpn":"http/1.1"}
        }]}"#;
    assert_path(error(required_missing), "outbounds[0].tls.required_alpn");
}

#[test]
fn validates_process_bounds() {
    assert_path(
        error(r#"{"process":{"cache_ttl_s":3601}}"#),
        "process.cache_ttl_s",
    );
    assert_path(
        error(r#"{"process":{"lookup_timeout_ms":0}}"#),
        "process.lookup_timeout_ms",
    );
    assert_path(
        error(r#"{"process":{"max_inflight":1025}}"#),
        "process.max_inflight",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"process_name":[""],"outbound":"direct"}]}}"#),
        "route.rules[0].process_name[0]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"process_path":["/a","/a"],"outbound":"direct"}]}}"#),
        "route.rules[0].process_path[1]",
    );
}

#[test]
fn validates_route() {
    assert_path(error(r#"{"route":{"final":"missing"}}"#), "route.final");
    assert_path(
        error(r#"{"route":{"rules":[{"outbound":"missing"}]}}"#),
        "route.rules[0].outbound",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"ip_cidr":["nope"],"outbound":"direct"}]}}"#),
        "route.rules[0].ip_cidr",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain":[""],"outbound":"direct"}]}}"#),
        "route.rules[0].domain",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain_keyword":["例"],"outbound":"direct"}]}}"#),
        "route.rules[0].domain_keyword[0]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain":["*.example.com"],"outbound":"direct"}]}}"#),
        "route.rules[0].domain[0]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain_suffix":["example.com:443"],"outbound":"direct"}]}}"#),
        "route.rules[0].domain_suffix[0]",
    );
    assert!(
        parse(r#"{"route":{"rules":[{"domain_suffix":[".example.com"],"outbound":"direct"}]}}"#)
            .is_ok()
    );
    assert_path(
        error(r#"{"route":{"rules":[{"port":[],"outbound":"direct"}]}}"#),
        "route.rules[0].port",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain_keyword":[""],"outbound":"direct"}]}}"#),
        "route.rules[0].domain_keyword[0]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"domain_set":[],"outbound":"direct"}]}}"#),
        "route.rules[0].domain_set",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"geoip":["a","a"],"outbound":"direct"}]}}"#),
        "route.rules[0].geoip[1]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"port_range":[[9000,8000]],"outbound":"direct"}]}}"#),
        "route.rules[0].port_range[0]",
    );
    assert_path(
        error(r#"{"route":{"rules":[{"port_range":[],"outbound":"direct"}]}}"#),
        "route.rules[0].port_range",
    );
    let unknown_inbound = r#"{
          "inbounds":[{"tag":"socks","protocol":"socks5","listen":"127.0.0.1:1"}],
          "route":{"rules":[{"inbound":["missing"],"outbound":"direct"}]}
        }"#;
    assert_path(error(unknown_inbound), "route.rules[0].inbound[0]");
    let known_inbound = r#"{
          "inbounds":[{"tag":"socks","protocol":"socks5","listen":"127.0.0.1:1"}],
          "route":{"rules":[{"inbound":["socks"],"outbound":"direct"}]}
        }"#;
    assert!(parse(known_inbound).is_ok());
}

#[cfg(feature = "dns")]
#[test]
fn accepts_dns_for_builtin_and_injection() {
    assert!(parse(r#"{"dns":{}}"#).is_ok());
    let full = r#"{
          "dns": {
            "servers": [
              { "protocol": "https", "address": "1.1.1.1:443", "path": "/dns-query" },
              { "protocol": "tls", "address": "8.8.8.8:853", "server_name": "dns.google" }
            ],
            "fallback": [{ "protocol": "udp", "address": "1.0.0.1:53" }],
            "tls": { "ca": "pem" }
          }
        }"#;
    assert!(parse(full).is_ok());
}

#[cfg(feature = "dns")]
#[test]
fn rejects_bad_dns_addresses() {
    assert_path(
        error(r#"{"dns":{"servers":[{"protocol":"udp","address":"dns.example:53"}]}}"#),
        "dns.servers[0].address",
    );
    assert_path(
        error(r#"{"dns":{"servers":[{"protocol":"udp","address":"1.1.1.1:0"}]}}"#),
        "dns.servers[0].address",
    );
}

#[cfg(feature = "dns")]
#[test]
fn rejects_dns_protocol_fields() {
    assert_path(
        error(
            r#"{"dns":{"servers":[{"protocol":"udp","address":"1.1.1.1:53","server_name":"x"}]}}"#,
        ),
        "dns.servers[0].server_name",
    );
    assert_path(
        error(r#"{"dns":{"servers":[{"protocol":"tls","address":"1.1.1.1:853","path":"/x"}]}}"#),
        "dns.servers[0].path",
    );
    assert_path(
        error(r#"{"dns":{"servers":[{"protocol":"https","address":"1.1.1.1:443","path":"x"}]}}"#),
        "dns.servers[0].path",
    );
}

#[cfg(feature = "dns")]
#[test]
fn rejects_duplicate_dns_servers() {
    let text = r#"{"dns":{"servers":[
            {"protocol":"udp","address":"1.1.1.1:53"},
            {"protocol":"udp","address":"1.1.1.1:53"}
        ]}}"#;
    assert_path(error(text), "dns.servers[1]");
}

#[cfg(feature = "dns")]
#[test]
fn rejects_bad_dns_ranges() {
    assert_path(error(r#"{"dns":{"timeout_ms":99}}"#), "dns.timeout_ms");
    assert_path(error(r#"{"dns":{"max_inflight":0}}"#), "dns.max_inflight");
    assert_path(
        error(r#"{"dns":{"min_ttl_s":10,"max_ttl_s":5}}"#),
        "dns.min_ttl_s",
    );
    assert_path(
        error(r#"{"dns":{"negative_ttl_s":3601}}"#),
        "dns.negative_ttl_s",
    );
}

#[cfg(feature = "dns")]
#[test]
fn rejects_dns_fallback_without_servers() {
    assert_path(
        error(r#"{"dns":{"fallback":[{"protocol":"udp","address":"1.0.0.1:53"}]}}"#),
        "dns.fallback",
    );
}

#[cfg(feature = "dns")]
#[test]
fn rejects_too_many_dns_servers() {
    let servers = (1..=9)
        .map(|index| format!(r#"{{"protocol":"udp","address":"1.1.1.{index}:53"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(r#"{{"dns":{{"servers":[{servers}]}}}}"#);
    assert_path(error(&text), "dns.servers");
}

#[cfg(all(
    feature = "tls",
    feature = "ws",
    feature = "http2",
    feature = "quic",
    feature = "http3"
))]
#[test]
fn rejected_document_parity_table() {
    let cases: &[(&str, &str, &str)] = &[
        (r#"{"version":1}"#, "version", "version 1 is not supported"),
        (
            r#"{"limits":{"max_connections":70000}}"#,
            "limits.max_connections",
            "must be at most 65535",
        ),
        (
            r#"{"limits":{"handshake_timeout_s":0}}"#,
            "limits.handshake_timeout_s",
            "must be 1..600",
        ),
        (
            r#"{"process":{"cache_ttl_s":3601}}"#,
            "process.cache_ttl_s",
            "must be at most 3600",
        ),
        (
            r#"{"dns":{"fallback":[{"address":"1.1.1.1:53","protocol":"udp"}]}}"#,
            "dns.fallback",
            "requires at least one dns.servers entry",
        ),
        (
            r#"{"dns":{"servers":[{"address":"1.1.1.1:53","protocol":"udp"},{"address":"1.1.1.1:53","protocol":"udp"}]}}"#,
            "dns.servers[1]",
            "duplicate protocol and address",
        ),
        (
            r#"{"dns":{"timeout_ms":99}}"#,
            "dns.timeout_ms",
            "must be 100..30000",
        ),
        (
            r#"{"inbounds":[{"tag":"","protocol":"socks5","listen":"127.0.0.1:1"}]}"#,
            "inbounds[0].tag",
            "must not be empty",
        ),
        (
            r#"{"inbounds":[{"tag":"a","protocol":"socks5","listen":"127.0.0.1:1"},{"tag":"a","protocol":"socks5","listen":"127.0.0.1:2"}]}"#,
            "inbounds[1].tag",
            "duplicate 'a'",
        ),
        (
            r#"{"inbounds":[{"tag":"a","protocol":"socks5","listen":"localhost:1080"}]}"#,
            "inbounds[0].listen",
            "must be an IP endpoint",
        ),
        (
            r#"{"inbounds":[{"tag":"a","protocol":"socks5","listen":"127.0.0.1:1","password":"x"}]}"#,
            "inbounds[0]",
            "socks5/http do not take credentials",
        ),
        (
            r#"{"inbounds":[{"tag":"s","protocol":"shadowsocks","listen":"127.0.0.1:1","method":"2022-blake3-aes-128-gcm","password":"bad"}]}"#,
            "inbounds[0].password",
            "invalid base64 or key length",
        ),
        (
            r#"{"inbounds":[{"tag":"t","protocol":"trojan","listen":"127.0.0.1:1","password":"","tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}}]}"#,
            "inbounds[0].password",
            "must not be empty",
        ),
        (
            r#"{"inbounds":[{"tag":"u","protocol":"tuic","listen":"127.0.0.1:1","users":[],"tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}}]}"#,
            "inbounds[0].users",
            "must not be empty",
        ),
        (
            r#"{"inbounds":[{"tag":"h","protocol":"hysteria2","listen":"127.0.0.1:1","tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}}]}"#,
            "inbounds[0].password",
            "required for hysteria2 unless users is set",
        ),
        (
            r#"{"inbounds":[{"tag":"v","protocol":"vless","listen":"127.0.0.1:1","uuid":"00000000-0000-0000-0000-000000000001"}]}"#,
            "inbounds[0].tls",
            "required for vless",
        ),
        (
            r#"{"inbounds":[{"tag":"v","protocol":"vless","listen":"127.0.0.1:1","uuid":"00000000-0000-0000-0000-000000000001","tls":{"certificate":"file.pem","private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}}]}"#,
            "inbounds[0].tls.certificate",
            "must be inline PEM",
        ),
        (
            r#"{"inbounds":[{"tag":"a","protocol":"socks5","listen":"127.0.0.1:1","sniffing":{"protocols":["tls"]}}]}"#,
            "inbounds[0].sniffing.protocols",
            "requires enabled",
        ),
        (
            r#"{"outbounds":[{"tag":"h","protocol":"http"}]}"#,
            "outbounds[0].server",
            "required for http",
        ),
        (
            r#"{"outbounds":[{"tag":"s","protocol":"shadowsocks","server":"127.0.0.1:1"}]}"#,
            "outbounds[0].method",
            "required for shadowsocks",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","strategy":"manual","nodes":[]}]}"#,
            "outbounds[0].nodes",
            "must not be empty",
        ),
        (
            r#"{"outbounds":[{"tag":"g","protocol":"selector","strategy":"manual","nodes":["missing"]}]}"#,
            "outbounds[0].nodes[0]",
            "unknown 'missing'",
        ),
        (
            r#"{"outbounds":[{"tag":"reject","protocol":"direct"}]}"#,
            "outbounds[0].tag",
            "'reject' is reserved",
        ),
        (
            r#"{"outbounds":[{"tag":"direct","protocol":"http","server":"127.0.0.1:1"}]}"#,
            "outbounds[0].tag",
            "'direct' is reserved for direct",
        ),
        (
            r#"{"outbounds":[{"tag":"t","protocol":"trojan","server":"192.0.2.1:1","password":"x","tls":{"insecure":true}}]}"#,
            "outbounds[0].tls.insecure",
            "only allowed for a loopback test server",
        ),
        (
            r#"{"outbounds":[{"tag":"t","protocol":"trojan","server":"127.0.0.1:1","password":"x","tls":{}}]}"#,
            "outbounds[0].tls.sni",
            "required for an IP server",
        ),
        (
            r#"{"outbounds":[{"tag":"t","protocol":"tuic","server":"127.0.0.1:1","uuid":"00000000-0000-0000-0000-000000000001","password":"x","heartbeat_s":3601,"tls":{"sni":"localhost"}}]}"#,
            "outbounds[0].heartbeat_s",
            "must be 0..3600",
        ),
        (
            r#"{"outbounds":[{"tag":"h","protocol":"hysteria2","server":"127.0.0.1:1","password":"x","congestion":"brutal","tls":{"sni":"localhost"}}]}"#,
            "outbounds[0].bandwidth",
            "brutal requires a positive",
        ),
        (
            r#"{"outbounds":[{"tag":"v","protocol":"vless","server":"127.0.0.1:1","uuid":"00000000-0000-0000-0000-000000000001","mux":{"mode":"transport"}}]}"#,
            "outbounds[0].mux.mode",
            "transport reuse requires h2 or grpc",
        ),
        (
            r#"{"route":{"final":"missing"}}"#,
            "route.final",
            "unknown outbound 'missing'",
        ),
        (
            r#"{"route":{"final":"direct","rules":[{"domain":["bad domain"],"outbound":"direct"}]}}"#,
            "route.rules[0].domain[0]",
            "invalid domain",
        ),
    ];
    for (text, path, fragment) in cases {
        let result = match Config::from_json(text) {
            Ok(_) => panic!("config should be rejected: {text}"),
            Err(error) => error,
        };
        match result {
            ConfigError::Validate { path: got, message } => {
                if !cfg!(feature = "dns") && path.starts_with("dns.") {
                    assert_eq!(got, "dns", "for {text}");
                    assert!(message.contains("dns support is not compiled in"));
                } else {
                    assert_eq!(&got, path, "for {text}");
                    assert!(
                        message.contains(fragment),
                        "unexpected message {message:?} for {text}"
                    );
                }
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}

#[cfg(any(
    not(feature = "tls"),
    not(feature = "ws"),
    not(feature = "http2"),
    not(feature = "quic"),
    not(feature = "http3")
))]
fn assert_capability(text: &str, expected_path: &str, capability: &str, feature: &str) {
    match error(text) {
        ConfigError::Validate { path, message } => {
            assert_eq!(path, expected_path);
            assert!(
                message.contains(&format!(
                    "{capability} support is not compiled in; enable the `{feature}` feature"
                )),
                "unexpected message: {message}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[cfg(not(feature = "tls"))]
#[test]
fn capability_gate_rejects_disabled_tls() {
    let inbound = r#"{"inbounds":[{
        "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
        "uuid":"00000000-0000-0000-0000-000000000001",
        "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
               "private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
    }]}"#;
    assert_capability(inbound, "inbounds[0].tls", "TLS", "tls");
    let outbound = r#"{"outbounds":[{
        "tag":"tj","protocol":"trojan","server":"example.com:443",
        "password":"secret","tls":{"sni":"example.com"}
    }]}"#;
    assert_capability(outbound, "outbounds[0].tls", "TLS", "tls");
}

#[cfg(not(feature = "ws"))]
#[test]
fn capability_gate_rejects_disabled_ws() {
    let outbound = r#"{"outbounds":[{
        "tag":"vm","protocol":"vmess","server":"example.com:443",
        "uuid":"00000000-0000-0000-0000-000000000001",
        "transport":{"network":"ws","path":"/ws"}
    }]}"#;
    assert_capability(
        outbound,
        "outbounds[0].transport.network",
        "WebSocket",
        "ws",
    );
}

#[cfg(not(feature = "http2"))]
#[test]
fn capability_gate_rejects_disabled_http2() {
    let outbound = r#"{"outbounds":[{
        "tag":"vm","protocol":"vmess","server":"example.com:443",
        "uuid":"00000000-0000-0000-0000-000000000001",
        "transport":{"network":"h2","path":"/h2"}
    }]}"#;
    assert_capability(
        outbound,
        "outbounds[0].transport.network",
        "HTTP/2",
        "http2",
    );
}

#[cfg(not(feature = "quic"))]
#[test]
fn capability_gate_rejects_disabled_quic() {
    let inbound = r#"{"inbounds":[{
        "tag":"tu","protocol":"tuic","listen":"127.0.0.1:443",
        "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
        "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
               "private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
    }],
    "route":{"final":"missing"}}"#;
    assert_capability(inbound, "inbounds[0]", "QUIC", "quic");
    let outbound = r#"{"outbounds":[{
        "tag":"tu","protocol":"tuic","server":"example.com:443",
        "uuid":"00000000-0000-0000-0000-000000000001","password":"secret",
        "tls":{"sni":"example.com","alpn":["h3"]}
    }]}"#;
    assert_capability(outbound, "outbounds[0]", "QUIC", "quic");
}

#[cfg(not(feature = "http3"))]
#[test]
fn capability_gate_rejects_disabled_http3() {
    let inbound = r#"{"inbounds":[{
        "tag":"hy","protocol":"hysteria2","listen":"127.0.0.1:443",
        "password":"secret",
        "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
               "private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----"}
    }]}"#;
    assert_capability(inbound, "inbounds[0]", "HTTP/3", "http3");
    let outbound = r#"{"outbounds":[{
        "tag":"hy","protocol":"hysteria2","server":"example.com:443",
        "password":"secret","congestion":"bbr",
        "bandwidth":{"up_bps":1000,"down_bps":2000},
        "tls":{"sni":"example.com","alpn":["h3"]}
    }]}"#;
    assert_capability(outbound, "outbounds[0]", "HTTP/3", "http3");
}

#[cfg(all(feature = "tls", not(feature = "http3")))]
#[test]
fn capability_gate_rejects_xhttp_h3_without_http3() {
    let inbound = r#"{"inbounds":[{
        "tag":"vl","protocol":"vless","listen":"127.0.0.1:443",
        "uuid":"00000000-0000-0000-0000-000000000001",
        "tls":{"certificate":"-----BEGIN CERTIFICATE----- x -----END CERTIFICATE-----",
               "private_key":"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----",
               "alpn":["h3"]},
        "transport":{"network":"xhttp","mode":"stream-one","path":"/xhttp"}
    }]}"#;
    assert_capability(inbound, "inbounds[0].tls.alpn", "HTTP/3", "http3");
}
