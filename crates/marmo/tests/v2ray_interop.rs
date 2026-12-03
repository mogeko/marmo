//! VLESS HTTP/2 interop against V2Ray 5.x.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test v2ray_interop -- --ignored --nocapture`.
//! Override the binary with `MARMO_V2RAY_BIN`.

mod support;

use std::net::SocketAddr;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn marmo_inbound() -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "vless",
            "protocol": "vless",
            "listen": "127.0.0.1:0",
            "uuid": "{UUID}",
            "tls": {{
              "certificate": {},
              "private_key": {},
              "alpn": ["h2"]
            }},
            "transport": {{ "network": "h2", "host": "localhost", "path": "/h2" }}
          }}],
          "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        json_string(SERVER_CERT_PEM),
        json_string(SERVER_KEY_PEM)
    )
}

fn marmo_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "vless",
            "protocol": "vless",
            "server": "{server}",
            "uuid": "{UUID}",
            "tls": {{ "sni": "localhost", "insecure": true, "alpn": ["h2"] }},
            "transport": {{ "network": "h2", "host": "localhost", "path": "/h2" }}
          }}],
          "route": {{ "final": "vless" }}
        }}"#
    )
}

fn v2ray_client(socks_port: u16, server: SocketAddr) -> String {
    format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [{{
            "listen": "127.0.0.1",
            "port": {socks_port},
            "protocol": "socks",
            "settings": {{ "auth": "noauth", "udp": true }}
          }}],
          "outbounds": [{{
            "protocol": "vless",
            "settings": {{
              "vnext": [{{
                "address": "127.0.0.1",
                "port": {},
                "users": [{{ "id": "{UUID}", "encryption": "none" }}]
              }}]
            }},
            "streamSettings": {{
              "network": "h2",
              "security": "tls",
              "tlsSettings": {{
                "serverName": "localhost",
                "allowInsecure": true,
                "alpn": ["h2"]
              }},
              "httpSettings": {{ "host": ["localhost"], "path": "/h2" }}
            }}
          }}]
        }}"#,
        server.port()
    )
}

fn v2ray_server(port: u16) -> String {
    format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [{{
            "listen": "127.0.0.1",
            "port": {port},
            "protocol": "vless",
            "settings": {{
              "clients": [{{ "id": "{UUID}" }}],
              "decryption": "none"
            }},
            "streamSettings": {{
              "network": "h2",
              "security": "tls",
              "tlsSettings": {{
                "certificates": [{{
                  "certificateFile": "{SERVER_CERT_PATH}",
                  "keyFile": "{SERVER_KEY_PATH}"
                }}],
                "alpn": ["h2"]
              }},
              "httpSettings": {{ "host": ["localhost"], "path": "/h2" }}
            }}
          }}],
          "outbounds": [{{
            "protocol": "freedom",
            "settings": {{ "finalRules": [
              {{ "action": "allow", "ip": ["127.0.0.0/8"] }}
            ] }}
          }}]
        }}"#
    )
}

fn spawn_v2ray(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "v2ray",
        &binary("v2ray", "MARMO_V2RAY_BIN"),
        &["run", "-c"],
        config,
        "json",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local v2ray binary"]
async fn v2ray_client_relays_tcp_to_marmo() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_v2ray(&v2ray_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, echo).await;
    client.write_all(b"v2ray h2 tcp").await.expect("write");
    let mut buffer = [0_u8; 12];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"v2ray h2 tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local v2ray binary"]
async fn v2ray_client_relays_udp_to_marmo() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_v2ray(&v2ray_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"v2ray h2 udp").await;
    assert_eq!(payload, b"v2ray h2 udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local v2ray binary"]
async fn marmo_outbound_relays_tcp_to_v2ray() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_v2ray(&v2ray_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"marmo h2 tcp").await.expect("write");
    let mut buffer = [0_u8; 12];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"marmo h2 tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local v2ray binary"]
async fn marmo_outbound_relays_udp_to_v2ray() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_v2ray(&v2ray_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo h2 udp").await;
    assert_eq!(payload, b"marmo h2 udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}
