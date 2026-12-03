//! Trojan interop against a local Xray binary.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test trojan_interop -- --ignored --nocapture`.
//! Override the binary with `MARMO_XRAY_BIN`.

mod support;

use std::net::SocketAddr;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASSWORD: &str = "trojan-interop-secret";
/// SHA-256 of the DER leaf certificate in the TLS test fixture.
const CERT_PIN: &str = "ed608c59dc77d50801ed0889fad68623277e400daec375869965a27e90b5ba6f";

fn marmo_inbound() -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "trojan-in",
            "protocol": "trojan",
            "listen": "127.0.0.1:0",
            "password": "{PASSWORD}",
            "tls": {{
              "certificate": {},
              "private_key": {}
            }}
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
            "tag": "trojan",
            "protocol": "trojan",
            "server": "{server}",
            "password": "{PASSWORD}",
            "tls": {{ "sni": "localhost", "insecure": true }}
          }}],
          "route": {{ "final": "trojan" }}
        }}"#
    )
}

fn xray_client(socks_port: u16, server: SocketAddr) -> String {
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
            "protocol": "trojan",
            "settings": {{
              "servers": [{{
                "address": "127.0.0.1",
                "port": {},
                "password": "{PASSWORD}"
              }}]
            }},
            "streamSettings": {{
              "network": "tcp",
              "security": "tls",
              "tlsSettings": {{
                "serverName": "localhost",
                "pinnedPeerCertSha256": "{CERT_PIN}"
              }}
            }}
          }}]
        }}"#,
        server.port()
    )
}

fn xray_server(port: u16) -> String {
    format!(
        r#"{{
          "log": {{ "loglevel": "warning" }},
          "inbounds": [{{
            "listen": "127.0.0.1",
            "port": {port},
            "protocol": "trojan",
            "settings": {{ "clients": [{{ "password": "{PASSWORD}" }}] }},
            "streamSettings": {{
              "network": "tcp",
              "security": "tls",
              "tlsSettings": {{
                "certificates": [{{
                  "certificateFile": "{SERVER_CERT_PATH}",
                  "keyFile": "{SERVER_KEY_PATH}"
                }}]
              }}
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

fn spawn_xray(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "xray",
        &binary("xray", "MARMO_XRAY_BIN"),
        &["run", "-c"],
        config,
        "json",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local xray binary"]
async fn xray_client_relays_tcp_to_marmo() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_xray(&xray_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, echo).await;
    client.write_all(b"trojan tcp").await.expect("write");
    let mut buffer = [0_u8; 10];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"trojan tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local xray binary"]
async fn xray_client_relays_udp_to_marmo() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_xray(&xray_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"trojan udp").await;
    assert_eq!(payload, b"trojan udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local xray binary"]
async fn marmo_outbound_relays_tcp_to_xray() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_xray(&xray_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"marmo trojan").await.expect("write");
    let mut buffer = [0_u8; 12];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"marmo trojan");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local xray binary"]
async fn marmo_outbound_relays_udp_to_xray() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_xray(&xray_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo trojan udp").await;
    assert_eq!(payload, b"marmo trojan udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}
