//! Trojan interop against trojan-gfw.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test trojan_gfw_interop -- --ignored --nocapture`.
//! Override the binary with `MARMO_TROJAN_BIN`.
//!
//! trojan-gfw 1.16.0 is an x86_64 build on some hosts; this harness only
//! spawns the configured binary and does not assume the architecture.

mod support;

use std::net::SocketAddr;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASSWORD: &str = "trojan-gfw-interop-secret";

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
              "private_key": {},
              "alpn": []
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
            "tls": {{ "sni": "localhost", "insecure": true, "alpn": [] }}
          }}],
          "route": {{ "final": "trojan" }}
        }}"#
    )
}

fn trojan_gfw_client(socks_port: u16, server: SocketAddr) -> String {
    format!(
        r#"{{
          "run_type": "client",
          "local_addr": "127.0.0.1",
          "local_port": {socks_port},
          "remote_addr": "127.0.0.1",
          "remote_port": {},
          "password": ["{PASSWORD}"],
          "ssl": {{
            "sni": "localhost",
            "verify": false,
            "alpn": []
          }}
        }}"#,
        server.port()
    )
}

fn trojan_gfw_server(port: u16, fallback: SocketAddr) -> String {
    format!(
        r#"{{
          "run_type": "server",
          "local_addr": "127.0.0.1",
          "local_port": {port},
          "remote_addr": "127.0.0.1",
          "remote_port": {},
          "password": ["{PASSWORD}"],
          "ssl": {{
            "cert": "{SERVER_CERT_PATH}",
            "key": "{SERVER_KEY_PATH}",
            "sni": "localhost",
            "alpn": []
          }}
        }}"#,
        fallback.port()
    )
}

fn spawn_trojan(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "trojan-gfw",
        &binary("trojan", "MARMO_TROJAN_BIN"),
        &["-c"],
        config,
        "json",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local trojan-gfw binary"]
async fn trojan_gfw_client_relays_tcp_to_marmo() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_trojan(&trojan_gfw_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, echo).await;
    client.write_all(b"trojan-gfw tcp").await.expect("write");
    let mut buffer = [0_u8; 14];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"trojan-gfw tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local trojan-gfw binary"]
async fn trojan_gfw_client_relays_udp_to_marmo() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_trojan(&trojan_gfw_client(socks_port, address));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"trojan-gfw udp").await;
    assert_eq!(payload, b"trojan-gfw udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local trojan-gfw binary"]
async fn marmo_outbound_relays_tcp_to_trojan_gfw() {
    let (echo, echo_task) = tcp_echo().await;
    let (fallback, fallback_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_trojan(&trojan_gfw_server(port, fallback));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"marmo trojan-gfw").await.expect("write");
    let mut buffer = [0_u8; 16];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"marmo trojan-gfw");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
    fallback_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local trojan-gfw binary"]
async fn marmo_outbound_relays_udp_to_trojan_gfw() {
    let (echo, echo_task) = udp_echo().await;
    let (fallback, fallback_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_trojan(&trojan_gfw_server(port, fallback));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo trojan-gfw udp").await;
    assert_eq!(payload, b"marmo trojan-gfw udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
    fallback_task.shutdown().await;
}
