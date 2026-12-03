//! Shadowsocks 2022 interop against shadowsocks-rust.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test shadowsocks_interop -- --ignored --nocapture`.
//! Override the binaries with `MARMO_SSSERVER_BIN` and `MARMO_SSLOCAL_BIN`.

mod support;

use std::net::SocketAddr;

use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const METHOD: &str = "2022-blake3-aes-128-gcm";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";

fn marmo_inbound() -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [{{
            "tag": "ss",
            "protocol": "shadowsocks",
            "listen": "127.0.0.1:0",
            "method": "{METHOD}",
            "password": "{KEY}"
          }}],
          "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#
    )
}

fn marmo_outbound(server: SocketAddr) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "ss",
            "protocol": "shadowsocks",
            "server": "{server}",
            "method": "{METHOD}",
            "password": "{KEY}"
          }}],
          "route": {{ "final": "ss" }}
        }}"#
    )
}

fn shadowsocks_server(port: u16) -> String {
    format!(
        r#"{{
          "server": "127.0.0.1",
          "server_port": {port},
          "password": "{KEY}",
          "method": "{METHOD}",
          "mode": "tcp_and_udp"
        }}"#
    )
}

fn shadowsocks_client(server: SocketAddr, socks_port: u16) -> String {
    format!(
        r#"{{
          "server": "127.0.0.1",
          "server_port": {},
          "local_address": "127.0.0.1",
          "local_port": {socks_port},
          "password": "{KEY}",
          "method": "{METHOD}",
          "mode": "tcp_and_udp"
        }}"#,
        server.port()
    )
}

fn spawn_sslocal(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "sslocal",
        &binary("sslocal", "MARMO_SSLOCAL_BIN"),
        &["-c"],
        config,
        "json",
    )
}

fn spawn_ssserver(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "ssserver",
        &binary("ssserver", "MARMO_SSSERVER_BIN"),
        &["-c"],
        config,
        "json",
    )
}

#[tokio::test]
#[ignore = "requires local sslocal and ssserver binaries"]
async fn sslocal_client_relays_tcp() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sslocal(&shadowsocks_client(address, socks_port));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, echo).await;
    client.write_all(b"ss tcp").await.expect("write");
    let mut buffer = [0_u8; 6];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ss tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test]
#[ignore = "requires local sslocal and ssserver binaries"]
async fn sslocal_client_relays_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sslocal(&shadowsocks_client(address, socks_port));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"ss udp").await;
    assert_eq!(payload, b"ss udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test]
#[ignore = "requires local sslocal and ssserver binaries"]
async fn marmo_outbound_relays_tcp_to_ssserver() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_ssserver(&shadowsocks_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"marmo ss tcp").await.expect("write");
    let mut buffer = [0_u8; 12];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"marmo ss tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test]
#[ignore = "requires local sslocal and ssserver binaries"]
async fn marmo_outbound_relays_udp_to_ssserver() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_ssserver(&shadowsocks_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_tcp(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo ss udp").await;
    assert_eq!(payload, b"marmo ss udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}
