//! Hysteria2 interop against the official Hysteria binary.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test interop hysteria2:: -- --ignored --nocapture`.
//! Override the binary with `MARMO_HYSTERIA_BIN`.

use std::net::SocketAddr;
use std::time::Duration;

use crate::support::*;
use marmo_transport::quic::{ObfsOptions, QuicClientEndpoint, QuicClientOptions, QuicProfile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PASSWORD: &str = "hysteria2-interop-secret";
const OBFS_PASSWORD: &str = "hysteria2-interop-obfs";

fn marmo_inbound() -> String {
    marmo_inbound_with_congestion("bbr")
}

fn marmo_inbound_with_congestion(congestion: &str) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:0",
            "password": "{PASSWORD}",
            "congestion": "{congestion}",
            "udp": true,
            "tls": {{
              "certificate": {},
              "private_key": {},
              "alpn": ["h3"]
            }}
          }}],
          "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        json_string(SERVER_CERT_PEM),
        json_string(SERVER_KEY_PEM)
    )
}

fn marmo_inbound_with_obfs() -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:0",
            "password": "{PASSWORD}",
            "congestion": "bbr",
            "udp": true,
            "obfs": {{ "type": "salamander", "password": "{OBFS_PASSWORD}" }},
            "tls": {{
              "certificate": {},
              "private_key": {},
              "alpn": ["h3"]
            }}
          }}],
          "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        json_string(SERVER_CERT_PEM),
        json_string(SERVER_KEY_PEM)
    )
}

fn marmo_inbound_with_users(users: &[(&str, &str)]) -> String {
    let users = users
        .iter()
        .map(|(id, password)| format!(r#"{{ "id": "{id}", "password": "{password}" }}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:0",
            "users": [{users}],
            "congestion": "bbr",
            "udp": true,
            "tls": {{
              "certificate": {},
              "private_key": {},
              "alpn": ["h3"]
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
    marmo_outbound_with_mux(server, None)
}

fn marmo_outbound_with_mux(server: SocketAddr, mux: Option<&str>) -> String {
    marmo_outbound_with_credential(server, PASSWORD, mux)
}

fn marmo_outbound_with_credential(
    server: SocketAddr, credential: &str, mux: Option<&str>,
) -> String {
    let mux = mux
        .map(|mode| format!(r#", "mux": {{ "mode": "{mode}" }}"#))
        .unwrap_or_default();
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "hy2",
            "protocol": "hysteria2",
            "server": "{server}",
            "password": "{credential}",
            "congestion": "bbr",
            "bandwidth": {{ "up_bps": 0, "down_bps": 0 }}{mux},
            "tls": {{ "sni": "localhost", "insecure": true, "alpn": ["h3"] }}
          }}],
          "route": {{ "final": "hy2" }}
        }}"#
    )
}

fn marmo_outbound_brutal(server: SocketAddr) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "hy2",
            "protocol": "hysteria2",
            "server": "{server}",
            "password": "{PASSWORD}",
            "congestion": "brutal",
            "bandwidth": {{ "up_bps": 1000000, "down_bps": 1000000 }},
            "tls": {{ "sni": "localhost", "insecure": true, "alpn": ["h3"] }}
          }}],
          "route": {{ "final": "hy2" }}
        }}"#
    )
}

fn marmo_outbound_with_obfs(server: SocketAddr) -> String {
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "hy2",
            "protocol": "hysteria2",
            "server": "{server}",
            "password": "{PASSWORD}",
            "congestion": "bbr",
            "bandwidth": {{ "up_bps": 0, "down_bps": 0 }},
            "obfs": {{ "type": "salamander", "password": "{OBFS_PASSWORD}" }},
            "tls": {{ "sni": "localhost", "insecure": true, "alpn": ["h3"] }}
          }}],
          "route": {{ "final": "hy2" }}
        }}"#
    )
}

fn hysteria_server(port: u16) -> String {
    format!(
        r#"listen: 127.0.0.1:{port}
tls:
  cert: {SERVER_CERT_PATH}
  key: {SERVER_KEY_PATH}
auth:
  type: password
  password: {PASSWORD}
masquerade:
  type: string
  string:
    content: hello
    statusCode: 200
    headers:
      content-type: text/plain
"#
    )
}

fn hysteria_server_with_obfs(port: u16) -> String {
    format!(
        r#"listen: 127.0.0.1:{port}
obfs:
  type: salamander
  salamander:
    password: {OBFS_PASSWORD}
tls:
  cert: {SERVER_CERT_PATH}
  key: {SERVER_KEY_PATH}
auth:
  type: password
  password: {PASSWORD}
masquerade:
  type: string
  string:
    content: hello
    statusCode: 200
    headers:
      content-type: text/plain
"#
    )
}

fn hysteria_server_with_users(port: u16, users: &[(&str, &str)]) -> String {
    let users = users
        .iter()
        .map(|(id, password)| format!("    {id}: {password}\n"))
        .collect::<String>();
    format!(
        r#"listen: 127.0.0.1:{port}
tls:
  cert: {SERVER_CERT_PATH}
  key: {SERVER_KEY_PATH}
auth:
  type: userpass
  userpass:
{users}masquerade:
  type: string
  string:
    content: hello
    statusCode: 200
    headers:
      content-type: text/plain
"#
    )
}

fn hysteria_client(socks_port: u16, server: SocketAddr) -> String {
    hysteria_client_with_credential(socks_port, server, PASSWORD)
}

fn hysteria_client_with_credential(
    socks_port: u16, server: SocketAddr, credential: &str,
) -> String {
    format!(
        r#"server: 127.0.0.1:{}
auth: "{credential}"
tls:
  sni: localhost
  insecure: true
socks5:
  listen: 127.0.0.1:{socks_port}
"#,
        server.port()
    )
}

fn hysteria_client_with_bandwidth(
    socks_port: u16, server: SocketAddr, credential: &str, bandwidth: &str,
) -> String {
    format!(
        r#"server: 127.0.0.1:{}
auth: "{credential}"
bandwidth:
  up: {bandwidth}
  down: {bandwidth}
tls:
  sni: localhost
  insecure: true
socks5:
  listen: 127.0.0.1:{socks_port}
"#,
        server.port()
    )
}

fn hysteria_server_ignore_bandwidth(port: u16) -> String {
    format!(
        r#"listen: 127.0.0.1:{port}
ignoreClientBandwidth: true
tls:
  cert: {SERVER_CERT_PATH}
  key: {SERVER_KEY_PATH}
auth:
  type: password
  password: {PASSWORD}
masquerade:
  type: string
  string:
    content: hello
    statusCode: 200
    headers:
      content-type: text/plain
"#
    )
}

fn hysteria_client_with_obfs(socks_port: u16, server: SocketAddr) -> String {
    format!(
        r#"server: 127.0.0.1:{}
auth: "{PASSWORD}"
obfs:
  type: salamander
  salamander:
    password: {OBFS_PASSWORD}
tls:
  sni: localhost
  insecure: true
socks5:
  listen: 127.0.0.1:{socks_port}
"#,
        server.port()
    )
}

fn spawn_hysteria(config: &str, mode: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "hysteria",
        &binary("hysteria", "MARMO_HYSTERIA_BIN"),
        &[mode, "-c"],
        config,
        "yaml",
    )
}

async fn wait_for_quic(server: SocketAddr) {
    let alpn = vec!["h3".to_owned()];
    for _ in 0..100 {
        let endpoint = QuicClientEndpoint::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            QuicClientOptions {
                server_name: "localhost",
                alpn: &alpn,
                insecure: true,
                client_certificate: None,
                client_private_key: None,
                idle_timeout: None,
                handshake_timeout: Some(Duration::from_millis(500)),
                congestion: None,
                brutal_rate: None,
                obfs: None,
                profile: QuicProfile::Hysteria2,
                keep_alive: None,
            },
        )
        .expect("probe endpoint");
        match endpoint.connect(server).await {
            Ok(connection) => {
                drop(connection);
                endpoint.close();
                return;
            }
            Err(_) => {
                endpoint.close();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    panic!("hysteria server did not accept a QUIC connection on {server}");
}

async fn wait_for_quic_obfs(server: SocketAddr) {
    let alpn = vec!["h3".to_owned()];
    for _ in 0..100 {
        let endpoint = QuicClientEndpoint::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            QuicClientOptions {
                server_name: "localhost",
                alpn: &alpn,
                insecure: true,
                client_certificate: None,
                client_private_key: None,
                idle_timeout: None,
                handshake_timeout: Some(Duration::from_millis(500)),
                congestion: None,
                brutal_rate: None,
                obfs: Some(ObfsOptions::Salamander {
                    password: OBFS_PASSWORD.as_bytes(),
                }),
                profile: QuicProfile::Hysteria2,
                keep_alive: None,
            },
        )
        .expect("probe endpoint");
        match endpoint.connect(server).await {
            Ok(connection) => {
                drop(connection);
                endpoint.close();
                return;
            }
            Err(_) => {
                endpoint.close();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    panic!("hysteria server did not accept a Salamander QUIC connection on {server}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_client_relays_tcp() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_hysteria(&hysteria_client(socks_port, address), "client");
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, echo).await;
    client.write_all(b"hysteria tcp").await.expect("write");
    let mut buffer = [0_u8; 12];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"hysteria tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_clients_authenticate_two_users() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound_with_users(&[
        ("alice", "one"),
        ("bob", "two"),
    ]))
    .await;
    let address = instance.address();

    let first_port = free_port();
    let second_port = free_port();
    let first = spawn_hysteria(
        &hysteria_client_with_credential(first_port, address, "alice:one"),
        "client",
    );
    let second = spawn_hysteria(
        &hysteria_client_with_credential(second_port, address, "bob:two"),
        "client",
    );
    let first_socks = SocketAddr::from(([127, 0, 0, 1], first_port));
    let second_socks = SocketAddr::from(([127, 0, 0, 1], second_port));
    wait_for_tcp(first_socks).await;
    wait_for_tcp(second_socks).await;

    let mut client = socks5_connect(first_socks, echo).await;
    client.write_all(b"first").await.expect("first write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("first read");
    assert_eq!(&buffer, b"first");

    let mut client = socks5_connect(second_socks, echo).await;
    client.write_all(b"second").await.expect("second write");
    let mut buffer = [0_u8; 6];
    client.read_exact(&mut buffer).await.expect("second read");
    assert_eq!(&buffer, b"second");

    instance.stop().await;
    drop(first);
    drop(second);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_authenticates_second_user_to_hysteria() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(
        &hysteria_server_with_users(port, &[("alice", "one"), ("bob", "two")]),
        "server",
    );
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance =
        MarmoInstance::start(&marmo_outbound_with_credential(server, "bob:two", None)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, tcp_echo).await;
    client.write_all(b"second").await.expect("write");
    let mut buffer = [0_u8; 6];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"second");

    let payload = socks5_udp_echo(proxy, udp_echo, b"multi-user udp").await;
    assert_eq!(payload, b"multi-user udp");

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_client_relays_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_hysteria(&hysteria_client(socks_port, address), "client");
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"hysteria udp").await;
    assert_eq!(payload, b"hysteria udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_client_relays_fragmented_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_hysteria(&hysteria_client(socks_port, address), "client");
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = vec![0x3c_u8; 3000];
    let echoed = socks5_udp_echo(socks, echo, &payload).await;
    assert_eq!(echoed, payload);

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_relays_tcp_to_hysteria() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"marmo tcp").await.expect("write");
    let mut buffer = [0_u8; 9];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"marmo tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_pooled_outbound_relays_tcp_and_udp_to_hysteria() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound_with_mux(server, Some("auto"))).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, tcp_echo).await;
    client.write_all(b"pooled tcp").await.expect("write");
    let mut buffer = [0_u8; 10];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"pooled tcp");

    let payload = socks5_udp_echo(proxy, udp_echo, b"pooled udp").await;
    assert_eq!(payload, b"pooled udp");

    let snapshot = instance.handle.metrics();
    assert_eq!(snapshot.hysteria2_connections_opened, 1);

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_relays_udp_to_hysteria() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo udp").await;
    assert_eq!(payload, b"marmo udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_relays_fragmented_udp_to_hysteria() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = instance.address();

    let payload = vec![0xc3_u8; 3000];
    let echoed = socks5_udp_echo(proxy, echo, &payload).await;
    assert_eq!(echoed, payload);

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_brutal_relays_tcp_and_udp_to_hysteria() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound_brutal(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, tcp_echo).await;
    client.write_all(b"brutal tcp").await.expect("write");
    let mut buffer = [0_u8; 10];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"brutal tcp");

    let payload = socks5_udp_echo(proxy, udp_echo, b"brutal udp").await;
    assert_eq!(payload, b"brutal udp");

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_client_brutal_relays_tcp_and_udp() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound_with_congestion("brutal")).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_hysteria(
        &hysteria_client_with_bandwidth(socks_port, address, PASSWORD, "8 mbps"),
        "client",
    );
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, tcp_echo).await;
    client.write_all(b"brutal tcp").await.expect("write");
    let mut buffer = [0_u8; 10];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"brutal tcp");

    let payload = socks5_udp_echo(socks, udp_echo, b"brutal udp").await;
    assert_eq!(payload, b"brutal udp");

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_brutal_handles_hysteria_auto() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server_ignore_bandwidth(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound_brutal(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"auto tcp").await.expect("write");
    let mut buffer = [0_u8; 8];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"auto tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn marmo_outbound_obfs_relays_tcp_and_udp_to_hysteria() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_hysteria(&hysteria_server_with_obfs(port), "server");
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic_obfs(server).await;
    let instance = MarmoInstance::start(&marmo_outbound_with_obfs(server)).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, tcp_echo).await;
    client.write_all(b"obfs tcp").await.expect("write");
    let mut buffer = [0_u8; 8];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"obfs tcp");

    let payload = socks5_udp_echo(proxy, udp_echo, b"obfs udp").await;
    assert_eq!(payload, b"obfs udp");

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local hysteria binary"]
async fn hysteria_client_obfs_relays_tcp_and_udp() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound_with_obfs()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_hysteria(&hysteria_client_with_obfs(socks_port, address), "client");
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let mut client = socks5_connect(socks, tcp_echo).await;
    client.write_all(b"obfs tcp").await.expect("write");
    let mut buffer = [0_u8; 8];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"obfs tcp");

    let payload = socks5_udp_echo(socks, udp_echo, b"obfs udp").await;
    assert_eq!(payload, b"obfs udp");

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

const BENCH_BYTES: usize = 64 * 1024 * 1024;
const BENCH_RUNS: usize = 4;

async fn download_source(size: usize) -> (SocketAddr, TestTask) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("source");
    let address = listener.local_addr().expect("source address");
    let task = TestTask::spawn("download source", async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut trigger = [0_u8; 1];
            if stream.read_exact(&mut trigger).await.is_err() {
                continue;
            }
            let chunk = vec![0x5a_u8; 64 * 1024];
            let mut remaining = size;
            while remaining > 0 {
                let length = remaining.min(chunk.len());
                if stream.write_all(&chunk[..length]).await.is_err() {
                    break;
                }
                remaining -= length;
            }
            let _ = stream.shutdown().await;
        }
    });
    (address, task)
}

async fn measure_download(proxy: SocketAddr, source: SocketAddr, size: usize) -> f64 {
    let mut stream = socks5_connect(proxy, source).await;
    let mut buffer = vec![0_u8; 64 * 1024];
    let started = std::time::Instant::now();
    stream.write_all(b"g").await.expect("trigger");
    let mut read = 0;
    while read < size {
        let count = stream.read(&mut buffer).await.expect("read");
        assert!(count > 0, "source closed before the payload ended");
        read += count;
    }
    started.elapsed().as_secs_f64()
}

async fn bench_download(proxy: SocketAddr, source: SocketAddr, label: &str) {
    let mut rates = Vec::with_capacity(BENCH_RUNS - 1);
    for run in 0..BENCH_RUNS {
        let seconds = measure_download(proxy, source, BENCH_BYTES).await;
        if run > 0 {
            rates.push(BENCH_BYTES as f64 / seconds / (1024.0 * 1024.0));
        }
    }
    rates.sort_by(|left, right| left.partial_cmp(right).expect("rate"));
    let median = rates[rates.len() / 2];
    println!("{label:<32} {median:>10.1} MiB/s");
}

// Run with `cargo test --release ...`; debug-build hashing is not
// representative of the release path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark; run with --release"]
async fn benchmark_marmo_salamander_throughput() {
    let (source, source_task) = download_source(BENCH_BYTES).await;

    let server_instance = MarmoInstance::start_udp(&marmo_inbound()).await;
    let server = server_instance.address();
    let outbound = MarmoInstance::start(&marmo_outbound(server)).await;
    let proxy = outbound.address();
    bench_download(proxy, source, "marmo -> marmo plain").await;
    outbound.stop().await;
    server_instance.stop().await;

    let server_instance = MarmoInstance::start_udp(&marmo_inbound_with_obfs()).await;
    let server = server_instance.address();
    let outbound = MarmoInstance::start(&marmo_outbound_with_obfs(server)).await;
    let proxy = outbound.address();
    bench_download(proxy, source, "marmo -> marmo salamander").await;
    outbound.stop().await;
    server_instance.stop().await;

    source_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark; requires a local hysteria binary and --release"]
async fn benchmark_salamander_throughput() {
    let (source, source_task) = download_source(BENCH_BYTES).await;

    {
        let server_instance = MarmoInstance::start_udp(&marmo_inbound()).await;
        let server = server_instance.address();
        let outbound = MarmoInstance::start(&marmo_outbound(server)).await;
        let proxy = outbound.address();
        bench_download(proxy, source, "marmo -> marmo plain").await;
        outbound.stop().await;
        server_instance.stop().await;
    }
    {
        let server_instance = MarmoInstance::start_udp(&marmo_inbound_with_obfs()).await;
        let server = server_instance.address();
        let outbound = MarmoInstance::start(&marmo_outbound_with_obfs(server)).await;
        let proxy = outbound.address();
        bench_download(proxy, source, "marmo -> marmo salamander").await;
        outbound.stop().await;
        server_instance.stop().await;
    }
    {
        let port = free_port();
        let reference = spawn_hysteria(&hysteria_server(port), "server");
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        wait_for_quic(server).await;
        let outbound = MarmoInstance::start(&marmo_outbound(server)).await;
        let proxy = outbound.address();
        bench_download(proxy, source, "marmo -> hysteria plain").await;
        outbound.stop().await;
        drop(reference);
    }
    {
        let port = free_port();
        let reference = spawn_hysteria(&hysteria_server_with_obfs(port), "server");
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        wait_for_quic_obfs(server).await;
        let outbound = MarmoInstance::start(&marmo_outbound_with_obfs(server)).await;
        let proxy = outbound.address();
        bench_download(proxy, source, "marmo -> hysteria salamander").await;
        outbound.stop().await;
        drop(reference);
    }
    {
        let server_instance = MarmoInstance::start_udp(&marmo_inbound()).await;
        let server = server_instance.address();
        let socks_port = free_port();
        let reference = spawn_hysteria(&hysteria_client(socks_port, server), "client");
        let proxy = SocketAddr::from(([127, 0, 0, 1], socks_port));
        wait_for_tcp(proxy).await;
        bench_download(proxy, source, "hysteria -> marmo plain").await;
        drop(reference);
        server_instance.stop().await;
    }
    {
        let server_instance = MarmoInstance::start_udp(&marmo_inbound_with_obfs()).await;
        let server = server_instance.address();
        let socks_port = free_port();
        let reference = spawn_hysteria(&hysteria_client_with_obfs(socks_port, server), "client");
        let proxy = SocketAddr::from(([127, 0, 0, 1], socks_port));
        wait_for_tcp(proxy).await;
        bench_download(proxy, source, "hysteria -> marmo salamander").await;
        drop(reference);
        server_instance.stop().await;
    }
    {
        let port = free_port();
        let server_reference = spawn_hysteria(&hysteria_server(port), "server");
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        wait_for_quic(server).await;
        let socks_port = free_port();
        let client_reference = spawn_hysteria(&hysteria_client(socks_port, server), "client");
        let proxy = SocketAddr::from(([127, 0, 0, 1], socks_port));
        wait_for_tcp(proxy).await;
        bench_download(proxy, source, "hysteria -> hysteria plain").await;
        drop(client_reference);
        drop(server_reference);
    }
    {
        let port = free_port();
        let server_reference = spawn_hysteria(&hysteria_server_with_obfs(port), "server");
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        wait_for_quic_obfs(server).await;
        let socks_port = free_port();
        let client_reference =
            spawn_hysteria(&hysteria_client_with_obfs(socks_port, server), "client");
        let proxy = SocketAddr::from(([127, 0, 0, 1], socks_port));
        wait_for_tcp(proxy).await;
        bench_download(proxy, source, "hysteria -> hysteria salamander").await;
        drop(client_reference);
        drop(server_reference);
    }

    source_task.shutdown().await;
}
