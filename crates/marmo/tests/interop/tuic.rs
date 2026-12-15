//! TUIC v5 interop against a local sing-box binary.
//!
//! Ignored by default; CI has no reference binary. Run with:
//! `cargo test -p marmo --test interop tuic:: -- --ignored --nocapture`.
//! Override the binary with `MARMO_SING_BOX_BIN`.

use std::net::SocketAddr;
use std::time::Duration;

use crate::support::*;
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicConnection, QuicProfile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
const PASSWORD: &str = "tuic-interop-secret";
const UUID_TWO: &str = "123e4567-e89b-12d3-a456-426614174001";
const PASSWORD_TWO: &str = "tuic-interop-secret-two";

fn marmo_inbound() -> String {
    marmo_inbound_with_users(&[(UUID, PASSWORD)])
}

fn marmo_inbound_with_users(users: &[(&str, &str)]) -> String {
    let users = users
        .iter()
        .map(|(uuid, password)| format!(r#"{{ "uuid": "{uuid}", "password": "{password}" }}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "tuic-in",
            "protocol": "tuic",
            "listen": "127.0.0.1:0",
            "users": [{users}],
            "congestion_control": "bbr",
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

fn marmo_outbound(server: SocketAddr, mode: &str) -> String {
    marmo_outbound_with_mux(server, mode, None)
}

fn marmo_outbound_with_mux(server: SocketAddr, mode: &str, mux: Option<&str>) -> String {
    marmo_outbound_with_credentials(server, mode, UUID, PASSWORD, mux)
}

fn marmo_outbound_with_credentials(
    server: SocketAddr, mode: &str, uuid: &str, password: &str, mux: Option<&str>,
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
            "tag": "tuic",
            "protocol": "tuic",
            "server": "{server}",
            "uuid": "{uuid}",
            "password": "{password}",
            "congestion_control": "bbr",
            "udp_relay_mode": "{mode}"{mux},
            "tls": {{ "insecure": true, "alpn": ["h3"] }}
          }}],
          "route": {{ "final": "tuic" }}
        }}"#
    )
}

fn sing_box_client(socks_port: u16, server: SocketAddr, mode: &str) -> String {
    sing_box_client_with_credentials(socks_port, server, mode, UUID, PASSWORD)
}

fn sing_box_client_with_credentials(
    socks_port: u16, server: SocketAddr, mode: &str, uuid: &str, password: &str,
) -> String {
    format!(
        r#"{{
          "log": {{ "level": "warn" }},
          "inbounds": [{{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": {socks_port}
          }}],
          "outbounds": [{{
            "type": "tuic",
            "tag": "tuic-out",
            "server": "127.0.0.1",
            "server_port": {},
            "uuid": "{uuid}",
            "password": "{password}",
            "congestion_control": "bbr",
            "udp_relay_mode": "{mode}",
            "tls": {{
              "enabled": true,
              "server_name": "localhost",
              "alpn": ["h3"],
              "insecure": true
            }}
          }}],
          "route": {{ "final": "tuic-out" }}
        }}"#,
        server.port()
    )
}

fn sing_box_server(port: u16) -> String {
    sing_box_server_with_users(port, &[(UUID, PASSWORD)])
}

fn sing_box_server_with_users(port: u16, users: &[(&str, &str)]) -> String {
    let users = users
        .iter()
        .map(|(uuid, password)| format!(r#"{{ "uuid": "{uuid}", "password": "{password}" }}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{
          "log": {{ "level": "warn" }},
          "inbounds": [{{
            "type": "tuic",
            "tag": "tuic-in",
            "listen": "127.0.0.1",
            "listen_port": {port},
            "users": [{users}],
            "congestion_control": "bbr",
            "tls": {{
              "enabled": true,
              "server_name": "localhost",
              "alpn": ["h3"],
              "certificate_path": "{SERVER_CERT_PATH}",
              "key_path": "{SERVER_KEY_PATH}"
            }}
          }}],
          "outbounds": [{{ "type": "direct", "tag": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#
    )
}

fn spawn_sing_box(config: &str) -> ReferenceProcess {
    ReferenceProcess::spawn(
        "sing-box",
        &binary("sing-box", "MARMO_SING_BOX_BIN"),
        &["run", "-c"],
        config,
        "json",
    )
}

async fn connect_quic(server: SocketAddr) -> (QuicClientEndpoint, QuicConnection) {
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
                profile: QuicProfile::Tuic,
                keep_alive: None,
            },
        )
        .expect("probe endpoint");
        match endpoint.connect(server).await {
            Ok(connection) => return (endpoint, connection),
            Err(_) => {
                endpoint.close();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    panic!("sing-box TUIC server did not accept a QUIC connection on {server}");
}

async fn wait_for_quic(server: SocketAddr) {
    let (endpoint, connection) = connect_quic(server).await;
    drop(connection);
    endpoint.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn sing_box_client_relays_tcp() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sing_box(&sing_box_client(socks_port, address, "native"));
    wait_for_tcp(SocketAddr::from(([127, 0, 0, 1], socks_port))).await;

    let mut client = socks5_connect(SocketAddr::from(([127, 0, 0, 1], socks_port)), echo).await;
    client.write_all(b"tuic tcp").await.expect("write");
    let mut buffer = [0_u8; 8];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"tuic tcp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn sing_box_clients_authenticate_two_users() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound_with_users(&[
        (UUID, PASSWORD),
        (UUID_TWO, PASSWORD_TWO),
    ]))
    .await;
    let address = instance.address();

    let first_port = free_port();
    let second_port = free_port();
    let first = spawn_sing_box(&sing_box_client_with_credentials(
        first_port, address, "native", UUID, PASSWORD,
    ));
    let second = spawn_sing_box(&sing_box_client_with_credentials(
        second_port,
        address,
        "native",
        UUID_TWO,
        PASSWORD_TWO,
    ));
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
#[ignore = "requires a local sing-box binary"]
async fn sing_box_client_relays_native_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sing_box(&sing_box_client(socks_port, address, "native"));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"tuic native udp").await;
    assert_eq!(payload, b"tuic native udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn sing_box_client_relays_quic_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sing_box(&sing_box_client(socks_port, address, "quic"));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = socks5_udp_echo(socks, echo, b"tuic quic udp").await;
    assert_eq!(payload, b"tuic quic udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn sing_box_client_relays_fragmented_udp() {
    let (echo, echo_task) = udp_echo().await;
    let instance = MarmoInstance::start(&marmo_inbound()).await;
    let address = instance.address();
    let socks_port = free_port();
    let reference = spawn_sing_box(&sing_box_client(socks_port, address, "native"));
    let socks = SocketAddr::from(([127, 0, 0, 1], socks_port));
    wait_for_tcp(socks).await;

    let payload = vec![0x5a_u8; 3000];
    let echoed = socks5_udp_echo(socks, echo, &payload).await;
    assert_eq!(echoed, payload);

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn marmo_outbound_relays_tcp_to_sing_box() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server, "native")).await;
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
#[ignore = "requires a local sing-box binary"]
async fn marmo_outbound_authenticates_second_user_to_sing_box() {
    let (echo, echo_task) = tcp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server_with_users(
        port,
        &[(UUID, PASSWORD), (UUID_TWO, PASSWORD_TWO)],
    ));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound_with_credentials(
        server,
        "native",
        UUID_TWO,
        PASSWORD_TWO,
        None,
    ))
    .await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, echo).await;
    client.write_all(b"second").await.expect("write");
    let mut buffer = [0_u8; 6];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"second");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn marmo_pooled_outbound_relays_tcp_and_udp_to_sing_box() {
    let (tcp_echo, tcp_task) = tcp_echo().await;
    let (udp_echo, udp_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance =
        MarmoInstance::start(&marmo_outbound_with_mux(server, "native", Some("auto"))).await;
    let proxy = instance.address();

    let mut client = socks5_connect(proxy, tcp_echo).await;
    client.write_all(b"pooled tcp").await.expect("write");
    let mut buffer = [0_u8; 10];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"pooled tcp");

    let payload = socks5_udp_echo(proxy, udp_echo, b"pooled udp").await;
    assert_eq!(payload, b"pooled udp");

    let snapshot = instance.handle.metrics();
    assert_eq!(snapshot.tuic_connections_opened, 1);

    instance.stop().await;
    drop(reference);
    tcp_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn marmo_outbound_relays_native_udp_to_sing_box() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server, "native")).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo native udp").await;
    assert_eq!(payload, b"marmo native udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn marmo_outbound_relays_quic_udp_to_sing_box() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server, "quic")).await;
    let proxy = instance.address();

    let payload = socks5_udp_echo(proxy, echo, b"marmo quic udp").await;
    assert_eq!(payload, b"marmo quic udp");

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local sing-box binary"]
async fn marmo_outbound_relays_fragmented_udp_to_sing_box() {
    let (echo, echo_task) = udp_echo().await;
    let port = free_port();
    let reference = spawn_sing_box(&sing_box_server(port));
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    wait_for_quic(server).await;
    let instance = MarmoInstance::start(&marmo_outbound(server, "native")).await;
    let proxy = instance.address();

    let payload = vec![0xa5_u8; 3000];
    let echoed = socks5_udp_echo(proxy, echo, &payload).await;
    assert_eq!(echoed, payload);

    instance.stop().await;
    drop(reference);
    echo_task.shutdown().await;
}
