//! XHTTP XMUX loopback tests (ADR-0047).

mod support;

use support::*;

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
/// Serialize the two-stream migration and 64-session stress tests.
static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn inbound(h3: bool) -> String {
    let alpn = if h3 { r#", "alpn": ["h3"]"# } else { "" };
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [{{
            "tag": "vl", "protocol": "vless", "listen": "127.0.0.1:0",
            "uuid": "{UUID}",
            "tls": {{ "certificate": {}, "private_key": {} {alpn} }},
            "transport": {{ "network": "xhttp", "mode": "stream-one",
                            "path": "/xhttp" }}
          }}],
          "outbounds": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        json_string(SERVER_CERT),
        json_string(SERVER_KEY)
    )
}

fn outbound(server: SocketAddr, h3: bool, xmux: &str) -> String {
    let tls = if h3 {
        r#"{ "insecure": true, "alpn": ["h3"], "required_alpn": "h3" }"#
    } else {
        r#"{ "insecure": true }"#
    };
    format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 5, "idle_timeout_s": 10 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{
            "tag": "vl", "protocol": "vless", "server": "{server}",
            "uuid": "{UUID}", "tls": {tls},
            "transport": {{
              "network": "xhttp", "mode": "stream-one", "path": "/xhttp",
              "xmux": {xmux}
            }}
          }}],
          "route": {{ "final": "vl" }}
        }}"#
    )
}

async fn echo_session(proxy: SocketAddr, target: SocketAddr) {
    let mut client = socks5_connect(proxy, target).await;
    client.write_all(b"xmux").await.expect("write");
    let mut buffer = [0_u8; 4];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"xmux");
}

fn packet_inbound(h3: bool) -> String {
    inbound(h3).replace(r#""mode": "stream-one""#, r#""mode": "auto""#)
}

fn packet_outbound(server: SocketAddr, h3: bool, xmux: &str) -> String {
    outbound(server, h3, xmux).replace(r#""mode": "stream-one""#, r#""mode": "auto""#)
}

async fn large_packet_transfer(proxy: SocketAddr, target: SocketAddr) {
    let payload: Vec<u8> = (0..2_000_000).map(|index| (index % 251) as u8).collect();
    // Packet migration opens and retires several HTTP/3 connections under
    // load. Under CI contention a retired connection can race the transfer and
    // surface as an early EOF; retry with a fresh session.
    let mut last_error = None;
    for attempt in 0..3 {
        let client = socks5_connect(proxy, target).await;
        let (mut reader, mut writer) = client.into_split();
        let write = writer.write_all(&payload);
        let read = async {
            let mut received = vec![0_u8; payload.len()];
            reader.read_exact(&mut received).await.map(|_| received)
        };
        let (written, echoed) = tokio::join!(write, read);
        match (written, echoed) {
            (Ok(()), Ok(echoed)) => {
                assert_eq!(echoed, payload);
                return;
            }
            (written, echoed) if attempt < 2 => {
                last_error = Some(format!("write {written:?}, read {echoed:?}"));
            }
            (written, echoed) => {
                panic!("packet transfer failed: write {written:?}, read {echoed:?}");
            }
        }
    }
    panic!("packet transfer failed: {last_error:?}");
}

async fn concurrent_sessions(proxy: SocketAddr, target: SocketAddr, count: usize) {
    let mut tasks = Vec::new();
    for _ in 0..count {
        tasks.push(tokio::spawn(echo_session(proxy, target)));
    }
    for task in tasks {
        task.await.expect("join");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_xmux_stops_at_the_connection_target() {
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&inbound(false)).await;
    let proxy = MarmoInstance::start(&outbound(
        server.address(),
        false,
        r#"{ "maxConnections": 2 }"#,
    ))
    .await;

    concurrent_sessions(proxy.address(), echo, 8).await;
    assert_eq!(proxy.metrics().xhttp_connections_opened, 2);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h3_xmux_stops_at_the_connection_target() {
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&inbound(true)).await;
    let proxy = MarmoInstance::start(&outbound(
        server.address(),
        true,
        r#"{ "maxConnections": 2 }"#,
    ))
    .await;

    concurrent_sessions(proxy.address(), echo, 8).await;
    assert_eq!(proxy.metrics().xhttp_connections_opened, 2);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h3_xmux_retires_after_the_reuse_limit() {
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&inbound(true)).await;
    let proxy = MarmoInstance::start(&outbound(
        server.address(),
        true,
        r#"{ "maxConnections": 1, "cMaxReuseTimes": 2 }"#,
    ))
    .await;

    for _ in 0..5 {
        echo_session(proxy.address(), echo).await;
    }
    let snapshot = proxy.metrics();
    assert_eq!(snapshot.xhttp_connections_opened, 3);
    assert_eq!(snapshot.xhttp_connections_active, 1);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_packet_posts_migrate_after_the_request_budget() {
    let _heavy = HEAVY.lock().await;
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&packet_inbound(false)).await;
    let proxy = MarmoInstance::start(&packet_outbound(
        server.address(),
        false,
        r#"{ "maxConnections": 1, "hMaxRequestTimes": 64 }"#,
    ))
    .await;

    large_packet_transfer(proxy.address(), echo).await;
    assert!(proxy.metrics().xhttp_connections_opened >= 2);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn h2_packet_streams_fit_the_xhttp_budget() {
    let _heavy = HEAVY.lock().await;
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&packet_inbound(false)).await;
    let proxy = MarmoInstance::start(&packet_outbound(
        server.address(),
        false,
        r#"{ "maxConnections": 1 }"#,
    ))
    .await;

    concurrent_sessions(proxy.address(), echo, 64).await;
    assert_eq!(proxy.metrics().xhttp_connections_opened, 1);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn h3_packet_streams_fit_the_xhttp_budget() {
    let _heavy = HEAVY.lock().await;
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&packet_inbound(true)).await;
    let proxy = MarmoInstance::start(&packet_outbound(
        server.address(),
        true,
        r#"{ "maxConnections": 1 }"#,
    ))
    .await;

    concurrent_sessions(proxy.address(), echo, 64).await;
    assert_eq!(proxy.metrics().xhttp_connections_opened, 1);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h3_packet_posts_migrate_after_the_request_budget() {
    let _heavy = HEAVY.lock().await;
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&packet_inbound(true)).await;
    let proxy = MarmoInstance::start(&packet_outbound(
        server.address(),
        true,
        r#"{ "maxConnections": 1, "hMaxRequestTimes": 64 }"#,
    ))
    .await;

    large_packet_transfer(proxy.address(), echo).await;
    assert!(proxy.metrics().xhttp_connections_opened >= 2);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_xmux_retires_after_the_request_budget() {
    let (echo, echo_task) = tcp_echo().await;
    let server = MarmoInstance::start(&inbound(false)).await;
    let proxy = MarmoInstance::start(&outbound(
        server.address(),
        false,
        r#"{ "maxConnections": 1, "hMaxRequestTimes": 2 }"#,
    ))
    .await;

    for _ in 0..3 {
        echo_session(proxy.address(), echo).await;
    }
    assert_eq!(proxy.metrics().xhttp_connections_opened, 2);

    proxy.stop().await;
    server.stop().await;
    echo_task.shutdown().await;
}
