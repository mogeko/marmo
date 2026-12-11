//! Hysteria2 loopback integration tests.

mod support;

use support::*;

use std::net::SocketAddr;
use std::time::Duration;

use marmo_transport::h3;
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicConnection};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const PASSWORD: &str = "hy2-secret";
const OBFS_PASSWORD: &str = "obfs-secret";

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn server() -> (SocketAddr, MarmoInstance) {
    server_with_udp(true).await
}

async fn server_with_udp(udp: bool) -> (SocketAddr, MarmoInstance) {
    server_with(udp, "bbr", None).await
}

async fn server_with(
    udp: bool, congestion: &str, obfs: Option<&str>,
) -> (SocketAddr, MarmoInstance) {
    let mut inbound = json!({
        "tag": "hy2-in",
        "protocol": "hysteria2",
        "listen": "127.0.0.1:0",
        "password": PASSWORD,
        "congestion": congestion,
        "udp": udp,
        "masquerade": {
            "type": "string",
            "content": "hello",
            "status_code": 200,
            "headers": { "content-type": "text/plain" }
        },
        "tls": {
            "certificate": SERVER_CERT,
            "private_key": SERVER_KEY,
            "alpn": ["h3"]
        }
    });
    if let Some(password) = obfs {
        inbound["obfs"] = json!({ "type": "salamander", "password": password });
    }
    let instance = MarmoInstance::start_udp(
        &json!({
            "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
            "inbounds": [inbound],
            "route": { "final": "direct" }
        })
        .to_string(),
    )
    .await;
    (instance.address(), instance)
}

async fn server_with_users(users: serde_json::Value) -> (SocketAddr, MarmoInstance) {
    let instance = MarmoInstance::start_udp(
        &json!({
            "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
            "inbounds": [{
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": "127.0.0.1:0",
                "users": users,
                "congestion": "bbr",
                "udp": true,
                "masquerade": {
                    "type": "string",
                    "content": "hello",
                    "status_code": 200,
                    "headers": { "content-type": "text/plain" }
                },
                "tls": {
                    "certificate": SERVER_CERT,
                    "private_key": SERVER_KEY,
                    "alpn": ["h3"]
                }
            }],
            "route": { "final": "direct" }
        })
        .to_string(),
    )
    .await;
    (instance.address(), instance)
}

async fn client(server: SocketAddr) -> (SocketAddr, MarmoInstance) {
    client_with_mux(server, None).await
}

async fn client_with_mux(server: SocketAddr, mux: Option<&str>) -> (SocketAddr, MarmoInstance) {
    client_with_credential(server, PASSWORD, mux).await
}

async fn client_with_credential(
    server: SocketAddr, credential: &str, mux: Option<&str>,
) -> (SocketAddr, MarmoInstance) {
    client_with_options(server, credential, mux, "bbr", 0, 0, None).await
}

async fn client_with_options(
    server: SocketAddr, credential: &str, mux: Option<&str>, congestion: &str, up_bps: u64,
    down_bps: u64, obfs: Option<&str>,
) -> (SocketAddr, MarmoInstance) {
    let mut outbound = json!({
        "tag": "hy2",
        "protocol": "hysteria2",
        "server": server.to_string(),
        "password": credential,
        "congestion": congestion,
        "bandwidth": { "up_bps": up_bps, "down_bps": down_bps },
        "tls": { "sni": "localhost", "insecure": true, "alpn": ["h3"] }
    });
    if let Some(mode) = mux {
        outbound["mux"] = json!({ "mode": mode });
    }
    if let Some(password) = obfs {
        outbound["obfs"] = json!({ "type": "salamander", "password": password });
    }
    let instance = MarmoInstance::start(
        &json!({
            "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
            "inbounds": [{
                "tag": "socks",
                "protocol": "socks5",
                "listen": "127.0.0.1:0"
            }],
            "outbounds": [outbound],
            "route": { "final": "hy2" }
        })
        .to_string(),
    )
    .await;
    (instance.address(), instance)
}

async fn auth_client(server: SocketAddr) -> (QuicClientEndpoint, QuicConnection) {
    let alpn = vec!["h3".to_owned()];
    let endpoint = QuicClientEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpn,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            keep_alive: None,
        },
    )
    .expect("endpoint");
    let connection = endpoint.connect(server).await.expect("connect");
    (endpoint, connection)
}

fn auth_request(password: &str) -> http::Request<()> {
    http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("hysteria-auth", password)
        .body(())
        .expect("request")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticates_and_serves_static_masquerade() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server().await;

    let (endpoint, connection) = auth_client(server_address).await;
    let (response, guard) = h3::request(connection.clone(), auth_request("wrong"))
        .await
        .expect("request");
    assert_eq!(response.status().as_u16(), 200);
    drop(guard);
    drop(connection);
    endpoint.close();

    let (endpoint, connection) = auth_client(server_address).await;
    let (response, guard) = h3::request(connection.clone(), auth_request(PASSWORD))
        .await
        .expect("request");
    assert_eq!(response.status().as_u16(), 233);
    assert_eq!(
        response
            .headers()
            .get("hysteria-udp")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        response
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
    drop(guard);
    drop(connection);
    endpoint.close();
    server_instance.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticates_two_users_on_one_listener() {
    let _guard = TEST_LOCK.lock().await;
    let (echo, echo_task) = tcp_echo().await;
    let (server_address, server_instance) = server_with_users(json!([
        { "id": "alice", "password": "one" },
        { "id": "bob", "password": "two" }
    ]))
    .await;
    let (alice_address, alice_instance) =
        client_with_credential(server_address, "alice:one", None).await;
    let (bob_address, bob_instance) = client_with_credential(server_address, "bob:two", None).await;

    let alice = async {
        let mut stream = socks5_connect(alice_address, echo).await;
        stream.write_all(b"one").await.expect("first write");
        let mut buffer = [0_u8; 3];
        stream.read_exact(&mut buffer).await.expect("first read");
        assert_eq!(&buffer, b"one");
    };
    let bob = async {
        let mut stream = socks5_connect(bob_address, echo).await;
        stream.write_all(b"two").await.expect("second write");
        let mut buffer = [0_u8; 3];
        stream.read_exact(&mut buffer).await.expect("second read");
        assert_eq!(&buffer, b"two");
    };
    tokio::join!(alice, bob);

    alice_instance.stop().await;
    bob_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_cross_user_and_unknown_credentials() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server_with_users(json!([
        { "id": "Alice", "password": "one" },
        { "id": "carol", "password": "a:b" }
    ]))
    .await;

    for (auth, expected) in [
        ("alice:one", 233),
        ("ALICE:one", 233),
        ("carol:a:b", 233),
        ("alice:wrong", 200),
        ("unknown:one", 200),
        ("alice", 200),
        ("carol:a", 200),
    ] {
        let (endpoint, connection) = auth_client(server_address).await;
        let (response, guard) = h3::request(connection.clone(), auth_request(auth))
            .await
            .expect("request");
        assert_eq!(
            response.status().as_u16(),
            expected,
            "unexpected status for auth {auth}"
        );
        drop(guard);
        drop(connection);
        endpoint.close();
    }

    server_instance.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drops_before_authentication() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server().await;
    let metrics = server_instance.handle.clone();

    let (endpoint, connection) = auth_client(server_address).await;
    drop(connection);
    endpoint.close();
    drop(endpoint);

    server_instance.stop().await;
    let snapshot = metrics.metrics();
    assert_eq!(snapshot.hysteria2_streams_accepted, 0);
    assert_eq!(snapshot.hysteria2_associations_opened, 0);
    assert_eq!(snapshot.connections_active, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_tcp_through_hysteria2() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let echo_task = TestTask::spawn("echo", async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = [0_u8; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client(server_address).await;
    let mut stream = socks5_connect(client_address, echo_address).await;
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    drop(stream);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_tcp_with_brutal_bandwidth() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let payload: Vec<u8> = (0..8192).map(|value| value as u8).collect();
    let expected = payload.clone();
    let echo_task = TestTask::spawn("echo", async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = vec![0_u8; expected.len()];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
    });

    let (server_address, server_instance) = server_with(true, "brutal", None).await;
    let (client_address, client_instance) = client_with_options(
        server_address,
        PASSWORD,
        None,
        "brutal",
        1_000_000,
        1_000_000,
        None,
    )
    .await;
    let mut stream = socks5_connect(client_address, echo_address).await;
    stream.write_all(&payload).await.expect("write");
    let mut buffer = vec![0_u8; payload.len()];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, payload);
    drop(stream);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_tcp_and_udp_with_salamander() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let echo_task = TestTask::spawn("echo", async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = [0_u8; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let (udp_echo, udp_task) = udp_echo().await;

    let (server_address, server_instance) = server_with(true, "bbr", Some(OBFS_PASSWORD)).await;
    let (client_address, client_instance) = client_with_options(
        server_address,
        PASSWORD,
        None,
        "bbr",
        0,
        0,
        Some(OBFS_PASSWORD),
    )
    .await;
    let mut stream = socks5_connect(client_address, echo_address).await;
    stream.write_all(b"obfs tcp").await.expect("write");
    let mut buffer = [0_u8; 8];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"obfs tcp");
    drop(stream);

    let payload = socks5_udp_echo(client_address, udp_echo, b"obfs udp").await;
    assert_eq!(payload, b"obfs udp");

    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
    udp_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_hysteria2_reuses_one_connection_for_two_streams() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let echo_task = TestTask::spawn("echo", async move {
        loop {
            let Ok((mut stream, _)) = echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0_u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client_with_mux(server_address, Some("auto")).await;

    let mut first = socks5_connect(client_address, echo_address).await;
    first.write_all(b"one").await.expect("first write");
    let mut buffer = [0_u8; 3];
    first.read_exact(&mut buffer).await.expect("first read");
    assert_eq!(&buffer, b"one");

    let mut second = socks5_connect(client_address, echo_address).await;
    second.write_all(b"two").await.expect("second write");
    second.read_exact(&mut buffer).await.expect("second read");
    assert_eq!(&buffer, b"two");

    let snapshot = client_instance.handle.metrics();
    assert_eq!(snapshot.hysteria2_connections_opened, 1);
    assert_eq!(snapshot.hysteria2_connections_active, 1);

    drop(first);
    drop(second);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_disabled_does_not_prune_the_hysteria2_carrier() {
    let _guard = TEST_LOCK.lock().await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.expect("target");
    let target_address = target.local_addr().expect("target address");

    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
    let echo_task = TestTask::spawn("echo", async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = [0_u8; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (server_address, server_instance) = server_with_udp(false).await;
    let (client_address, client_instance) = client_with_mux(server_address, Some("auto")).await;

    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    socket
        .send_to(&socks5_udp_packet(target_address, b"drop"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    assert!(
        timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
            .await
            .is_err(),
        "hysteria2 server with UDP disabled replied"
    );
    drop(control);

    let mut stream = socks5_connect(client_address, echo_address).await;
    stream.write_all(b"ping").await.expect("write");
    let mut response = [0_u8; 4];
    stream.read_exact(&mut response).await.expect("read");
    assert_eq!(&response, b"ping");
    drop(stream);

    let snapshot = client_instance.handle.metrics();
    assert_eq!(snapshot.hysteria2_connections_opened, 1);
    assert_eq!(snapshot.hysteria2_connections_active, 1);

    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_udp_through_hysteria2() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let echo_task = TestTask::spawn("echo", async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let Ok((length, source)) = echo.recv_from(&mut buffer).await else {
                break;
            };
            let _ = echo.send_to(&buffer[..length], source).await;
        }
    });

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client(server_address).await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client");
    socket
        .send_to(&socks5_udp_packet(echo_address, b"hello"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"hello");
    drop(control);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_a_fragmented_udp_payload() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
    let echo_task = TestTask::spawn("echo", async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let Ok((length, source)) = echo.recv_from(&mut buffer).await else {
                break;
            };
            let _ = echo.send_to(&buffer[..length], source).await;
        }
    });

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client(server_address).await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client");
    let payload: Vec<u8> = (0..3000).map(|index| (index % 251) as u8).collect();
    socket
        .send_to(&socks5_udp_packet(echo_address, &payload), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 4096];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], payload.as_slice());
    drop(control);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}
