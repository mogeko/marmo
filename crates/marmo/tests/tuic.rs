//! TUIC v5 loopback integration tests.

mod support;

use support::*;

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use marmo_proto::id::Uuid;
use marmo_proto::tuic::encode_authenticate;
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicConnection, QuicProfile};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
const UUID_TWO: &str = "123e4567-e89b-12d3-a456-426614174001";

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn server() -> (SocketAddr, MarmoInstance) {
    server_with_auth_timeout(3).await
}

async fn server_with_auth_timeout(auth_timeout: u16) -> (SocketAddr, MarmoInstance) {
    let instance = MarmoInstance::start_udp(
        &json!({
            "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
            "inbounds": [{
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": "127.0.0.1:0",
                "uuid": UUID,
                "password": "secret",
                "auth_timeout_s": auth_timeout,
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

async fn server_with_users(users: serde_json::Value) -> (SocketAddr, MarmoInstance) {
    let instance = MarmoInstance::start_udp(
        &json!({
            "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
            "inbounds": [{
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": "127.0.0.1:0",
                "users": users,
                "auth_timeout_s": 3,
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

async fn client(server: SocketAddr, mode: &str) -> (SocketAddr, MarmoInstance) {
    client_with_mux(server, mode, None).await
}

async fn client_with_mux(
    server: SocketAddr, mode: &str, mux: Option<&str>,
) -> (SocketAddr, MarmoInstance) {
    client_with_credential(server, mode, UUID, "secret", mux).await
}

async fn client_with_credential(
    server: SocketAddr, mode: &str, uuid: &str, password: &str, mux: Option<&str>,
) -> (SocketAddr, MarmoInstance) {
    let mut outbound = json!({
        "tag": "tuic",
        "protocol": "tuic",
        "server": server.to_string(),
        "uuid": uuid,
        "password": password,
        "udp_relay_mode": mode,
        "tls": { "insecure": true, "alpn": ["h3"] }
    });
    if let Some(mode) = mux {
        outbound["mux"] = json!({ "mode": mode });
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
            "route": { "final": "tuic" }
        })
        .to_string(),
    )
    .await;
    (instance.address(), instance)
}

/// Relays QUIC datagrams to `server`, delaying client-to-server traffic so a
/// handshake spans at least one one-second reap tick.
async fn slow_upstream_proxy(server: SocketAddr) -> (SocketAddr, TestTask) {
    let downstream = Arc::new(
        UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("proxy downstream"),
    );
    let upstream = Arc::new(
        UdpSocket::bind(("127.0.0.1", 0))
            .await
            .expect("proxy upstream"),
    );
    let address = downstream.local_addr().expect("proxy address");
    let client = Arc::new(OnceLock::new());
    let forward_up = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        let client = Arc::clone(&client);
        async move {
            let mut buffer = [0_u8; 65_535];
            loop {
                let Ok((length, source)) = downstream.recv_from(&mut buffer).await else {
                    break;
                };
                let _ = client.set(source);
                let packet = buffer[..length].to_vec();
                tokio::time::sleep(Duration::from_millis(900)).await;
                if upstream.send_to(&packet, server).await.is_err() {
                    break;
                }
            }
        }
    };
    let forward_down = {
        let downstream = Arc::clone(&downstream);
        let upstream = Arc::clone(&upstream);
        async move {
            let mut buffer = [0_u8; 65_535];
            loop {
                let Ok((length, _source)) = upstream.recv_from(&mut buffer).await else {
                    break;
                };
                let Some(client) = client.get() else {
                    continue;
                };
                if downstream
                    .send_to(&buffer[..length], *client)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    };
    let task = TestTask::spawn("slow upstream proxy", async move {
        tokio::join!(forward_up, forward_down);
    });
    (address, task)
}

async fn quic_client(server: SocketAddr) -> (QuicClientEndpoint, QuicConnection) {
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
            profile: QuicProfile::Tuic,
            keep_alive: None,
        },
    )
    .expect("client endpoint");
    let connection = endpoint.connect(server).await.expect("connect");
    (endpoint, connection)
}

async fn send_auth_as(connection: &QuicConnection, uuid: &str, password: &str) {
    let uuid = Uuid::parse(uuid).expect("uuid");
    let mut token = [0_u8; 32];
    connection
        .export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .expect("exporter");
    let message = encode_authenticate(&uuid, &token);
    let mut stream = connection.open_uni().await.expect("auth stream");
    stream.write_all(&message).await.expect("auth write");
    stream.shutdown().await.expect("auth shutdown");
}

async fn send_auth(connection: &QuicConnection, password: &str) {
    send_auth_as(connection, UUID, password).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_bad_credentials_and_auth_timeout() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server().await;
    let (endpoint, connection) = quic_client(server_address).await;
    send_auth(&connection, "wrong").await;
    timeout(Duration::from_secs(2), connection.wait_closed())
        .await
        .expect("bad credentials did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);
    server_instance.stop().await;

    let (server_address, server_instance) = server_with_auth_timeout(2).await;
    let (endpoint, connection) = quic_client(server_address).await;
    timeout(Duration::from_secs(5), connection.wait_closed())
        .await
        .expect("authentication timeout did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);
    server_instance.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticates_two_users_on_one_listener() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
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

    let (server_address, server_instance) = server_with_users(json!([
        { "uuid": UUID, "password": "secret" },
        { "uuid": UUID_TWO, "password": "other" }
    ]))
    .await;
    let (first_address, first_instance) =
        client_with_credential(server_address, "native", UUID, "secret", None).await;
    let (second_address, second_instance) =
        client_with_credential(server_address, "native", UUID_TWO, "other", None).await;

    let first = async {
        let mut stream = socks5_connect(first_address, echo_address).await;
        stream.write_all(b"one").await.expect("first write");
        let mut buffer = [0_u8; 3];
        stream.read_exact(&mut buffer).await.expect("first read");
        assert_eq!(&buffer, b"one");
    };
    let second = async {
        let mut stream = socks5_connect(second_address, echo_address).await;
        stream.write_all(b"two").await.expect("second write");
        let mut buffer = [0_u8; 3];
        stream.read_exact(&mut buffer).await.expect("second read");
        assert_eq!(&buffer, b"two");
    };
    tokio::join!(first, second);

    first_instance.stop().await;
    second_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_cross_user_and_unknown_credentials() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server_with_users(json!([
        { "uuid": UUID, "password": "secret" },
        { "uuid": UUID_TWO, "password": "other" }
    ]))
    .await;

    let (endpoint, connection) = quic_client(server_address).await;
    send_auth_as(&connection, UUID, "other").await;
    timeout(Duration::from_secs(2), connection.wait_closed())
        .await
        .expect("cross-user credentials did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);

    let (endpoint, connection) = quic_client(server_address).await;
    send_auth_as(
        &connection,
        "00000000-0000-0000-0000-000000000099",
        "secret",
    )
    .await;
    timeout(Duration::from_secs(2), connection.wait_closed())
        .await
        .expect("unknown UUID did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);

    let (endpoint, connection) = quic_client(server_address).await;
    send_auth_as(&connection, UUID_TWO, "other").await;
    assert!(
        timeout(Duration::from_millis(500), connection.wait_closed())
            .await
            .is_err(),
        "the valid second user was rejected"
    );
    drop(connection);
    endpoint.close();
    drop(endpoint);

    server_instance.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drops_before_authentication() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server().await;
    let metrics = server_instance.handle.clone();

    let (endpoint, connection) = quic_client(server_address).await;
    drop(connection);
    endpoint.close();
    drop(endpoint);

    server_instance.stop().await;
    let snapshot = metrics.metrics();
    assert_eq!(snapshot.tuic_streams_accepted, 0);
    assert_eq!(snapshot.tuic_associations_opened, 0);
    assert_eq!(snapshot.connections_active, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completes_a_handshake_slower_than_the_reaper_tick() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_instance) = server().await;
    let (proxy_address, proxy_task) = slow_upstream_proxy(server_address).await;
    let (endpoint, connection) = timeout(Duration::from_secs(15), quic_client(proxy_address))
        .await
        .expect("handshake timeout");
    send_auth(&connection, "secret").await;
    assert!(
        timeout(Duration::from_millis(500), connection.wait_closed())
            .await
            .is_err(),
        "the authenticated connection was closed"
    );
    drop(connection);
    endpoint.close();
    drop(endpoint);
    server_instance.stop().await;
    proxy_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_tcp_through_tuic() {
    let _guard = TEST_LOCK.lock().await;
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

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client(server_address, "native").await;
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
async fn pooled_tuic_reuses_one_connection_for_two_streams() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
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
    let (client_address, client_instance) =
        client_with_mux(server_address, "native", Some("auto")).await;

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
    assert_eq!(snapshot.tuic_connections_opened, 1);
    assert_eq!(snapshot.tuic_connections_active, 1);

    drop(first);
    drop(second);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepts_full_cone_replies_from_unknown_sources() {
    let _guard = TEST_LOCK.lock().await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.expect("target");
    let source = UdpSocket::bind(("127.0.0.1", 0)).await.expect("source");
    let target_address = target.local_addr().expect("target address");
    let target_task = TestTask::spawn("target", async move {
        let mut buffer = [0_u8; 1024];
        let (_, peer) = target.recv_from(&mut buffer).await.expect("target recv");
        source
            .send_to(b"full-cone", peer)
            .await
            .expect("unknown source reply");
        std::future::pending::<()>().await;
    });

    let (server_address, server_instance) = server().await;
    let (client_address, client_instance) = client(server_address, "native").await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    socket
        .send_to(&socks5_udp_packet(target_address, b"ping"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"full-cone");
    drop(control);

    client_instance.stop().await;
    server_instance.stop().await;
    target_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_udp_through_tuic_native() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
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
    let (client_address, client_instance) =
        client_with_mux(server_address, "native", Some("auto")).await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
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

    let snapshot = client_instance.handle.metrics();
    assert_eq!(snapshot.tuic_connections_opened, 1);
    assert_eq!(snapshot.tuic_connections_active, 1);
    client_instance.stop().await;
    server_instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_a_fragmented_udp_payload() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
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
    let (client_address, client_instance) = client(server_address, "native").await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_udp_through_tuic_quic() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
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
    let (client_address, client_instance) = client(server_address, "quic").await;
    let (control, relay) = socks5_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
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
