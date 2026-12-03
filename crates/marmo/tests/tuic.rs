//! TUIC v5 loopback integration tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use marmo::{Config, Instance, InstanceHandle, ServeError};
use marmo_proto::tuic::encode_authenticate;
use marmo_proto::vless::Uuid;
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicConnection};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn start(
    json: serde_json::Value,
) -> (
    Vec<SocketAddr>,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    let config = Config::from_json(&json.to_string()).expect("config");
    let instance = Instance::builder(config).build().expect("build");
    let bound = instance.bind().await.expect("bind");
    let addresses = bound.local_addrs().map(|addr| addr.addr).collect();
    let handle = bound.handle();
    let task = tokio::spawn(bound.serve());
    // Give the UDP-only accept loops a chance to start before the first QUIC
    // handshake; there is no TCP listener to poll for readiness.
    tokio::time::sleep(Duration::from_millis(50)).await;
    (addresses, handle, task)
}

async fn stop(handle: InstanceHandle, task: JoinHandle<Result<(), ServeError>>) {
    handle.shutdown();
    timeout(Duration::from_secs(10), task)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
}

async fn server() -> (
    SocketAddr,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    server_with_auth_timeout(3).await
}

async fn server_with_auth_timeout(
    auth_timeout: u16,
) -> (
    SocketAddr,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    let (addresses, handle, task) = start(json!({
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
    }))
    .await;
    (addresses[0], handle, task)
}

async fn client(
    server: SocketAddr, mode: &str,
) -> (
    SocketAddr,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    let (addresses, handle, task) = start(json!({
        "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
        "inbounds": [{
            "tag": "socks",
            "protocol": "socks5",
            "listen": "127.0.0.1:0"
        }],
        "outbounds": [{
            "tag": "tuic",
            "protocol": "tuic",
            "server": server.to_string(),
            "uuid": UUID,
            "password": "secret",
            "udp_relay_mode": mode,
            "tls": { "insecure": true, "alpn": ["h3"] }
        }],
        "route": { "final": "tuic" }
    }))
    .await;
    (addresses[0], handle, task)
}

async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.expect("control");
    stream.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.expect("request");
    let mut reply = [0_u8; 10];
    stream.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0, "SOCKS5 CONNECT failed");
    stream
}

/// Relays QUIC datagrams to `server`, delaying client-to-server traffic so a
/// handshake spans at least one one-second reap tick.
async fn slow_upstream_proxy(server: SocketAddr) -> (SocketAddr, JoinHandle<()>) {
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
    let task = tokio::spawn(async move {
        tokio::join!(forward_up, forward_down);
    });
    (address, task)
}

async fn socks_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("control");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    control.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate");
    let mut head = [0_u8; 4];
    control.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[1], 0);
    let mut address = [0_u8; 6];
    control
        .read_exact(&mut address)
        .await
        .expect("reply address");
    let ip = Ipv4Addr::new(address[0], address[1], address[2], address[3]);
    let port = u16::from_be_bytes([address[4], address[5]]);
    (control, SocketAddr::new(IpAddr::V4(ip), port))
}

fn udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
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
        },
    )
    .expect("client endpoint");
    let connection = endpoint.connect(server).await.expect("connect");
    (endpoint, connection)
}

async fn send_auth(connection: &QuicConnection, password: &str) {
    let uuid = Uuid::parse(UUID).expect("uuid");
    let mut token = [0_u8; 32];
    connection
        .export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .expect("exporter");
    let message = encode_authenticate(&uuid, &token);
    let mut stream = connection.open_uni().await.expect("auth stream");
    stream.write_all(&message).await.expect("auth write");
    stream.shutdown().await.expect("auth shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_bad_credentials_and_auth_timeout() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_handle, server_task) = server().await;
    let (endpoint, connection) = quic_client(server_address).await;
    send_auth(&connection, "wrong").await;
    timeout(Duration::from_secs(2), connection.wait_closed())
        .await
        .expect("bad credentials did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);
    stop(server_handle, server_task).await;

    let (server_address, server_handle, server_task) = server_with_auth_timeout(2).await;
    let (endpoint, connection) = quic_client(server_address).await;
    timeout(Duration::from_secs(5), connection.wait_closed())
        .await
        .expect("authentication timeout did not close the connection");
    drop(connection);
    endpoint.close();
    drop(endpoint);
    stop(server_handle, server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drops_before_authentication() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_handle, server_task) = server().await;
    let metrics = server_handle.clone();

    let (endpoint, connection) = quic_client(server_address).await;
    drop(connection);
    endpoint.close();
    drop(endpoint);

    stop(server_handle, server_task).await;
    let snapshot = metrics.metrics();
    assert_eq!(snapshot.tuic_streams_accepted, 0);
    assert_eq!(snapshot.tuic_associations_opened, 0);
    assert_eq!(snapshot.connections_active, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completes_a_handshake_slower_than_the_reaper_tick() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_handle, server_task) = server().await;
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
    stop(server_handle, server_task).await;
    proxy_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_tcp_through_tuic() {
    let _guard = TEST_LOCK.lock().await;
    let echo = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
    let echo_task = tokio::spawn(async move {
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

    let (server_address, server_handle, server_task) = server().await;
    let (client_address, client_handle, client_task) = client(server_address, "native").await;
    let mut stream = socks_connect(client_address, echo_address).await;
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    drop(stream);

    stop(client_handle, client_task).await;
    stop(server_handle, server_task).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepts_full_cone_replies_from_unknown_sources() {
    let _guard = TEST_LOCK.lock().await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.expect("target");
    let source = UdpSocket::bind(("127.0.0.1", 0)).await.expect("source");
    let target_address = target.local_addr().expect("target address");
    let target_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 1024];
        let (_, peer) = target.recv_from(&mut buffer).await.expect("target recv");
        source
            .send_to(b"full-cone", peer)
            .await
            .expect("unknown source reply");
        std::future::pending::<()>().await;
    });

    let (server_address, server_handle, server_task) = server().await;
    let (client_address, client_handle, client_task) = client(server_address, "native").await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    socket
        .send_to(&udp_packet(target_address, b"ping"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"full-cone");
    drop(control);

    stop(client_handle, client_task).await;
    stop(server_handle, server_task).await;
    target_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_udp_through_tuic_native() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let Ok((length, source)) = echo.recv_from(&mut buffer).await else {
                break;
            };
            let _ = echo.send_to(&buffer[..length], source).await;
        }
    });

    let (server_address, server_handle, server_task) = server().await;
    let (client_address, client_handle, client_task) = client(server_address, "native").await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    socket
        .send_to(&udp_packet(echo_address, b"hello"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"hello");
    drop(control);

    stop(client_handle, client_task).await;
    stop(server_handle, server_task).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_a_fragmented_udp_payload() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let Ok((length, source)) = echo.recv_from(&mut buffer).await else {
                break;
            };
            let _ = echo.send_to(&buffer[..length], source).await;
        }
    });

    let (server_address, server_handle, server_task) = server().await;
    let (client_address, client_handle, client_task) = client(server_address, "native").await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    let payload: Vec<u8> = (0..3000).map(|index| (index % 251) as u8).collect();
    socket
        .send_to(&udp_packet(echo_address, &payload), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 4096];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], payload.as_slice());
    drop(control);

    stop(client_handle, client_task).await;
    stop(server_handle, server_task).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_udp_through_tuic_quic() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("echo address");
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 65_535];
        loop {
            let Ok((length, source)) = echo.recv_from(&mut buffer).await else {
                break;
            };
            let _ = echo.send_to(&buffer[..length], source).await;
        }
    });

    let (server_address, server_handle, server_task) = server().await;
    let (client_address, client_handle, client_task) = client(server_address, "quic").await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp client");
    socket
        .send_to(&udp_packet(echo_address, b"hello"), relay)
        .await
        .expect("send");
    let mut buffer = [0_u8; 1024];
    let (length, _) = timeout(Duration::from_secs(10), socket.recv_from(&mut buffer))
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&buffer[10..length], b"hello");
    drop(control);

    stop(client_handle, client_task).await;
    stop(server_handle, server_task).await;
    echo_task.abort();
}
