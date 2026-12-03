//! Hysteria2 loopback integration tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use marmo::{Config, Instance, InstanceHandle, ServeError};
use marmo_transport::h3;
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicConnection};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const SERVER_CERT: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../marmo-transport/tests/fixtures/tls/server.key");
const PASSWORD: &str = "hy2-secret";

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
    let (addresses, handle, task) = start(json!({
        "limits": { "max_connections": 16, "handshake_timeout_s": 10, "idle_timeout_s": 10 },
        "inbounds": [{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": "127.0.0.1:0",
            "password": PASSWORD,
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
    }))
    .await;
    (addresses[0], handle, task)
}

async fn client(
    server: SocketAddr,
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
            "tag": "hy2",
            "protocol": "hysteria2",
            "server": server.to_string(),
            "password": PASSWORD,
            "congestion": "bbr",
            "bandwidth": { "up_bps": 0, "down_bps": 0 },
            "tls": { "sni": "localhost", "insecure": true, "alpn": ["h3"] }
        }],
        "route": { "final": "hy2" }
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
        panic!("IPv4 target");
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

async fn socks_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("control");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    control.read_exact(&mut method).await.expect("method");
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
        panic!("IPv4 target");
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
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
    let (server_address, server_handle, server_task) = server().await;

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
    drop(guard);
    drop(connection);
    endpoint.close();
    stop(server_handle, server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drops_before_authentication() {
    let _guard = TEST_LOCK.lock().await;
    let (server_address, server_handle, server_task) = server().await;
    let metrics = server_handle.clone();

    let (endpoint, connection) = auth_client(server_address).await;
    drop(connection);
    endpoint.close();
    drop(endpoint);

    stop(server_handle, server_task).await;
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
    let (client_address, client_handle, client_task) = client(server_address).await;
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
async fn relays_udp_through_hysteria2() {
    let _guard = TEST_LOCK.lock().await;
    let echo = UdpSocket::bind(("127.0.0.1", 0)).await.expect("echo");
    let echo_address = echo.local_addr().expect("address");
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
    let (client_address, client_handle, client_task) = client(server_address).await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client");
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
    let echo_address = echo.local_addr().expect("address");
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
    let (client_address, client_handle, client_task) = client(server_address).await;
    let (control, relay) = socks_udp_associate(client_address).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("client");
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
