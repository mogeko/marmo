use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::*;

const SERVER_CERT: &str = include_str!("../../tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../tests/fixtures/tls/server.key");

fn alpn(name: &str) -> Vec<String> {
    vec![name.to_owned()]
}

fn server_endpoint(alpns: &[String], max_connections: usize) -> QuicServerEndpoint {
    QuicServerEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        max_connections,
        QuicServerOptions {
            certificate: SERVER_CERT,
            private_key: SERVER_KEY,
            alpn: alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            profile: QuicProfile::Tuic,
        },
    )
    .expect("server endpoint")
}

fn client_endpoint(alpns: &[String]) -> QuicClientEndpoint {
    QuicClientEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        QuicClientOptions {
            server_name: "localhost",
            alpn: alpns,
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
    .expect("client endpoint")
}

fn server_endpoint_with_obfs(alpns: &[String], password: &[u8]) -> QuicServerEndpoint {
    QuicServerEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        1,
        QuicServerOptions {
            certificate: SERVER_CERT,
            private_key: SERVER_KEY,
            alpn: alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: Some(ObfsOptions::Salamander { password }),
            profile: QuicProfile::Tuic,
        },
    )
    .expect("server endpoint")
}

fn client_endpoint_with_obfs(alpns: &[String], password: &[u8]) -> QuicClientEndpoint {
    QuicClientEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        QuicClientOptions {
            server_name: "localhost",
            alpn: alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: Some(ObfsOptions::Salamander { password }),
            profile: QuicProfile::Tuic,
            keep_alive: None,
        },
    )
    .expect("client endpoint")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echoes_over_salamander() {
    let alpns = alpn("h3");
    let server = server_endpoint_with_obfs(&alpns, b"interop-secret");
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut stream = connection.accept_bi().await.expect("accept stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        connection.wait_closed().await;
    });

    let client = client_endpoint_with_obfs(&alpns, b"interop-secret");
    let connection = client.connect(address).await.expect("connect");
    let mut stream = connection.open_bi().await.expect("open stream");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    drop(stream);
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echoes_over_bidirectional_streams() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 4);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let mut stream = connection.accept_bi().await.expect("accept stream");
            tasks.push(tokio::spawn(async move {
                let mut buffer = [0_u8; 4];
                stream.read_exact(&mut buffer).await.expect("read");
                stream.write_all(&buffer).await.expect("write");
                stream.shutdown().await.expect("shutdown");
            }));
        }
        for task in tasks {
            task.await.expect("echo task");
        }
        connection.wait_closed().await;
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    let mut streams = Vec::new();
    for _ in 0..3 {
        let mut stream = connection.open_bi().await.expect("open stream");
        stream.write_all(b"ping").await.expect("write");
        streams.push(stream);
    }
    for stream in &mut streams {
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(&buffer, b"ping");
        stream.shutdown().await.expect("shutdown");
    }
    drop(streams);
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test]
async fn half_close_keeps_the_receive_half_open() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut stream = connection.accept_bi().await.expect("accept stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        // Keep the connection alive until the client has read the reply.
        connection.wait_closed().await;
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    let mut stream = connection.open_bi().await.expect("open stream");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("half close");
    stream.shutdown().await.expect("repeated half close");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read reply");
    assert_eq!(&buffer, b"ping");
    drop(stream);
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test]
async fn carries_unidirectional_streams() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut stream = connection.accept_uni().await.expect("accept stream");
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.expect("read");
        assert_eq!(payload, b"unidirectional");
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    let mut stream = connection.open_uni().await.expect("open stream");
    stream.write_all(b"unidirectional").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test]
async fn echoes_datagrams() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let payload = connection.read_datagram().await.expect("read datagram");
        connection.send_datagram(payload).expect("send datagram");
        // Keep the connection alive until the client has read the reply.
        connection.wait_closed().await;
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    assert!(connection.max_datagram_size().expect("datagrams") > 0);
    connection
        .send_datagram(bytes::Bytes::from_static(b"ping"))
        .expect("send datagram");
    let payload = timeout(Duration::from_secs(2), connection.read_datagram())
        .await
        .expect("reply timeout")
        .expect("reply");
    assert_eq!(&payload[..], b"ping");
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
}

#[tokio::test]
async fn rejects_an_oversized_datagram() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let _connection = server.accept().await.expect("accept");
        std::future::pending::<()>().await;
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    let maximum = connection.max_datagram_size().expect("datagrams");
    let payload = bytes::Bytes::from(vec![0_u8; maximum + 1]);
    assert!(matches!(
        connection.send_datagram(payload),
        Err(QuicError::DatagramTooLarge { .. })
    ));
    server_task.abort();
}

#[tokio::test]
async fn rejects_an_alpn_mismatch() {
    let server_alpn = alpn("h3");
    let client_alpn = alpn("h2");
    let server = server_endpoint(&server_alpn, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let _ = server.accept().await;
    });

    let client = client_endpoint(&client_alpn);
    let result = timeout(Duration::from_secs(5), client.connect(address))
        .await
        .expect("connect timeout");
    assert!(result.is_err());
    server_task.abort();
}

#[tokio::test]
async fn idle_timeout_closes_the_connection() {
    let alpns = alpn("h3");
    let idle = Some(Duration::from_millis(100));
    let server = QuicServerEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        1,
        QuicServerOptions {
            certificate: SERVER_CERT,
            private_key: SERVER_KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: idle,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            profile: QuicProfile::Tuic,
        },
    )
    .expect("server endpoint");
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let _connection = server.accept().await.expect("accept");
        std::future::pending::<()>().await;
    });

    let client = QuicClientEndpoint::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: idle,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            profile: QuicProfile::Tuic,
            keep_alive: None,
        },
    )
    .expect("client endpoint");
    let connection = client.connect(address).await.expect("connect");
    timeout(Duration::from_secs(2), connection.wait_closed())
        .await
        .expect("idle timeout did not close the connection");
    assert!(connection.is_closed());
    server_task.abort();
}

#[tokio::test]
async fn client_endpoint_bounds_connections() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, MAX_QUIC_CONNECTIONS);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let mut connections = Vec::new();
        for _ in 0..MAX_QUIC_CONNECTIONS {
            connections.push(server.accept().await.expect("accept"));
        }
        std::future::pending::<()>().await;
    });

    let client = client_endpoint(&alpns);
    let mut connections = Vec::new();
    for _ in 0..MAX_QUIC_CONNECTIONS {
        connections.push(client.connect(address).await.expect("connect"));
    }
    assert!(matches!(
        client.connect(address).await,
        Err(QuicError::ConnectionLimit)
    ));
    drop(connections);
    server_task.abort();
}

#[tokio::test]
async fn refuses_connections_above_the_server_limit() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let first = server.accept().await.expect("first connection");
        let second = server.accept().await;
        assert!(
            matches!(second, Err(QuicError::ConnectionLimit)),
            "second connection was not refused"
        );
        drop(first);
    });

    let client = client_endpoint(&alpns);
    let first = client.connect(address).await.expect("first connect");
    let second = timeout(Duration::from_secs(5), client.connect(address)).await;
    assert!(
        second.is_err() || second.expect("second connect").is_err(),
        "second connection was accepted"
    );
    drop(first);
    server_task.abort();
}

#[tokio::test]
async fn wait_idle_finishes_after_endpoint_close() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    let address = server.local_addr().expect("server address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        connection.wait_closed().await;
        drop(connection);
        server.close();
        server.wait_idle().await;
    });

    let client = client_endpoint(&alpns);
    let connection = client.connect(address).await.expect("connect");
    drop(connection);
    timeout(Duration::from_secs(2), server_task)
        .await
        .expect("wait_idle timeout")
        .expect("server task");
}

#[test]
fn options_debug_redacts_credentials() {
    let mut client = QuicClientOptions::new("localhost", &[]);
    client.client_certificate = Some("CLIENT-CERT");
    client.client_private_key = Some("CLIENT-KEY");
    client.obfs = Some(ObfsOptions::Salamander {
        password: b"CLIENT-OBFS",
    });
    let debug = format!("{client:?}");
    assert!(!debug.contains("CLIENT-CERT"));
    assert!(!debug.contains("CLIENT-KEY"));
    assert!(!debug.contains("CLIENT-OBFS"));
    assert!(debug.contains("<redacted>"));

    let mut server = QuicServerOptions::new("SERVER-CERT", "SERVER-KEY", &[]);
    server.client_ca = Some("CLIENT-CA");
    let debug = format!("{server:?}");
    assert!(!debug.contains("SERVER-CERT"));
    assert!(!debug.contains("SERVER-KEY"));
    assert!(!debug.contains("CLIENT-CA"));
    assert!(debug.contains("<redacted>"));
}

#[test]
fn rejects_invalid_quic_options() {
    assert!(matches!(validate_alpn(&[]), Err(QuicError::Alpn)));
    assert!(matches!(validate_alpn(&["".into()]), Err(QuicError::Alpn)));
    assert!(matches!(
        validate_alpn(&["x".repeat(256)]),
        Err(QuicError::Alpn)
    ));
    assert!(matches!(
        idle_timeout(Duration::ZERO),
        Err(QuicError::Config(_))
    ));
    assert!(
        QuicClientOptions::new("localhost", &[])
            .idle_timeout
            .is_none()
    );
    assert_eq!(
        QuicServerOptions::new("cert", "key", &[]).client_auth,
        crate::tls::ClientAuth::None
    );
}

#[tokio::test]
async fn closing_the_endpoint_wakes_accept() {
    let alpns = alpn("h3");
    let server = server_endpoint(&alpns, 1);
    server.close();
    let result = timeout(Duration::from_secs(2), server.accept())
        .await
        .expect("accept did not wake");
    assert!(matches!(result, Err(QuicError::Closed)));
}

#[test]
fn profiles_match_the_reference_envelope() {
    let h3 = QuicProfile::XhttpH3;
    assert_eq!(h3.max_streams(), 128);
    assert_eq!(h3.stream_receive_window(), 2 * 1024 * 1024);
    assert_eq!(h3.receive_window(), 4 * 1024 * 1024);
    assert_eq!(h3.send_window(), 4 * 1024 * 1024);
    assert_eq!(h3.datagram_buffer(), 256 * 1024);
    assert_eq!(h3.idle_timeout(), Duration::from_secs(300));

    for profile in [QuicProfile::Tuic, QuicProfile::Hysteria2] {
        assert_eq!(profile.max_streams(), 1024);
        assert_eq!(profile.stream_receive_window(), 8 * 1024 * 1024);
        assert_eq!(profile.receive_window(), 20 * 1024 * 1024);
        assert_eq!(profile.send_window(), 20 * 1024 * 1024);
        assert_eq!(profile.datagram_buffer(), 1024 * 1024);
        assert_eq!(profile.idle_timeout(), Duration::from_secs(30));
    }
}
