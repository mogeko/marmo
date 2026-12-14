use std::sync::Arc;

use http::{Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use super::*;
use crate::quic::{QuicClientEndpoint, QuicClientOptions, QuicServerEndpoint, QuicServerOptions};
use crate::xhttp::{XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable};

const CERT: &str = include_str!("../../tests/fixtures/tls/server.pem");
const KEY: &str = include_str!("../../tests/fixtures/tls/server.key");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_stream_one_echoes() {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .expect("server");
    let address = server.local_addr().expect("address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut h3 = H3Server::new(H3ServerOptions {
            xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
            sessions: None,
            packets: None,
            auto: None,
        })
        .accept_connection(connection)
        .await
        .expect("h3");
        let mut stream = h3
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut eof = [0_u8; 1];
        let _ = stream.read(&mut eof).await;
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .expect("client");
    let connection = client.connect(address).await.expect("connect");
    let h3 = H3Client::new(H3ClientOptions {
        host: "localhost".into(),
        xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
    })
    .connect(connection)
    .await
    .expect("h3");
    assert_eq!(h3.requests(), 0);
    let mut stream = h3.open_stream().await.expect("stream");
    assert_eq!(h3.requests(), 1);
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    server_task.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_stream_up_echoes() {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .expect("server");
    let address = server.local_addr().expect("address");
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut h3 = H3Server::new(H3ServerOptions {
            xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("xhttp"),
            sessions: Some(Arc::new(XhttpSessionTable::new())),
            packets: None,
            auto: None,
        })
        .accept_connection(connection)
        .await
        .expect("h3");
        let mut stream = h3
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut eof = [0_u8; 1];
        let _ = stream.read(&mut eof).await;
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .expect("client");
    let connection = client.connect(address).await.expect("connect");
    let h3 = H3Client::new(H3ClientOptions {
        host: "localhost".into(),
        xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("xhttp"),
    })
    .connect(connection)
    .await
    .expect("h3");
    let mut stream = h3.open_stream().await.expect("stream");
    assert_eq!(h3.requests(), 2);
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    server_task.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_packet_up_echoes() {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .expect("server");
    let address = server.local_addr().expect("address");
    let (done_tx, done_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut h3 = H3Server::new(H3ServerOptions {
            xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("xhttp"),
            sessions: None,
            packets: Some(Arc::new(XhttpPacketTable::new())),
            auto: None,
        })
        .accept_connection(connection)
        .await
        .expect("h3");
        let mut stream = h3
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let _ = done_rx.await;
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .expect("client");
    let connection = client.connect(address).await.expect("connect");
    let h3 = H3Client::new(H3ClientOptions {
        host: "localhost".into(),
        xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("xhttp"),
    })
    .connect(connection)
    .await
    .expect("h3");
    let mut stream = h3.open_stream().await.expect("stream");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    let _ = done_tx.send(());
    server_task.await.expect("server task");
}

async fn auto_round_trip(client_mode: XhttpMode) {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .expect("server");
    let address = server.local_addr().expect("address");
    let packet = client_mode.client_mode() == XhttpMode::PacketUp;
    let (done_tx, done_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut h3 = H3Server::new(H3ServerOptions {
            xhttp: XhttpOptions::with_mode("/xhttp", XhttpMode::Auto).expect("xhttp"),
            sessions: None,
            packets: None,
            auto: Some(Arc::new(XhttpAutoTable::new())),
        })
        .accept_connection(connection)
        .await
        .expect("h3");
        let mut stream = h3
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        if packet {
            let _ = done_rx.await;
        } else {
            let mut eof = [0_u8; 1];
            let _ = stream.read(&mut eof).await;
        }
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .expect("client");
    let connection = client.connect(address).await.expect("connect");
    let h3 = H3Client::new(H3ClientOptions {
        host: "localhost".into(),
        xhttp: XhttpOptions::with_mode("/xhttp", client_mode).expect("xhttp"),
    })
    .connect(connection)
    .await
    .expect("h3");
    let mut stream = h3.open_stream().await.expect("stream");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    if packet {
        let _ = done_tx.send(());
    } else {
        stream.shutdown().await.expect("shutdown");
    }
    server_task.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_auto_accepts_stream_one() {
    auto_round_trip(XhttpMode::StreamOne).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_auto_accepts_stream_up() {
    auto_round_trip(XhttpMode::StreamUp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_auto_accepts_packet_up() {
    auto_round_trip(XhttpMode::PacketUp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_auto_client_uses_packet_up() {
    auto_round_trip(XhttpMode::Auto).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_stream_one_preserves_half_close() {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .expect("server");
    let address = server.local_addr().expect("address");
    let (done_tx, done_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.expect("accept");
        let mut h3 = H3Server::new(H3ServerOptions {
            xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
            sessions: None,
            packets: None,
            auto: None,
        })
        .accept_connection(connection)
        .await
        .expect("h3");
        let mut stream = h3
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.expect("read");
        assert_eq!(request, b"ping");
        stream.write_all(b"pong").await.expect("write");
        stream.shutdown().await.expect("shutdown");
        // Keep the H3 state and QUIC connection alive until the client
        // has read the response; dropping them here closes the
        // connection before the final DATA frame is observed.
        let _ = done_rx.await;
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .expect("client");
    let connection = client.connect(address).await.expect("connect");
    let h3 = H3Client::new(H3ClientOptions {
        host: "localhost".into(),
        xhttp: XhttpOptions::new("/xhttp").expect("xhttp"),
    })
    .connect(connection)
    .await
    .expect("h3");
    let mut stream = h3.open_stream().await.expect("stream");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    assert_eq!(response, b"pong");
    let _ = done_tx.send(());
    server_task.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hands_the_quic_connection_to_the_proxy() {
    // The server closes the HTTP/3 state after authentication. Under CI load,
    // the auth response can race the QUIC stream teardown and surface as
    // `Remote reset: 0x0`; a real client reconnects.
    for attempt in 0..3 {
        match hand_quic_connection_to_proxy().await {
            Ok(()) => return,
            Err(error) if attempt < 2 && error.contains("Remote reset") => continue,
            Err(error) => panic!("{error}"),
        }
    }
}

async fn hand_quic_connection_to_proxy() -> Result<(), String> {
    let alpns = vec!["h3".to_owned()];
    let server = QuicServerEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        1,
        QuicServerOptions {
            certificate: CERT,
            private_key: KEY,
            alpn: &alpns,
            client_ca: None,
            client_auth: crate::tls::ClientAuth::None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
        },
    )
    .map_err(|error| error.to_string())?;
    let address = server.local_addr().map_err(|error| error.to_string())?;
    let (ready_tx, ready_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.map_err(|error| error.to_string())?;
        let proxy = connection.clone();
        let guard = serve(connection, |request| {
            assert_eq!(request.uri().path(), "/auth");
            H3Reply::empty(
                Response::builder()
                    .status(StatusCode::from_u16(233).expect("status"))
                    .body(())
                    .expect("response"),
            )
        })
        .await
        .map_err(|error| error.to_string())?;
        let _ = ready_tx.send(());
        let mut stream = proxy.accept_bi().await.map_err(|error| error.to_string())?;
        let mut buffer = [0_u8; 4];
        stream
            .read_exact(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        stream
            .write_all(&buffer)
            .await
            .map_err(|error| error.to_string())?;
        stream.shutdown().await.map_err(|error| error.to_string())?;
        proxy.wait_closed().await;
        drop(guard);
        Ok::<(), String>(())
    });

    let client = QuicClientEndpoint::bind(
        ([127, 0, 0, 1], 0).into(),
        QuicClientOptions {
            server_name: "localhost",
            alpn: &alpns,
            insecure: true,
            client_certificate: None,
            client_private_key: None,
            idle_timeout: None,
            handshake_timeout: None,
            congestion: None,
            brutal_rate: None,
            obfs: None,
            max_streams: 64,
            keep_alive: None,
        },
    )
    .map_err(|error| error.to_string())?;
    let result = async {
        let connection = client
            .connect(address)
            .await
            .map_err(|error| error.to_string())?;
        let request = Request::builder()
            .method("POST")
            .uri("https://hysteria/auth")
            .body(())
            .map_err(|error| error.to_string())?;
        let (response, h3_guard) = super::request(connection.clone(), request)
            .await
            .map_err(|error| error.to_string())?;
        if response.status().as_u16() != 233 {
            return Err(format!("unexpected status {}", response.status().as_u16()));
        }
        ready_rx.await.map_err(|error| error.to_string())?;
        let mut stream = connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        stream
            .write_all(b"ping")
            .await
            .map_err(|error| error.to_string())?;
        let mut buffer = [0_u8; 4];
        stream
            .read_exact(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        if &buffer != b"ping" {
            return Err("proxy stream payload mismatch".into());
        }
        stream.shutdown().await.map_err(|error| error.to_string())?;
        drop(stream);
        drop(h3_guard);
        drop(connection);
        Ok(())
    }
    .await;

    match result {
        Ok(()) => server_task.await.map_err(|error| error.to_string())?,
        Err(error) => {
            server_task.abort();
            Err(error)
        }
    }
}
