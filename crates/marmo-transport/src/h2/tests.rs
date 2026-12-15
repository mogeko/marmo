use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};

use super::client::{ActivityStream, ReadActivity};
use super::stream::validate_options;
use super::*;
use crate::grpc::GrpcOptions;
use crate::xhttp::{
    self, XhttpAutoTable, XhttpMode, XhttpOptions, XhttpPacketTable, XhttpSessionTable,
};

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;

fn client(path: &str) -> H2Client {
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: path.into(),
        tls: false,
        mode: H2Mode::Tunnel,
        keep_alive: None,
    })
}

fn server(path: &str) -> H2Server {
    H2Server::new(H2ServerOptions {
        path: path.into(),
        mode: H2Mode::Tunnel,
        max_streams: DEFAULT_MAX_STREAMS,
        sessions: None,
        packets: None,
        auto: None,
    })
}

fn grpc_client(service: &str) -> H2Client {
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: "/".into(),
        tls: false,
        mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service")),
        keep_alive: None,
    })
}

fn grpc_multi_client(service: &str) -> H2Client {
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: "/".into(),
        tls: false,
        mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service").with_multi(true)),
        keep_alive: None,
    })
}

fn grpc_server(service: &str) -> H2Server {
    H2Server::new(H2ServerOptions {
        path: "/".into(),
        mode: H2Mode::Grpc(GrpcOptions::new(service).expect("service")),
        max_streams: DEFAULT_MAX_STREAMS,
        sessions: None,
        packets: None,
        auto: None,
    })
}

fn xhttp_client(path: &str) -> H2Client {
    let options = XhttpOptions::new(path).expect("xhttp options");
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: options.path().to_owned(),
        tls: false,
        mode: H2Mode::Xhttp(options),
        keep_alive: None,
    })
}

fn xhttp_server(path: &str) -> H2Server {
    let options = XhttpOptions::new(path).expect("xhttp options");
    H2Server::new(H2ServerOptions {
        path: options.path().to_owned(),
        mode: H2Mode::Xhttp(options),
        max_streams: 256,
        sessions: None,
        packets: None,
        auto: None,
    })
}

fn xhttp_up_client(path: &str) -> H2Client {
    let options = XhttpOptions::with_mode(path, XhttpMode::StreamUp).expect("xhttp options");
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: options.path().to_owned(),
        tls: false,
        mode: H2Mode::Xhttp(options),
        keep_alive: None,
    })
}

fn xhttp_up_server(path: &str) -> H2Server {
    let options = XhttpOptions::with_mode(path, XhttpMode::StreamUp).expect("xhttp options");
    H2Server::new(H2ServerOptions {
        path: options.path().to_owned(),
        mode: H2Mode::Xhttp(options),
        max_streams: 256,
        sessions: Some(Arc::new(XhttpSessionTable::new())),
        packets: None,
        auto: None,
    })
}

fn xhttp_packet_client(path: &str) -> H2Client {
    let options = XhttpOptions::with_mode(path, XhttpMode::PacketUp).expect("xhttp options");
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: options.path().to_owned(),
        tls: false,
        mode: H2Mode::Xhttp(options),
        keep_alive: None,
    })
}

fn xhttp_packet_server(path: &str) -> H2Server {
    let options = XhttpOptions::with_mode(path, XhttpMode::PacketUp).expect("xhttp options");
    H2Server::new(H2ServerOptions {
        path: options.path().to_owned(),
        mode: H2Mode::Xhttp(options),
        max_streams: 256,
        sessions: None,
        packets: Some(Arc::new(XhttpPacketTable::new())),
        auto: None,
    })
}

fn xhttp_auto_client(path: &str) -> H2Client {
    let options = XhttpOptions::with_mode(path, XhttpMode::Auto).expect("xhttp options");
    H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: options.path().to_owned(),
        tls: false,
        mode: H2Mode::Xhttp(options),
        keep_alive: None,
    })
}

fn xhttp_auto_server(path: &str) -> H2Server {
    let options = XhttpOptions::with_mode(path, XhttpMode::Auto).expect("xhttp options");
    H2Server::new(H2ServerOptions {
        path: options.path().to_owned(),
        mode: H2Mode::Xhttp(options),
        max_streams: 256,
        sessions: None,
        packets: None,
        auto: Some(Arc::new(XhttpAutoTable::new())),
    })
}

#[test]
fn rejects_authority_confusion() {
    let bad_path = H2ClientOptions {
        host: "localhost".into(),
        path: "@evil/".into(),
        tls: true,
        mode: H2Mode::Tunnel,
        keep_alive: None,
    };
    assert!(validate_options(&bad_path).is_err());
    let bad_host = H2ClientOptions {
        host: "user@evil".into(),
        path: "/h2".into(),
        tls: true,
        mode: H2Mode::Tunnel,
        keep_alive: None,
    };
    assert!(validate_options(&bad_host).is_err());
}

#[tokio::test]
async fn echoes_over_http2() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = server("/stream")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = client("/stream")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn echoes_over_grpc() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = grpc_server("svc")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = grpc_client("svc")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn echoes_over_grpc_multi() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = grpc_server("svc")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut request = vec![0_u8; 4];
        stream.read_exact(&mut request).await.expect("read");
        stream.write_all(&request).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = grpc_multi_client("svc")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn grpc_preserves_half_close() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = grpc_server("svc")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.expect("read");
        assert_eq!(request, b"ping");
        stream.write_all(b"pong").await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = grpc_client("svc")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    assert_eq!(response, b"pong");
    task.await.expect("server task");
}

#[tokio::test]
async fn echoes_over_xhttp() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = xhttp_server("/xhttp")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = xhttp_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_counts_stream_one_requests() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = xhttp_server("/xhttp")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let connection = xhttp_client("/xhttp")
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    assert_eq!(connection.requests(), 0);
    let mut stream = connection.open_stream().await.expect("open");
    assert_eq!(connection.requests(), 1);
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    drop(stream);
    drop(connection);
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_counts_stream_up_requests() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_up_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let _stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
    });

    let connection = xhttp_up_client("/xhttp")
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    let _stream = connection.open_stream().await.expect("open");
    assert_eq!(connection.requests(), 2);
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_stream_up_echoes() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_up_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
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

    let mut stream = xhttp_up_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_packet_up_echoes() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_packet_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = xhttp_packet_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_auto_accepts_stream_one() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_auto_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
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

    let mut stream = xhttp_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_auto_accepts_stream_up() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_auto_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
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

    let mut stream = xhttp_up_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_auto_accepts_packet_up() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_auto_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = xhttp_packet_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_auto_client_uses_packet_up() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = xhttp_auto_server("/xhttp")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = xhttp_auto_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_preserves_half_close() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = xhttp_server("/xhttp")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.expect("read");
        assert_eq!(request, b"ping");
        stream.write_all(b"pong").await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = xhttp_client("/xhttp")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    assert_eq!(response, b"pong");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_client_sends_reference_request_headers() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.expect("handshake");
        let (request, mut respond) = timeout(Duration::from_secs(2), connection.accept())
            .await
            .expect("accept timeout")
            .expect("accept")
            .expect("request");
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/xhttp/");
        assert_eq!(
            request
                .headers()
                .get(header::CONTENT_TYPE)
                .expect("content type"),
            "application/grpc"
        );
        let referer = request
            .headers()
            .get(header::REFERER)
            .expect("referer")
            .to_str()
            .expect("referer text");
        let padding = referer
            .split("x_padding=")
            .nth(1)
            .expect("padding")
            .to_owned();
        assert!((xhttp::MIN_PADDING..=xhttp::MAX_PADDING).contains(&padding.len()));
        assert!(padding.bytes().all(|byte| byte == b'X'));

        let headers = xhttp::response_headers(&padding).expect("headers");
        let mut response = Response::builder().status(StatusCode::OK);
        for (name, value) in &headers {
            response = response.header(name.clone(), value.clone());
        }
        let response = response.body(()).expect("response");
        let mut send = respond.send_response(response, false).expect("send");
        let mut recv = request.into_body();
        let chunk = timeout(Duration::from_secs(2), recv.data())
            .await
            .expect("data timeout")
            .expect("data")
            .expect("bytes");
        send.send_data(chunk.clone(), false).expect("echo");
        recv.flow_control()
            .release_capacity(chunk.len())
            .expect("release");
        send.send_data(Bytes::new(), true).expect("end");
        drop(driver);
    });

    let mut stream = timeout(
        Duration::from_secs(2),
        xhttp_client("/xhttp").connect(Box::new(client_io)),
    )
    .await
    .expect("connect timeout")
    .expect("connect");
    timeout(Duration::from_secs(2), stream.write_all(b"ping"))
        .await
        .expect("write timeout")
        .expect("write");
    let mut buffer = [0_u8; 4];
    timeout(Duration::from_secs(2), stream.read_exact(&mut buffer))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn xhttp_server_rejects_missing_padding() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            xhttp_server("/xhttp")
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/xhttp/")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(())
        .expect("request");
    let (response, _send) = sender.send_request(request, true).expect("send");
    assert_eq!(
        response.await.expect("response").status(),
        StatusCode::BAD_REQUEST
    );
    connection_task.abort();
    task.await.expect("server task");
}

#[tokio::test]
async fn grpc_client_rejects_a_non_zero_status() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.expect("handshake");
        let (_request, mut respond) = connection.accept().await.expect("accept").expect("request");
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("response");
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("5"));
        send.send_trailers(trailers).expect("trailers");
        while let Some(result) = connection.accept().await {
            if result.is_err() {
                break;
            }
        }
    });

    let mut stream = grpc_client("svc")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let mut buffer = [0_u8; 1];
    let error = stream.read(&mut buffer).await.expect_err("status");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("status 5"));
    drop(stream);
    task.await.expect("server task");
}

#[tokio::test]
async fn grpc_client_rejects_a_wrong_content_type() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.expect("handshake");
        let (_request, mut respond) = connection.accept().await.expect("accept").expect("request");
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("response");
        send.send_data(Bytes::new(), true).expect("end");
        while let Some(result) = connection.accept().await {
            if result.is_err() {
                break;
            }
        }
    });

    let mut stream = grpc_client("svc")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let mut buffer = [0_u8; 1];
    let error = stream.read(&mut buffer).await.expect_err("content type");
    assert!(error.to_string().contains("content-type"));
    drop(stream);
    task.await.expect("server task");
}

#[tokio::test]
async fn grpc_server_sends_trailers() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = grpc_server("svc")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(b"pong").await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/svc/Tun")
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(header::TE, "trailers")
        .body(())
        .expect("request");
    let (response, mut send) = sender.send_request(request, false).expect("send");
    let response = response.await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    send.send_data(Bytes::from_static(b"\0\0\0\0\x06\x0a\x04ping"), false)
        .expect("data");
    let mut body = Vec::new();
    while body.len() < 11 {
        let chunk = recv.data().await.expect("chunk").expect("bytes");
        body.extend_from_slice(&chunk);
        recv.flow_control()
            .release_capacity(chunk.len())
            .expect("release");
    }
    assert_eq!(&body[..5], &[0, 0, 0, 0, 6]);
    assert_eq!(&body[5..], b"\x0a\x04pong");
    assert!(recv.data().await.is_none());
    let trailers = recv.trailers().await.expect("trailers").expect("status");
    assert_eq!(trailers.get("grpc-status").expect("status"), "0");
    task.await.expect("server task");
    connection_task.abort();
}

#[tokio::test]
async fn grpc_server_rejects_a_wrong_path() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/wrong/Tun")
        .header(header::CONTENT_TYPE, "application/grpc")
        .body(())
        .expect("request");
    let (response, _send) = sender.send_request(request, true).expect("send");
    assert_eq!(
        response.await.expect("response").status(),
        StatusCode::BAD_REQUEST
    );
    connection_task.abort();
    task.await.expect("server task");
}

#[tokio::test]
async fn grpc_server_rejects_a_missing_content_type() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            grpc_server("svc")
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/svc/Tun")
        .body(())
        .expect("request");
    let (response, _send) = sender.send_request(request, true).expect("send");
    assert_eq!(
        response.await.expect("response").status(),
        StatusCode::BAD_REQUEST
    );
    connection_task.abort();
    task.await.expect("server task");
}

#[tokio::test]
async fn carries_a_large_message() {
    let (client_io, server_io) = duplex(4 * 1024 * 1024);
    let task = tokio::spawn(async move {
        let mut stream = server("/")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = vec![0_u8; 200_000];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = client("/")
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let payload: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
    stream.write_all(&payload).await.expect("write");
    let mut buffer = vec![0_u8; payload.len()];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, payload);
    task.await.expect("server task");
}

#[tokio::test]
async fn multiplexes_streams_on_one_connection() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = server("/stream")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut tasks = Vec::new();
        for _ in 0..3 {
            let mut stream = connection
                .accept_stream()
                .await
                .expect("connection")
                .expect("stream");
            tasks.push(tokio::spawn(async move {
                let mut buffer = [0_u8; 4];
                stream.read_exact(&mut buffer).await.expect("read");
                stream.write_all(&buffer).await.expect("write");
                stream.shutdown().await.expect("shutdown");
            }));
        }
        for task in tasks {
            task.await.expect("echo");
        }
    });

    let connection = client("/stream")
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(connection.open_stream().await.expect("open stream"));
    }
    for (index, stream) in streams.iter_mut().enumerate() {
        let payload = [b'a' + index as u8; 4];
        stream.write_all(&payload).await.expect("write");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        assert_eq!(buffer, payload);
        stream.shutdown().await.expect("shutdown");
    }
    drop(connection);
    server_task.await.expect("server task");
}

#[tokio::test]
async fn closing_one_stream_keeps_the_connection() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = server("/")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut first = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("first stream");
        let mut second = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("second stream");
        // The first stream is reset by the client; the second still works.
        let _ = first.read(&mut [0_u8; 4]).await;
        let mut buffer = [0_u8; 4];
        second.read_exact(&mut buffer).await.expect("read second");
        second.write_all(&buffer).await.expect("write second");
        let mut eof = [0_u8; 1];
        let _ = second.read(&mut eof).await;
        let _ = second.shutdown().await;
    });

    let connection = client("/")
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    let first = connection.open_stream().await.expect("open first");
    let mut second = connection.open_stream().await.expect("open second");
    drop(first);
    second.write_all(b"pong").await.expect("write");
    let mut buffer = [0_u8; 4];
    second.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"pong");
    second.shutdown().await.expect("shutdown");
    drop(connection);
    server_task.await.expect("server task");
}

#[tokio::test]
async fn rejects_a_wrong_path() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            server("/expected")
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    assert!(client("/other").connect(Box::new(client_io)).await.is_err());
    task.await.expect("server task");
}

#[tokio::test]
async fn accepts_post_and_ignores_content_type() {
    use http::header::CONTENT_TYPE;

    let (client_io, server_io) = duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server("/")
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/")
        .header(CONTENT_TYPE, "text/plain")
        .body(())
        .expect("request");
    let (response, mut send) = sender.send_request(request, false).expect("send");
    let response = response.await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut recv = response.into_body();
    send.send_data(Bytes::from_static(b"ping"), false)
        .expect("data");
    let chunk = recv.data().await.expect("chunk").expect("bytes");
    assert_eq!(&chunk[..], b"ping");
    recv.flow_control()
        .release_capacity(chunk.len())
        .expect("release");
    connection_task.abort();
    server_task.await.expect("server task");
}

#[tokio::test]
async fn a_bad_path_does_not_close_the_connection() {
    let (client_io, server_io) = duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = server("/ok")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        assert!(matches!(
            connection.accept_stream().await,
            Some(Err(H2Error::Protocol))
        ));
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("valid stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let request = Request::builder()
        .method(Method::PUT)
        .uri("https://localhost/wrong")
        .body(())
        .expect("request");
    let (response, _send) = sender.send_request(request, true).expect("send");
    assert_eq!(
        response.await.expect("response").status(),
        StatusCode::BAD_REQUEST
    );

    let request = Request::builder()
        .method(Method::PUT)
        .uri("https://localhost/ok")
        .body(())
        .expect("request");
    let (response, mut send) = sender.send_request(request, false).expect("send");
    assert_eq!(response.await.expect("response").status(), StatusCode::OK);
    send.send_data(Bytes::from_static(b"ping"), false)
        .expect("data");
    server_task.await.expect("server task");
    connection_task.abort();
}

#[tokio::test]
async fn rejects_a_wrong_method() {
    let (client_io, server_io) = duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        assert!(server("/").accept(Box::new(server_io)).await.is_err());
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/")
        .body(())
        .expect("request");
    let (response, _send) = sender.send_request(request, false).expect("send");
    let response = response.await.expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    connection_task.abort();
    server_task.await.expect("server task");
}
#[tokio::test]
async fn activity_stream_tracks_transport_reads() {
    let (mut peer, stream) = duplex(64);
    let activity = ReadActivity::new();
    let mut stream = ActivityStream {
        inner: Box::new(stream),
        activity: Arc::clone(&activity),
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(activity.idle() >= Duration::from_millis(15));

    peer.write_all(b"x").await.expect("write");
    let mut buffer = [0_u8; 1];
    stream.read_exact(&mut buffer).await.expect("read");
    assert!(activity.idle() < Duration::from_millis(15));
}

#[tokio::test]
async fn keepalive_pings_an_idle_connection() {
    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = server("/")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        let mut eof = [0_u8; 1];
        let _ = stream.read(&mut eof).await;
        stream.shutdown().await.expect("shutdown");
    });

    let client = H2Client::new(H2ClientOptions {
        host: "localhost".into(),
        path: "/".into(),
        tls: false,
        mode: H2Mode::Tunnel,
        keep_alive: Some(Duration::from_millis(10)),
    });
    let connection = client
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!connection.is_closed());

    let mut stream = connection.open_stream().await.expect("open");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    stream.shutdown().await.expect("shutdown");
    task.await.expect("server task");
}

#[tokio::test]
async fn retirement_blocks_new_streams_and_keeps_active_streams_alive() {
    use crate::stream::ConnectionLifecycle;

    let (client_io, server_io) = duplex(1024 * 1024);
    let task = tokio::spawn(async move {
        let mut connection = server("/")
            .accept_connection(Box::new(server_io))
            .await
            .expect("accept connection");
        let mut stream = connection
            .accept_stream()
            .await
            .expect("connection")
            .expect("stream");
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let connection = client("/")
        .handshake(Box::new(client_io))
        .await
        .expect("handshake");
    let mut stream = connection.open_stream().await.expect("stream");
    connection.retire();
    assert!(matches!(
        connection.open_stream().await,
        Err(H2Error::Closed)
    ));
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    drop(stream);
    connection.close();
    tasksettled(task).await;
}

async fn tasksettled(task: tokio::task::JoinHandle<()>) {
    timeout(Duration::from_secs(2), task)
        .await
        .expect("server task timeout")
        .expect("server task");
}
