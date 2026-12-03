//! HTTP/1.1 inbound tests over loopback.

mod support;

use support::*;

use std::time::Duration;

use marmo_proto::http::HEAD_MAX;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const DIRECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
  "inbounds": [
    { "tag": "http", "protocol": "http", "listen": "127.0.0.1:0" }
  ],
  "outbounds": [ { "tag": "proxy", "protocol": "direct" } ],
  "route": { "final": "direct" }
}"#;

const REJECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2 },
  "inbounds": [
    { "tag": "http", "protocol": "http", "listen": "127.0.0.1:0" }
  ],
  "route": { "final": "reject" }
}"#;

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::with_capacity(256);
    loop {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.expect("head byte");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
        assert!(head.len() < 8192, "head did not terminate");
    }
}

#[tokio::test]
async fn connect_tunnels_and_forwards_body_prefix() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\nhello",
        echo.port(),
        echo.port()
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("connect head");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("echo");
    assert_eq!(&buffer, b"hello");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn forward_rewrites_absolute_form_and_strips_hop_headers() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let upstream = listener.local_addr().expect("addr");
    let server = TestTask::spawn("http server", async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let head = read_head(&mut stream).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("GET /path?q=1 HTTP/1.1\r\n"),
            "unexpected request line: {text}"
        );
        assert!(
            text.contains(&format!("Host: 127.0.0.1:{}", upstream.port())),
            "missing rewritten Host: {text}"
        );
        assert!(
            text.contains("Connection: close"),
            "missing Connection: close: {text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("proxy-connection"),
            "proxy-connection was forwarded: {text}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("response");
        let _ = stream.shutdown().await;
    });

    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{}/path?q=1 HTTP/1.1\r\nHost: ignored\r\nProxy-Connection: keep-alive\r\n\r\n",
        upstream.port()
    );
    client.write_all(request.as_bytes()).await.expect("request");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    let mut body = [0_u8; 2];
    client.read_exact(&mut body).await.expect("body");
    assert_eq!(&body, b"ok");

    instance.stop().await;
    server.shutdown().await;
}

#[tokio::test]
async fn forward_preserves_body_prefix_and_framing_headers() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let upstream = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let head = read_head(&mut stream).await;
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(
            text.starts_with("post /form http/1.1\r\n"),
            "unexpected request line: {text}"
        );
        assert!(
            text.contains("content-length: 5"),
            "framing header dropped: {text}"
        );
        assert!(
            !text.contains("x-drop-me"),
            "connection-nominated header forwarded: {text}"
        );
        let mut body = [0_u8; 5];
        stream.read_exact(&mut body).await.expect("body prefix");
        assert_eq!(&body, b"hello");
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .expect("response");
        let _ = stream.shutdown().await;
    });

    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "POST http://127.0.0.1:{}/form HTTP/1.1\r\nHost: ignored\r\n\
         Connection: close, X-Drop-Me\r\nX-Drop-Me: secret\r\nContent-Length: 5\r\n\r\nhello",
        upstream.port()
    );
    client.write_all(request.as_bytes()).await.expect("request");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 204"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );

    instance.stop().await;
    server.await.expect("server");
}

#[tokio::test]
async fn pipelined_request_is_relayed_as_body_bytes() {
    let first = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let first_upstream = first.local_addr().expect("addr");
    let second = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let second_upstream = second.local_addr().expect("addr");

    let pipelined = format!(
        "GET http://127.0.0.1:{}/second HTTP/1.1\r\nHost: other\r\n\r\n",
        second_upstream.port()
    );
    let expected = pipelined.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = first.accept().await.expect("accept");
        let head = read_head(&mut stream).await;
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(
            text.starts_with("post /first http/1.1\r\n"),
            "unexpected request line: {text}"
        );
        let mut body = vec![0_u8; expected.len()];
        stream.read_exact(&mut body).await.expect("body prefix");
        assert_eq!(String::from_utf8_lossy(&body), expected);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("response");
        let _ = stream.shutdown().await;
    });

    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let request = format!(
        "POST http://127.0.0.1:{}/first HTTP/1.1\r\nHost: ignored\r\n\
         Content-Length: {}\r\n\r\n{}",
        first_upstream.port(),
        pipelined.len(),
        pipelined
    );
    client.write_all(request.as_bytes()).await.expect("request");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    assert!(
        timeout(Duration::from_millis(200), second.accept())
            .await
            .is_err(),
        "pipelined request was routed as a second request"
    );

    instance.stop().await;
    server.await.expect("server");
}

#[tokio::test]
async fn oversized_head_returns_431() {
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let head_start = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n";
    client.write_all(head_start).await.expect("head start");
    // End exactly at HEAD_MAX. Sending more leaves unread bytes that make
    // Windows reset the connection and discard the 431 response.
    let filler = vec![b'a'; HEAD_MAX - head_start.len()];
    // The head never terminates; the inbound must bound the read and answer.
    client.write_all(&filler).await.expect("head filler");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 431"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    instance.stop().await;
}

#[tokio::test]
async fn reject_returns_forbidden() {
    let instance = MarmoInstance::start(REJECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    client
        .write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n")
        .await
        .expect("request");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 403"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    instance.stop().await;
}

#[tokio::test]
async fn origin_form_forward_is_not_implemented() {
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("request");

    let head = read_head(&mut client).await;
    assert!(
        head.starts_with(b"HTTP/1.1 501"),
        "unexpected head: {}",
        String::from_utf8_lossy(&head)
    );
    instance.stop().await;
}

#[tokio::test]
async fn http_connect_outbound_tunnels() {
    let (echo, echo_task) = tcp_echo().await;

    let proxy_listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let proxy_address = proxy_listener.local_addr().expect("addr");
    let proxy = TestTask::spawn("http proxy", async move {
        let (mut client, _) = proxy_listener.accept().await.expect("accept");
        let head = read_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with(&format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n", echo.port())),
            "unexpected CONNECT: {text}"
        );
        let mut upstream = TcpStream::connect(echo).await.expect("upstream");
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("response");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let json = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "proxy", "protocol": "http", "server": "127.0.0.1:{}" }}
          ],
          "route": {{ "final": "proxy" }}
        }}"#,
        proxy_address.port()
    );
    let instance = MarmoInstance::start(&json).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"hello").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"hello");

    instance.stop().await;
    echo_task.shutdown().await;
    proxy.shutdown().await;
}
