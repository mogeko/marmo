//! Loopback servers, readiness polling, and curl execution.

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::process::Command;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout_at;

#[cfg(feature = "quic")]
use marmo_transport::quic::{QuicClientEndpoint, QuicClientOptions, QuicProfile};

use super::reference::binary;
use super::task::TestTask;

/// Allocates an ephemeral loopback port and releases it for the reference.
pub fn free_port() -> u16 {
    let listener = StdTcpListener::bind(("127.0.0.1", 0)).expect("free port");
    listener.local_addr().expect("free port address").port()
}

/// Waits until a TCP reference accepts connections.
pub async fn wait_for_tcp(address: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(address).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("reference did not listen on {address}");
}

/// Waits until a QUIC reference completes a loopback handshake.
#[cfg(feature = "quic")]
pub async fn wait_for_quic(address: SocketAddr, alpn: &[String]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_error = None;
    while tokio::time::Instant::now() < deadline {
        let endpoint = QuicClientEndpoint::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            QuicClientOptions {
                server_name: "localhost",
                alpn,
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
        .expect("ready endpoint");
        match timeout_at(deadline, endpoint.connect(address)).await {
            Ok(Ok(connection)) => {
                connection.close(0, b"ready");
                endpoint.close();
                return;
            }
            Ok(Err(error)) => last_error = Some(error.to_string()),
            Err(_) => last_error = Some("handshake timeout".into()),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("reference did not answer QUIC on {address}: {last_error:?}");
}

/// A loopback TCP echo server.
pub async fn tcp_echo() -> (SocketAddr, TestTask) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = TestTask::spawn("tcp_echo", async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    (address, task)
}

/// A loopback UDP echo server.
pub async fn udp_echo() -> (SocketAddr, TestTask) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = socket.local_addr().expect("addr");
    let task = TestTask::spawn("udp_echo", async move {
        let mut buffer = vec![0_u8; 65_535];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..length], peer).await;
        }
    });
    (address, task)
}

/// A loopback HTTP server that returns one fixed body.
pub async fn http_server(body: &'static str) -> (SocketAddr, TestTask) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = TestTask::spawn("http_server", async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0_u8; 1024];
                    let Ok(read) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, task)
}

/// Runs curl with the supplied arguments and returns its stdout.
pub async fn curl(args: Vec<String>) -> String {
    let program = binary("curl", "MARMO_CURL_BIN");
    tokio::task::spawn_blocking(move || {
        let output = Command::new(program)
            .args(args)
            .env("NO_PROXY", "")
            .output()
            .expect("run curl");
        assert!(
            output.status.success(),
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("curl stdout")
    })
    .await
    .expect("curl task")
}
