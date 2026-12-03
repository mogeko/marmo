#![allow(dead_code)]

//! Shared helpers for the ignored reference-interop harnesses.
//!
//! The reference binaries are never committed. Each test is ignored by
//! default and names the binary it needs; set the matching `MARMO_*_BIN`
//! variable to override the program name.

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use marmo::{Config, Instance, InstanceHandle, ServeError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Repository TLS fixture used by the local references.
pub const SERVER_CERT_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmo-transport/tests/fixtures/tls/server.pem"
);
pub const SERVER_KEY_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmo-transport/tests/fixtures/tls/server.key"
);
pub const SERVER_CERT_PEM: &str =
    include_str!("../../../marmo-transport/tests/fixtures/tls/server.pem");
pub const SERVER_KEY_PEM: &str =
    include_str!("../../../marmo-transport/tests/fixtures/tls/server.key");

static CONFIG_ID: AtomicU64 = AtomicU64::new(0);

/// Resolves the reference binary, allowing a local override.
pub fn binary(default: &str, variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

/// Allocates an ephemeral loopback port and releases it for the reference.
pub fn free_port() -> u16 {
    let listener = StdTcpListener::bind(("127.0.0.1", 0)).expect("free port");
    listener.local_addr().expect("free port address").port()
}

/// A reference process and its generated configuration file.
pub struct ReferenceProcess {
    name: &'static str,
    child: Child,
    config: PathBuf,
}

impl ReferenceProcess {
    /// Writes `config` to a temporary file and starts `program args <config>`.
    pub fn spawn(
        name: &'static str, program: &str, args: &[&str], config: &str, extension: &str,
    ) -> Self {
        let id = CONFIG_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "marmo-interop-{name}-{}-{id}.{extension}",
            std::process::id()
        ));
        std::fs::write(&path, config).expect("write reference config");
        let inherit = std::env::var_os("MARMO_INTEROP_LOG").is_some();
        let mut command = Command::new(program);
        command.args(args).arg(&path);
        if inherit {
            command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        } else {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let child = command.spawn().unwrap_or_else(|error| {
            panic!("spawn {name} ({program}): {error}; install it or set its MARMO_*_BIN variable")
        });
        Self {
            name,
            child,
            config: path,
        }
    }
}

impl Drop for ReferenceProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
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

/// Starts a marmo instance over `json` and returns its first bound address.
pub async fn start_marmo(
    json: &str,
) -> (
    SocketAddr,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    let config = Config::from_json(json).expect("config");
    let instance = Instance::builder(config).build().expect("build");
    let bound = instance.bind().await.expect("bind");
    let address = bound.local_addrs().next().expect("inbound").addr;
    let handle = bound.handle();
    let task = tokio::spawn(bound.serve());
    (address, handle, task)
}

/// Stops a marmo instance and drains its serve task.
pub async fn stop_marmo(handle: InstanceHandle, task: JoinHandle<Result<(), ServeError>>) {
    handle.shutdown();
    timeout(Duration::from_secs(10), task)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
}

/// A loopback TCP echo server.
pub async fn tcp_echo() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    (address, task)
}

/// A loopback HTTP server that returns one fixed body.
pub async fn http_server(body: &'static str) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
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

/// A loopback UDP echo server.
pub async fn udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = socket.local_addr().expect("addr");
    let task = tokio::spawn(async move {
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

/// Opens a SOCKS5 CONNECT tunnel and returns the relayed stream.
pub async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.expect("socks connect");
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

/// Opens a SOCKS5 UDP association and returns its relay address.
pub async fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("socks connect");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    control.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate");
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0, "SOCKS5 UDP ASSOCIATE failed");
    let relay = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            reply[4], reply[5], reply[6], reply[7],
        )),
        u16::from_be_bytes([reply[8], reply[9]]),
    );
    (control, relay)
}

/// Encodes one SOCKS5 UDP request.
pub fn socks5_udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// Round-trips one payload through a SOCKS5 UDP association.
pub async fn socks5_udp_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (_control, relay) = socks5_udp_associate(proxy).await;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.expect("udp bind");
    socket
        .send_to(&socks5_udp_packet(target, payload), relay)
        .await
        .expect("udp send");
    let mut buffer = vec![0_u8; 65_535 + 262];
    let (length, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("udp reply timeout")
        .expect("udp reply");
    let head = 4 + 4 + 2;
    assert!(length >= head, "short SOCKS5 UDP reply");
    buffer[head..length].to_vec()
}

/// Renders a JSON string literal for embedding a PEM document.
pub fn json_string(value: &str) -> String {
    use std::fmt::Write as _;

    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if control < ' ' => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(control));
            }
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}
