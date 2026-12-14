use super::pem::{parse_certificates, parse_private_key};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use super::*;

const SERVER_CERT: &str = include_str!("../../tests/fixtures/tls/server.pem");
const SERVER_KEY: &str = include_str!("../../tests/fixtures/tls/server.key");
const CLIENT_CERT: &str = include_str!("../../tests/fixtures/tls/client.pem");
const CLIENT_KEY: &str = include_str!("../../tests/fixtures/tls/client.key");
const CA: &str = include_str!("../../tests/fixtures/tls/ca.pem");

fn server_with(alpn: &[String], auth: ClientAuth, ca: Option<&str>) -> TlsServer {
    TlsServer::new(&TlsServerOptions {
        certificate: SERVER_CERT,
        private_key: SERVER_KEY,
        alpn,
        client_ca: ca,
        client_auth: auth,
        handshake_timeout: None,
    })
    .expect("server")
}

fn insecure_client<'a>(alpn: &'a [String], required: Option<&'a str>) -> TlsClient {
    TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn,
        required_alpn: required,
        insecure: true,
        client_certificate: None,
        client_private_key: None,
        handshake_timeout: None,
    })
    .expect("client")
}

async fn serve(server: TlsServer) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut accepted) = server.accept(Box::new(stream)).await else {
            return;
        };
        let mut buffer = [0_u8; 1024];
        loop {
            match accepted.stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(length) => {
                    if accepted.stream.write_all(&buffer[..length]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (address, task)
}

async fn echo(address: std::net::SocketAddr, client: &TlsClient) -> Vec<u8> {
    let stream = TcpStream::connect(address).await.expect("connect");
    let mut stream = client.connect(Box::new(stream)).await.expect("handshake");
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    buffer.to_vec()
}

#[tokio::test]
async fn echoes_over_tls() {
    let (address, task) = serve(server_with(&[], ClientAuth::None, None)).await;
    assert_eq!(echo(address, &insecure_client(&[], None)).await, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn negotiates_alpn() {
    let alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let (address, task) = serve(server_with(&alpn, ClientAuth::None, None)).await;
    let offered = vec!["http/1.1".to_owned()];
    assert_eq!(
        echo(address, &insecure_client(&offered, Some("http/1.1"))).await,
        b"ping"
    );
    task.await.expect("server task");
}

#[tokio::test]
async fn rejects_unoffered_required_alpn() {
    let alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
    let (address, task) = serve(server_with(&alpn, ClientAuth::None, None)).await;
    let offered = vec!["http/1.1".to_owned()];
    let client = insecure_client(&offered, Some("h2"));
    let stream = TcpStream::connect(address).await.expect("connect");
    let result = client.connect(Box::new(stream)).await;
    assert!(matches!(result, Err(TlsError::Alpn(_))));
    task.abort();
}

#[tokio::test]
async fn requires_a_client_certificate() {
    let server = server_with(&[], ClientAuth::Required, Some(CA));
    let (address, task) = serve(server).await;
    let client = insecure_client(&[], None);
    let stream = TcpStream::connect(address).await.expect("connect");
    // TLS 1.3 lets the client finish before the server checks the
    // certificate, so the rejection can surface at the first read.
    if let Ok(mut stream) = client.connect(Box::new(stream)).await {
        let _ = stream.write_all(b"ping").await;
        let mut buffer = [0_u8; 1];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buffer)).await;
        assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))));
    }
    task.abort();
}

#[tokio::test]
async fn accepts_a_client_certificate() {
    let server = server_with(&[], ClientAuth::Required, Some(CA));
    let (address, task) = serve(server).await;
    let client = TlsClient::new(&TlsClientOptions {
        server_name: "localhost",
        alpn: &[],
        required_alpn: None,
        insecure: true,
        client_certificate: Some(CLIENT_CERT),
        client_private_key: Some(CLIENT_KEY),
        handshake_timeout: None,
    })
    .expect("client");
    assert_eq!(echo(address, &client).await, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn verifies_the_server_against_configured_roots() {
    let (address, task) = serve(server_with(&[], ClientAuth::None, None)).await;
    let mut roots = RootCertStore::empty();
    for certificate in parse_certificates(CA).expect("ca") {
        roots.add(certificate).expect("add");
    }
    let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = TlsClient {
        connector: TlsConnector::from(Arc::new(config)),
        server_name: ServerName::try_from("localhost".to_owned()).expect("name"),
        required_alpn: None,
        handshake_timeout: None,
        timeout_observer: None,
    };
    assert_eq!(echo(address, &client).await, b"ping");
    task.await.expect("server task");
}

#[test]
fn debug_redacts_private_key_material() {
    let client = TlsClientOptions {
        client_private_key: Some("SECRET-KEY"),
        client_certificate: Some("SECRET-CERT"),
        ..TlsClientOptions::default()
    };
    let text = format!("{client:?}");
    assert!(!text.contains("SECRET-KEY"));
    assert!(!text.contains("SECRET-CERT"));

    let server = TlsServerOptions {
        certificate: "SECRET-CERT",
        private_key: "SECRET-KEY",
        alpn: &[],
        client_ca: Some("SECRET-CA"),
        client_auth: ClientAuth::None,
        handshake_timeout: None,
    };
    let text = format!("{server:?}");
    assert!(!text.contains("SECRET-KEY"));
    assert!(!text.contains("SECRET-CERT"));
    assert!(!text.contains("SECRET-CA"));
}

#[tokio::test]
async fn reports_a_local_handshake_timeout() {
    use std::sync::atomic::AtomicU32;

    let observed = Arc::new(AtomicU32::new(0));
    let observer = Arc::clone(&observed);
    let server = TlsServer::new(&TlsServerOptions {
        certificate: SERVER_CERT,
        private_key: SERVER_KEY,
        alpn: &[],
        client_ca: None,
        client_auth: ClientAuth::None,
        handshake_timeout: Some(Duration::from_millis(5)),
    })
    .expect("server")
    .with_timeout_observer(Arc::new(move || {
        observer.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }));
    let (client, server_io) = tokio::io::duplex(64);
    let result = server.accept(Box::new(server_io)).await;
    assert!(matches!(result, Err(TlsError::Timeout)));
    assert_eq!(observed.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(client);
}

#[test]
fn parses_pem_with_crlf_line_endings() {
    let certificate = SERVER_CERT.replace('\n', "\r\n");
    let key = SERVER_KEY.replace('\n', "\r\n");
    assert!(
        !parse_certificates(&certificate)
            .expect("certificates")
            .is_empty()
    );
    assert!(parse_private_key(&key).is_ok());
}

#[test]
fn rejects_invalid_credentials() {
    assert!(matches!(
        TlsServer::new(&TlsServerOptions {
            certificate: "",
            private_key: SERVER_KEY,
            alpn: &[],
            client_ca: None,
            client_auth: ClientAuth::None,
            handshake_timeout: None,
        }),
        Err(TlsError::Certificate)
    ));
    assert!(matches!(
        TlsServer::new(&TlsServerOptions {
            certificate: SERVER_CERT,
            private_key: "not a key",
            alpn: &[],
            client_ca: None,
            client_auth: ClientAuth::None,
            handshake_timeout: None,
        }),
        Err(TlsError::Config(_))
    ));
    assert!(matches!(
        TlsServer::new(&TlsServerOptions {
            certificate: SERVER_CERT,
            private_key: SERVER_KEY,
            alpn: &[],
            client_ca: None,
            client_auth: ClientAuth::Required,
            handshake_timeout: None,
        }),
        Err(TlsError::ClientCaRequired)
    ));
}
