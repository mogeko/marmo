use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use super::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};

fn client(path: &str, protocols: &[&str], compression: bool) -> WsClient {
    WsClient::new(WsClientOptions {
        host: "localhost".into(),
        path: path.into(),
        subprotocols: protocols.iter().map(|value| value.to_string()).collect(),
        compression,
    })
}

fn server(path: &str, protocols: &[&str], compression: bool) -> WsServer {
    WsServer::new(WsServerOptions {
        path: path.into(),
        subprotocols: protocols.iter().map(|value| value.to_string()).collect(),
        compression,
        origins: Vec::new(),
    })
}

#[test]
fn validates_origin_allowlist() {
    assert!(validate_origins(&["https://app.example".into()]).is_ok());
    assert!(validate_origins(&["https://app.example/".into()]).is_err());
    assert!(validate_origins(&["app.example".into()]).is_err());
    assert!(validate_origins(&[]).is_err());
}

#[tokio::test]
async fn backpressure_does_not_duplicate_stream_bytes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::sync::Notify;

    /// Reports the first write the transport refuses after it is armed,
    /// which is exactly the moment backpressure is active.
    struct SignalOnPending<S> {
        inner: S,
        armed: Arc<AtomicBool>,
        blocked: Arc<Notify>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for SignalOnPending<S> {
        fn poll_read(
            self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for SignalOnPending<S> {
        fn poll_write(
            self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let me = self.get_mut();
            let poll = Pin::new(&mut me.inner).poll_write(cx, buf);
            if poll.is_pending() && me.armed.load(Ordering::Acquire) {
                me.blocked.notify_one();
            }
            poll
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    let (client_io, server_io) = duplex(1024);
    let armed = Arc::new(AtomicBool::new(false));
    let blocked = Arc::new(Notify::new());
    let client_io = SignalOnPending {
        inner: client_io,
        armed: Arc::clone(&armed),
        blocked: Arc::clone(&blocked),
    };
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = server("/ws", &[], false)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut stream = connection.stream;
        go_rx.await.expect("go");
        let mut total = 0_usize;
        let mut buffer = [0_u8; 4096];
        loop {
            let read = stream.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            total += read;
        }
        total
    });

    let connection = client("/ws", &[], false)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let mut stream = connection.stream;
    // Ignore any handshake-time refusal; only payload writes count.
    armed.store(true, Ordering::Release);
    let payload = vec![0x5a_u8; 256 * 1024];
    let expected = payload.len();
    let writer = tokio::spawn(async move {
        stream.write_all(&payload).await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });
    // Wait until the writer has actually been refused by the small duplex
    // pipe, then let the server drain it. This is the retry path that used
    // to re-encode the pending frame.
    tokio::time::timeout(Duration::from_secs(5), blocked.notified())
        .await
        .expect("writer never reached backpressure");
    go_tx.send(()).expect("signal");
    tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("writer timeout")
        .expect("writer");
    let total = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server timeout")
        .expect("server");
    assert_eq!(total, expected, "backpressure duplicated stream bytes");
}

#[tokio::test]
async fn tcp_eof_without_a_close_frame_is_a_clean_eof() {
    let (client_io, server_io) = duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let connection = server("/ws", &[], false)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut stream = connection.stream;
        let mut buffer = [0_u8; 1];
        stream.read(&mut buffer).await.expect("read")
    });

    let connection = client("/ws", &[], false)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    drop(connection);
    let read = tokio::time::timeout(std::time::Duration::from_secs(1), server_task)
        .await
        .expect("server timeout")
        .expect("server");
    assert_eq!(read, 0);
}

#[tokio::test]
async fn echoes_over_websocket() {
    let (client_io, server_io) = duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let connection = server("/ws", &["marmo", "other"], false)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        assert_eq!(connection.subprotocol.as_deref(), Some("marmo"));
        assert!(!connection.compression);
        let mut stream = connection.stream;
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
    });

    let connection = client("/ws", &["other", "marmo"], false)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    assert_eq!(connection.subprotocol.as_deref(), Some("marmo"));
    let mut stream = connection.stream;
    stream.write_all(b"ping").await.expect("write");
    let mut buffer = [0_u8; 4];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ping");
    task.await.expect("server task");
}

#[tokio::test]
async fn negotiates_compression() {
    let (client_io, server_io) = duplex(2 * 1024 * 1024);
    let task = tokio::spawn(async move {
        let connection = server("/", &[], true)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        assert!(connection.compression);
        let mut stream = connection.stream;
        let mut buffer = vec![0_u8; 100_000];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
    });

    let connection = client("/", &[], true)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    assert!(connection.compression);
    let mut stream = connection.stream;
    let payload = vec![b'a'; 100_000];
    stream.write_all(&payload).await.expect("write");
    let mut buffer = vec![0_u8; payload.len()];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, payload);
    task.await.expect("server task");
}

#[tokio::test]
async fn works_without_subprotocols() {
    let (client_io, server_io) = duplex(16 * 1024);
    let task = tokio::spawn(async move {
        let connection = server("/", &[], false)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        assert!(connection.subprotocol.is_none());
        let mut stream = connection.stream;
        let mut buffer = [0_u8; 3];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
    });

    let connection = client("/", &[], false)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let mut stream = connection.stream;
    stream.write_all(b"abc").await.expect("write");
    let mut buffer = [0_u8; 3];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"abc");
    task.await.expect("server task");
}

#[tokio::test]
async fn rejects_a_wrong_path() {
    let (client_io, server_io) = duplex(16 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            server("/expected", &[], false)
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    assert!(
        client("/other", &[], false)
            .connect(Box::new(client_io))
            .await
            .is_err()
    );
    task.await.expect("server task");
}

#[tokio::test]
async fn rejects_a_missing_subprotocol() {
    let (client_io, server_io) = duplex(16 * 1024);
    let task = tokio::spawn(async move {
        assert!(
            server("/", &["marmo"], false)
                .accept(Box::new(server_io))
                .await
                .is_err()
        );
    });
    assert!(
        client("/", &[], false)
            .connect(Box::new(client_io))
            .await
            .is_err()
    );
    task.await.expect("server task");
}

#[tokio::test]
async fn carries_a_large_message() {
    let (client_io, server_io) = duplex(2 * 1024 * 1024);
    let task = tokio::spawn(async move {
        let connection = server("/", &[], false)
            .accept(Box::new(server_io))
            .await
            .expect("accept");
        let mut stream = connection.stream;
        let mut buffer = vec![0_u8; 200_000];
        stream.read_exact(&mut buffer).await.expect("read");
        stream.write_all(&buffer).await.expect("write");
    });

    let connection = client("/", &[], false)
        .connect(Box::new(client_io))
        .await
        .expect("connect");
    let mut stream = connection.stream;
    let payload: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
    stream.write_all(&payload).await.expect("write");
    let mut buffer = vec![0_u8; payload.len()];
    stream.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, payload);
    task.await.expect("server task");
}
