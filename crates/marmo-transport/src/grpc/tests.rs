use std::io;

use http::{HeaderMap, HeaderValue};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::framing::push_varint;
use super::options::{HEADER_LEN, HUNK_TAG};
use super::*;

fn frame(payload: &[u8]) -> Vec<u8> {
    frame_entries(&[payload])
}

fn frame_entries(payloads: &[&[u8]]) -> Vec<u8> {
    let mut message = Vec::new();
    for payload in payloads {
        message.push(HUNK_TAG);
        push_varint(&mut message, payload.len());
        message.extend_from_slice(payload);
    }
    let mut frame = Vec::with_capacity(HEADER_LEN + message.len());
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    frame
}

#[tokio::test]
async fn writes_one_grpc_message() {
    let (client, mut server) = duplex(1024);
    let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Gun);
    stream.write_all(b"hello").await.expect("write");
    stream.shutdown().await.expect("shutdown");

    let mut header = [0_u8; 5];
    server.read_exact(&mut header).await.expect("header");
    assert_eq!(header, [0, 0, 0, 0, 7]);
    let mut message = [0_u8; 7];
    server.read_exact(&mut message).await.expect("message");
    assert_eq!(message, [HUNK_TAG, 5, b'h', b'e', b'l', b'l', b'o']);
}

#[tokio::test]
async fn reads_coalesced_messages() {
    let (mut client, server) = duplex(1024);
    let mut input = frame(b"one");
    input.extend_from_slice(&frame(b"two"));
    client.write_all(&input).await.expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 6];
    stream.read_exact(&mut payload).await.expect("read");
    assert_eq!(&payload, b"onetwo");
}

#[tokio::test]
async fn reads_multi_hunk_entries() {
    let (mut client, server) = duplex(1024);
    let mut input = frame_entries(&[b"one", b"two"]);
    input.extend_from_slice(&frame_entries(&[b"three"]));
    client.write_all(&input).await.expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
    let mut payload = [0_u8; 11];
    stream.read_exact(&mut payload).await.expect("read");
    assert_eq!(&payload, b"onetwothree");
    assert_eq!(stream.mode(), HunkMode::Multi);
}

#[tokio::test]
async fn skips_empty_multi_entries() {
    let (mut client, server) = duplex(1024);
    let mut input = frame_entries(&[b"", b"one", b""]);
    input.extend_from_slice(&frame_entries(&[]));
    input.extend_from_slice(&frame(b"two"));
    client.write_all(&input).await.expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
    let mut payload = [0_u8; 6];
    stream.read_exact(&mut payload).await.expect("read");
    assert_eq!(&payload, b"onetwo");
}

#[tokio::test]
async fn rejects_too_many_multi_entries() {
    let (mut client, server) = duplex(64 * 1024);
    let entries = vec![&b""[..]; MAX_HUNKS_PER_MESSAGE + 1];
    client
        .write_all(&frame_entries(&entries))
        .await
        .expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
    let mut payload = [0_u8; 1];
    let error = stream.read(&mut payload).await.expect_err("too many");
    let inner = error.into_inner().expect("typed error");
    assert!(matches!(
        inner.downcast_ref::<GrpcError>(),
        Some(GrpcError::TooManyHunks(_, _))
    ));
}

#[tokio::test]
async fn gun_rejects_multiple_entries() {
    let (mut client, server) = duplex(1024);
    client
        .write_all(&frame_entries(&[b"one", b"two"]))
        .await
        .expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = Vec::new();
    let error = stream
        .read_to_end(&mut payload)
        .await
        .expect_err("trailing");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn writes_multi_hunk_as_one_entry() {
    let (client, mut server) = duplex(1024);
    let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Multi);
    stream.write_all(b"hello").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut header = [0_u8; 5];
    server.read_exact(&mut header).await.expect("header");
    assert_eq!(header, [0, 0, 0, 0, 7]);
    let mut message = [0_u8; 7];
    server.read_exact(&mut message).await.expect("message");
    assert_eq!(message, [HUNK_TAG, 5, b'h', b'e', b'l', b'l', b'o']);
}

#[tokio::test]
async fn reads_split_headers_and_payloads() {
    let (mut client, server) = duplex(1024);
    let input = frame(b"split");
    let task = tokio::spawn(async move {
        for byte in input {
            client.write_all(&[byte]).await.expect("write");
            tokio::task::yield_now().await;
        }
    });
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Client, HunkMode::Gun);
    let mut payload = [0_u8; 5];
    stream.read_exact(&mut payload).await.expect("read");
    assert_eq!(&payload, b"split");
    task.await.expect("writer");
}

#[tokio::test]
async fn skips_zero_length_messages() {
    let (mut client, server) = duplex(1024);
    let mut input = frame(b"");
    input.extend_from_slice(&frame(b"next"));
    client.write_all(&input).await.expect("write");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 4];
    stream.read_exact(&mut payload).await.expect("read");
    assert_eq!(&payload, b"next");
}

#[tokio::test]
async fn rejects_an_oversized_message() {
    let (mut client, server) = duplex(1024);
    let length = (MAX_MESSAGE_SIZE + 1) as u32;
    let bytes = length.to_be_bytes();
    client
        .write_all(&[0, bytes[0], bytes[1], bytes[2], bytes[3]])
        .await
        .expect("header");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 1];
    let error = stream.read(&mut payload).await.expect_err("oversized");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn rejects_a_compressed_message() {
    let (mut client, server) = duplex(1024);
    client.write_all(&[1, 0, 0, 0, 0]).await.expect("header");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 1];
    let error = stream.read(&mut payload).await.expect_err("compressed");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn rejects_a_truncated_message() {
    let (mut client, server) = duplex(1024);
    client
        .write_all(&[0, 0, 0, 0, 5, HUNK_TAG, 3, b'h', b'i'])
        .await
        .expect("partial");
    drop(client);
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 4];
    let error = stream
        .read_exact(&mut payload)
        .await
        .expect_err("truncated");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn rejects_an_unknown_hunk_field() {
    let (mut client, server) = duplex(1024);
    client
        .write_all(&[0, 0, 0, 0, 2, 0x08, 0x00])
        .await
        .expect("field");
    let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
    let mut payload = [0_u8; 1];
    let error = stream.read(&mut payload).await.expect_err("field");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

proptest! {
    #[test]
    fn round_trips_arbitrary_payloads(
        payload in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=64 * 1024)
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (client, server) = duplex(64 * 1024);
            let expected = payload.clone();
            let task = tokio::spawn(async move {
                let mut stream = GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Gun);
                stream.write_all(&payload).await.expect("write");
                stream.shutdown().await.expect("shutdown");
            });
            let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
            let mut output = Vec::new();
            stream.read_to_end(&mut output).await.expect("read");
            assert_eq!(output, expected);
            task.await.expect("writer");
        });
    }

    #[test]
    fn round_trips_arbitrary_payloads_in_multi_mode(
        payload in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=64 * 1024)
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (client, server) = duplex(64 * 1024);
            let expected = payload.clone();
            let task = tokio::spawn(async move {
                let mut stream =
                    GrpcStream::new(Box::new(client), GrpcRole::Client, HunkMode::Multi);
                stream.write_all(&payload).await.expect("write");
                stream.shutdown().await.expect("shutdown");
            });
            let mut stream =
                GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Multi);
            let mut output = Vec::new();
            stream.read_to_end(&mut output).await.expect("read");
            assert_eq!(output, expected);
            task.await.expect("writer");
        });
    }

    #[test]
    fn arbitrary_input_does_not_panic(
        data in proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..=8192)
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (mut client, server) = duplex(8192 + 16);
            client.write_all(&data).await.expect("write");
            drop(client);
            let mut stream = GrpcStream::new(Box::new(server), GrpcRole::Server, HunkMode::Gun);
            let mut output = Vec::new();
            let _ = stream.read_to_end(&mut output).await;
        });
    }
}

#[test]
fn validates_service_names() {
    assert!(GrpcOptions::new("").is_ok());
    assert!(GrpcOptions::new("mygrpc").is_ok());
    assert!(GrpcOptions::new("a/b").is_ok());
    assert!(GrpcOptions::new("/a").is_err());
    assert!(GrpcOptions::new("a/").is_err());
    assert!(GrpcOptions::new("a//b").is_err());
    assert!(GrpcOptions::new("..").is_err());
    assert!(GrpcOptions::new("a b").is_err());
    assert!(GrpcOptions::new("a%20b").is_err());
    assert!(GrpcOptions::new("a".repeat(65)).is_err());
}

#[test]
fn selects_method_paths() {
    let gun = GrpcOptions::new("svc").expect("gun");
    assert_eq!(gun.mode(), HunkMode::Gun);
    assert_eq!(gun.method_path(), "/svc/Tun");

    let multi = GrpcOptions::new("svc").expect("multi").with_multi(true);
    assert!(multi.multi());
    assert_eq!(multi.mode(), HunkMode::Multi);
    assert_eq!(multi.method_path(), "/svc/TunMulti");
    assert_eq!(multi.method_path_for(HunkMode::Gun), "/svc/Tun");

    let empty = GrpcOptions::new("").expect("empty").with_multi(true);
    assert_eq!(empty.method_path(), "/TunMulti");
}

#[test]
fn recognizes_grpc_content_types() {
    assert!(is_content_type("application/grpc"));
    assert!(is_content_type("Application/GRPC; charset=utf-8"));
    assert!(is_content_type("application/grpc+proto"));
    assert!(!is_content_type("application/grpcx"));
    assert!(!is_content_type("text/plain"));
}

#[test]
fn validates_trailer_status() {
    let mut trailers = HeaderMap::new();
    assert!(validate_trailers(&trailers).is_ok());
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    assert!(validate_trailers(&trailers).is_ok());
    trailers.insert("grpc-status", HeaderValue::from_static("5"));
    assert!(matches!(
        validate_trailers(&trailers),
        Err(GrpcError::Status(5))
    ));
    trailers.insert("grpc-status", HeaderValue::from_static("17"));
    assert!(matches!(
        validate_trailers(&trailers),
        Err(GrpcError::StatusMalformed)
    ));
}
