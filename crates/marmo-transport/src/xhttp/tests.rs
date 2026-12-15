use std::time::{Duration, Instant};

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::request::{is_content_type, validate_request_padding};
use super::*;
use crate::stream::{BoxStream, ByteBudget};

#[test]
fn normalizes_paths_and_keeps_the_query() {
    let options = XhttpOptions::new("/xhttp?token=1").expect("options");
    assert_eq!(options.path(), "/xhttp/");
    assert_eq!(options.query(), Some("token=1"));
    assert_eq!(options.path_and_query(), "/xhttp/?token=1");
    assert_eq!(
        options.request_uri("https", "cdn.example.com"),
        "https://cdn.example.com/xhttp/?token=1"
    );
    assert_eq!(
        options.referer_uri("https", "cdn.example.com", "XXX"),
        "https://cdn.example.com/xhttp/?x_padding=XXX"
    );
}

#[test]
fn matches_with_and_without_the_trailing_slash() {
    let options = XhttpOptions::new("/xhttp").expect("options");
    assert!(options.matches_path("/xhttp/"));
    assert!(options.matches_path("/xhttp"));
    assert!(!options.matches_path("/xhttp/other"));
    let root = XhttpOptions::new("/").expect("root");
    assert!(root.matches_path("/"));
    assert!(!root.matches_path(""));
}

#[test]
fn rejects_invalid_paths() {
    for path in ["", "xhttp", "/x#y", "/x y", "/x\u{7f}"] {
        assert!(XhttpOptions::new(path).is_err(), "{path:?}");
    }
    assert!(XhttpOptions::new(format!("/{}", "x".repeat(MAX_PATH))).is_err());
}

#[test]
fn accepts_grpc_content_types() {
    assert!(is_content_type("application/grpc"));
    assert!(is_content_type("Application/GRPC+proto"));
    assert!(is_content_type("application/grpc; charset=utf-8"));
    assert!(!is_content_type("text/plain"));
}

#[test]
fn stream_up_session_paths_are_bounded() {
    let options = XhttpOptions::with_mode("/xhttp", XhttpMode::StreamUp).expect("options");
    assert_eq!(options.session_path("abc"), "/xhttp/abc");
    assert_eq!(options.session_id("/xhttp/abc"), Some("abc"));
    assert_eq!(options.session_id("/xhttp/a/b"), None);
    assert_eq!(options.session_id("/xhttp/"), None);
    let long = "x".repeat(MAX_SESSION_ID + 1);
    assert_eq!(options.session_id(&format!("/xhttp/{long}")), None);
}

#[tokio::test]
async fn session_table_pairs_and_rejects_duplicates() {
    let table = XhttpSessionTable::new();
    let (first, _) = tokio::io::duplex(64);
    assert!(matches!(
        table.insert("abc", XhttpSessionRole::Upload, Box::new(first)),
        Ok(None)
    ));
    let (duplicate, _) = tokio::io::duplex(64);
    assert!(matches!(
        table.insert("abc", XhttpSessionRole::Upload, Box::new(duplicate)),
        Err(XhttpError::DuplicateSession)
    ));
    let (download, _) = tokio::io::duplex(64);
    assert!(matches!(
        table.insert("abc", XhttpSessionRole::Download, Box::new(download)),
        Ok(Some(_))
    ));
    assert!(matches!(
        table.insert("invalid/id", XhttpSessionRole::Upload, {
            let (stream, _) = tokio::io::duplex(64);
            Box::new(stream)
        }),
        Err(XhttpError::InvalidSession)
    ));
}

#[tokio::test]
async fn packet_table_bounds_sequences_and_bytes() {
    let options = XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("options");
    assert_eq!(
        options.packet_parts("/xhttp/session/0"),
        Some(("session", 0))
    );
    assert_eq!(options.packet_parts("/xhttp/session/01"), None);
    assert_eq!(
        options.packet_parts("/xhttp/session/18446744073709551616"),
        None
    );

    let table = XhttpPacketTable::new();
    assert!(table.insert_upload("session", 1, vec![1]).is_ok());
    assert!(table.insert_upload("session", 0, vec![0]).is_ok());
    assert!(matches!(
        table.insert_upload("session", 0, vec![0]),
        Err(XhttpError::DuplicateSession)
    ));
    assert!(matches!(
        table.insert_upload("session", 2, vec![0; MAX_POST_BYTES + 1]),
        Err(XhttpError::InvalidRequest)
    ));
}

fn xhttp_request(method: Method, path: &str, content_type: bool) -> Request<()> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::REFERER, "https://example.com/xhttp/?x_padding=XXX");
    if content_type {
        builder = builder.header(header::CONTENT_TYPE, CONTENT_TYPE);
    }
    builder.body(()).expect("request")
}

fn duplex_stream() -> (BoxStream, tokio::io::DuplexStream) {
    let (stream, peer) = tokio::io::duplex(128);
    (Box::new(stream), peer)
}

#[test]
fn auto_client_mode_resolves_to_packet_up() {
    for (mode, expected) in [
        (XhttpMode::Auto, XhttpMode::PacketUp),
        (XhttpMode::StreamOne, XhttpMode::StreamOne),
        (XhttpMode::StreamUp, XhttpMode::StreamUp),
        (XhttpMode::PacketUp, XhttpMode::PacketUp),
    ] {
        let options = XhttpOptions::with_mode("/xhttp", mode).expect("options");
        assert_eq!(options.client_mode(), expected);
    }
}

#[test]
fn auto_mode_accepts_every_server_mode() {
    assert!(XhttpMode::Auto.accepts_stream_one());
    assert!(XhttpMode::Auto.accepts_stream_up());
    assert!(XhttpMode::Auto.accepts_packet_up());
    assert!(XhttpMode::Auto.accepts_download());
    assert!(XhttpMode::StreamUp.accepts_stream_one());
    assert!(!XhttpMode::StreamUp.accepts_packet_up());
    assert!(XhttpMode::PacketUp.accepts_packet_up());
    assert!(!XhttpMode::PacketUp.accepts_stream_one());
}

#[test]
fn classifies_xhttp_request_shapes() {
    let options = XhttpOptions::with_mode("/xhttp", XhttpMode::Auto).expect("options");
    let stream_one = xhttp_request(Method::POST, "/xhttp/", true);
    assert_eq!(
        classify_request(&stream_one, &options).expect("kind"),
        XhttpRequestKind::StreamOne
    );
    let upload = xhttp_request(Method::POST, "/xhttp/session", true);
    assert_eq!(
        classify_request(&upload, &options).expect("kind"),
        XhttpRequestKind::StreamUpUpload {
            session: "session".into()
        }
    );
    let packet = xhttp_request(Method::POST, "/xhttp/session/1", false);
    assert_eq!(
        classify_request(&packet, &options).expect("kind"),
        XhttpRequestKind::PacketUpload {
            session: "session".into(),
            sequence: 1
        }
    );
    let download = xhttp_request(Method::GET, "/xhttp/session", false);
    assert_eq!(
        classify_request(&download, &options).expect("kind"),
        XhttpRequestKind::Download {
            session: "session".into()
        }
    );
    assert!(classify_request(&xhttp_request(Method::GET, "/xhttp/", false), &options).is_err());
    assert!(
        classify_request(
            &xhttp_request(Method::POST, "/xhttp/session/01", false),
            &options
        )
        .is_err()
    );
    assert!(
        classify_request(
            &xhttp_request(Method::POST, "/xhttp/session", false),
            &options
        )
        .is_err()
    );
}

#[tokio::test]
async fn auto_table_pairs_stream_up_in_either_order() {
    let table = XhttpAutoTable::new();
    let (download, mut download_peer) = duplex_stream();
    assert!(
        table
            .insert_download("first", download)
            .expect("insert")
            .is_none()
    );
    let (upload, mut upload_peer) = duplex_stream();
    let mut paired = table
        .insert_stream_up("first", upload)
        .expect("insert")
        .expect("paired");
    upload_peer.write_all(b"up").await.expect("write");
    let mut buffer = [0_u8; 2];
    paired.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"up");
    paired.write_all(b"down").await.expect("write");
    let mut buffer = [0_u8; 4];
    download_peer.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"down");

    let (upload, mut upload_peer) = duplex_stream();
    assert!(
        table
            .insert_stream_up("second", upload)
            .expect("insert")
            .is_none()
    );
    let (download, mut download_peer) = duplex_stream();
    let mut paired = table
        .insert_download("second", download)
        .expect("insert")
        .expect("paired");
    upload_peer.write_all(b"up").await.expect("write");
    let mut buffer = [0_u8; 2];
    paired.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"up");
    paired.write_all(b"down").await.expect("write");
    let mut buffer = [0_u8; 4];
    download_peer.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"down");
}

#[tokio::test]
async fn auto_table_orders_packet_uploads() {
    let table = XhttpAutoTable::new();
    let (download, _download_peer) = duplex_stream();
    assert!(
        table
            .insert_download("packet", download)
            .expect("insert")
            .is_none()
    );
    let mut paired = table
        .insert_packet("packet", 1, vec![1])
        .expect("insert")
        .expect("paired");
    assert!(
        table
            .insert_packet("packet", 0, vec![0])
            .expect("insert")
            .is_none()
    );
    let mut buffer = [0_u8; 2];
    paired.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, [0, 1]);
    assert!(
        table
            .insert_packet("packet", 2, vec![2])
            .expect("insert")
            .is_none()
    );
    let mut byte = [0_u8; 1];
    paired.read_exact(&mut byte).await.expect("read");
    assert_eq!(byte, [2]);
    drop(paired);
    assert!(table.sessions.lock().expect("sessions").is_empty());

    assert!(
        table
            .insert_packet("upload-first", 1, vec![1])
            .expect("insert")
            .is_none()
    );
    assert!(
        table
            .insert_packet("upload-first", 0, vec![0])
            .expect("insert")
            .is_none()
    );
    let (download, _download_peer) = duplex_stream();
    let mut paired = table
        .insert_download("upload-first", download)
        .expect("insert")
        .expect("paired");
    let mut buffer = [0_u8; 2];
    paired.read_exact(&mut buffer).await.expect("read");
    assert_eq!(buffer, [0, 1]);
}

#[tokio::test]
async fn auto_table_rejects_kind_conflict() {
    let table = XhttpAutoTable::new();
    assert!(
        table
            .insert_packet("conflict", 0, vec![0])
            .expect("insert")
            .is_none()
    );
    let (upload, _peer) = duplex_stream();
    assert!(matches!(
        table.insert_stream_up("conflict", upload),
        Err(XhttpError::SessionKind)
    ));
    assert!(table.sessions.lock().expect("sessions").is_empty());
    let (download, _peer) = duplex_stream();
    assert!(
        table
            .insert_download("conflict", download)
            .expect("insert")
            .is_none()
    );
}

#[tokio::test]
async fn auto_table_bounds_sessions() {
    let table = XhttpAutoTable::new();
    for index in 0..MAX_SESSIONS {
        let (download, _peer) = duplex_stream();
        assert!(
            table
                .insert_download(&format!("session-{index}"), download)
                .expect("insert")
                .is_none()
        );
    }
    let (download, _peer) = duplex_stream();
    assert!(matches!(
        table.insert_download("overflow", download),
        Err(XhttpError::SessionTableFull)
    ));
}

#[tokio::test]
async fn auto_table_expires_unpaired_but_keeps_paired_packet_sessions() {
    let table = XhttpAutoTable::new();
    let (download, _peer) = duplex_stream();
    table.insert_download("unpaired", download).expect("insert");
    {
        let mut sessions = table.sessions.lock().expect("sessions");
        sessions.get_mut("unpaired").expect("session").created =
            Instant::now() - SESSION_TTL - Duration::from_secs(1);
    }
    table.expire();
    assert!(table.sessions.lock().expect("sessions").is_empty());

    let (download, _peer) = duplex_stream();
    table.insert_packet("paired", 0, vec![0]).expect("insert");
    let stream = table
        .insert_download("paired", download)
        .expect("insert")
        .expect("paired");
    {
        let mut sessions = table.sessions.lock().expect("sessions");
        sessions.get_mut("paired").expect("session").created =
            Instant::now() - SESSION_TTL - Duration::from_secs(1);
    }
    table.expire();
    assert_eq!(table.sessions.lock().expect("sessions").len(), 1);
    drop(stream);
    assert!(table.sessions.lock().expect("sessions").is_empty());
}

#[tokio::test]
async fn packet_table_releases_paired_sessions() {
    let table = XhttpPacketTable::new();
    for index in 0..=MAX_SESSIONS {
        let session = format!("session-{index}");
        let (download, _peer) = tokio::io::duplex(64);
        let stream = table
            .insert_download(&session, Box::new(download))
            .expect("insert")
            .expect("paired");
        drop(stream);
    }
    let sessions = table.sessions.lock().expect("sessions");
    assert!(sessions.is_empty(), "paired sessions must be released");
}

#[test]
fn padding_is_bounded_and_ascii() {
    for _ in 0..64 {
        let padding = padding().expect("padding");
        assert!((MIN_PADDING..=MAX_PADDING).contains(&padding.len()));
        assert!(padding.bytes().all(|byte| byte == b'X'));
    }
}

#[test]
fn reads_padding_from_referer_then_query() {
    let uri = "/xhttp/?x_padding=query"
        .parse::<Uri>()
        .expect("request uri");
    let mut headers = HeaderMap::new();
    headers.insert(
        header::REFERER,
        HeaderValue::from_static("https://example.com/xhttp/?x_padding=header"),
    );
    assert!(validate_request_padding(&headers, &uri).is_ok());

    headers.remove(header::REFERER);
    assert!(validate_request_padding(&headers, &uri).is_ok());

    headers.insert(
        header::REFERER,
        HeaderValue::from_static("https://example.com/"),
    );
    assert!(matches!(validate_request_padding(&headers, &uri), Ok(())));
}

#[test]
fn rejects_missing_and_oversized_padding() {
    let uri = "/xhttp/".parse::<Uri>().expect("request uri");
    assert!(matches!(
        validate_request_padding(&HeaderMap::new(), &uri),
        Err(XhttpError::MissingPadding)
    ));

    let oversized = "X".repeat(MAX_REQUEST_PADDING + 1);
    let value = HeaderValue::from_str(&oversized).expect("header");
    let mut headers = HeaderMap::new();
    headers.insert(HeaderName::from_static("x-test"), value);
    let referer = format!("https://example.com/xhttp/?x_padding={oversized}");
    headers.insert(
        header::REFERER,
        HeaderValue::from_str(&referer).expect("referer"),
    );
    assert!(matches!(
        validate_request_padding(&headers, &uri),
        Err(XhttpError::InvalidPadding)
    ));
}

#[test]
fn response_headers_match_the_reference_shape() {
    let headers = response_headers("XXX").expect("headers");
    assert_eq!(
        headers.get(header::CONTENT_TYPE).expect("content type"),
        RESPONSE_CONTENT_TYPE
    );
    assert_eq!(
        headers.get(header::CACHE_CONTROL).expect("cache"),
        "no-store"
    );
    assert_eq!(headers.get("x-padding").expect("padding"), "XXX");
}

#[cfg(feature = "session-memory")]
#[tokio::test]
async fn packet_table_charges_the_byte_budget() {
    let options = XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("options");
    assert_eq!(options.packet_parts("/xhttp/s/0"), Some(("s", 0)));
    let budget = ByteBudget::new(16);
    let table = XhttpPacketTable::with_budget(budget.clone());
    assert!(table.insert_upload("session", 1, vec![1; 8]).is_ok());
    assert_eq!(budget.available(), 8);
    assert!(matches!(
        table.insert_upload("session", 2, vec![2; 16]),
        Err(XhttpError::SessionTableFull)
    ));
    assert_eq!(budget.available(), 8);
    let (download, _peer) = tokio::io::duplex(64);
    let stream = table
        .insert_download("session", Box::new(download))
        .expect("insert");
    drop(stream);
    assert!(table.sessions.lock().expect("sessions").is_empty());
    assert_eq!(budget.available(), 16);
    assert_eq!(budget.denials(), 1);
}

#[cfg(not(feature = "session-memory"))]
#[tokio::test]
async fn packet_table_skips_the_global_budget_without_the_feature() {
    let options = XhttpOptions::with_mode("/xhttp", XhttpMode::PacketUp).expect("options");
    assert_eq!(options.packet_parts("/xhttp/s/0"), Some(("s", 0)));
    let budget = ByteBudget::new(16);
    let table = XhttpPacketTable::with_budget(budget.clone());
    assert!(table.insert_upload("session", 1, vec![1; 8]).is_ok());
    assert_eq!(budget.available(), 16);
    assert!(table.insert_upload("session", 2, vec![2; 16]).is_ok());
    assert_eq!(budget.denials(), 0);
}

#[tokio::test]
async fn xhttp_limits_match_the_reference_envelope() {
    assert_eq!(MAX_SESSIONS, 1024);
    assert_eq!(MAX_BUFFERED_POSTS, 30);
    assert_eq!(MAX_POST_BYTES, 1_000_000);
    assert_eq!(MAX_BUFFERED_BYTES, 32 * 1024 * 1024);
}
