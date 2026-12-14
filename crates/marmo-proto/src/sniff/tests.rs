use super::hpack::HpackTable;
use super::http2::{H2_PREFACE, decode_authority};
use super::{SniffError, detect};

fn client_hello(server_name: Option<&str>) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = server_name {
        let name = name.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&(name.len() as u16 + 3).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
    }

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0);
    hello.extend_from_slice(&2_u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn h2_frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![
        0,
        0,
        u8::try_from(payload.len()).expect("small frame"),
        kind,
        flags,
    ];
    frame.extend_from_slice(&[0, 0, 0, 1]);
    frame.extend_from_slice(payload);
    frame
}

fn h2_request(block: &[u8]) -> Vec<u8> {
    let mut input = H2_PREFACE.to_vec();
    input.extend_from_slice(&h2_frame(0x04, 0, &[]));
    input.extend_from_slice(&h2_frame(0x01, 0x04, block));
    input
}

#[test]
fn detects_tls_server_name() {
    let hello = client_hello(Some("Example.COM"));
    assert_eq!(
        detect(&hello, true, true, true),
        Ok(Some("example.com".into()))
    );
}

#[test]
fn tls_without_sni_is_recognized_without_a_domain() {
    let hello = client_hello(None);
    assert_eq!(detect(&hello, true, true, true), Ok(None));
}

#[test]
fn incomplete_tls_hello_needs_more() {
    let hello = client_hello(Some("example.com"));
    assert_eq!(
        detect(&hello[..10], true, true, true),
        Err(SniffError::NeedMore)
    );
}

#[test]
fn detects_http_host_and_ignores_ip_literals() {
    let request = b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
    assert_eq!(
        detect(request, true, true, false),
        Ok(Some("example.com".into()))
    );

    let ip = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n";
    assert_eq!(detect(ip, true, true, false), Ok(None));

    let incomplete = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
    assert_eq!(
        detect(incomplete, true, true, false),
        Err(SniffError::NeedMore)
    );
}

#[test]
fn arbitrary_binary_is_not_awaited_as_http() {
    assert_eq!(detect(b"hello", true, true, true), Ok(None));
    assert_eq!(
        detect(b"SSH-2.0-OpenSSH_9.8\r\n", true, true, true),
        Ok(None)
    );
    assert_eq!(
        detect(b"GET / HT", true, true, true),
        Err(SniffError::NeedMore)
    );
}

#[test]
fn detects_http2_authority() {
    // `:method: GET` (static index 2), then a literal `:authority` with a
    // raw `www.example.com` value.
    let mut block = vec![0x82, 0x41];
    block.push(15);
    block.extend_from_slice(b"www.example.com");
    let input = h2_request(&block);
    assert_eq!(
        detect(&input, true, true, true),
        Ok(Some("www.example.com".into()))
    );
}

#[test]
fn decodes_huffman_authority() {
    // RFC 7541 C.4.1: Huffman-coded `www.example.com`.
    let mut block = vec![0x82, 0x41, 0x8c];
    block.extend_from_slice(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]);
    let input = h2_request(&block);
    assert_eq!(
        detect(&input, true, true, true),
        Ok(Some("www.example.com".into()))
    );
}

#[test]
fn http2_without_authority_has_no_domain() {
    let block = vec![0x82];
    let input = h2_request(&block);
    assert_eq!(detect(&input, true, true, true), Ok(None));
}

#[test]
fn recognises_indexed_dynamic_authority() {
    let mut table = HpackTable::new();
    let mut first = vec![0x82, 0x41, 11];
    first.extend_from_slice(b"example.com");
    assert_eq!(
        decode_authority(&first, &mut table),
        Ok(Some("example.com".into()))
    );
    assert_eq!(
        decode_authority(&[0xbe], &mut table),
        Ok(Some("example.com".into()))
    );
}
