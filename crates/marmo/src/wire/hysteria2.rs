//! Hysteria2 stream helpers shared by the inbound and outbound.
#![cfg_attr(not(feature = "http3"), allow(dead_code))]

use std::io;

use marmo_net::Endpoint;
use marmo_proto::hysteria2::{
    MAX_ADDRESS_LEN, MAX_MESSAGE, MAX_PADDING, TCP_REQUEST_ID, TcpResponse,
};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Reads one QUIC varint.
pub(crate) async fn read_varint<R>(reader: &mut R) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
{
    let mut first = [0_u8; 1];
    reader.read_exact(&mut first).await?;
    let length = 1 << (first[0] >> 6);
    let mut bytes = [0_u8; 8];
    bytes[0] = first[0];
    if length > 1 {
        reader.read_exact(&mut bytes[1..length]).await?;
    }
    let mut value = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

/// Reads a TCP request header and its padding.
pub(crate) async fn read_tcp_request<R>(reader: &mut R) -> io::Result<Endpoint>
where
    R: AsyncRead + Unpin,
{
    let command = read_varint(reader).await?;
    if command != TCP_REQUEST_ID {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Hysteria2 TCP command",
        ));
    }
    let address_len = usize::try_from(read_varint(reader).await?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "address length"))?;
    if address_len == 0 || address_len > MAX_ADDRESS_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Hysteria2 address length",
        ));
    }
    let mut address = vec![0_u8; address_len];
    reader.read_exact(&mut address).await?;
    let address = std::str::from_utf8(&address)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Hysteria2 address"))?;
    let target = Endpoint::parse(address)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Hysteria2 address"))?;
    let padding_len = usize::try_from(read_varint(reader).await?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "padding length"))?;
    if padding_len > MAX_PADDING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 padding is too large",
        ));
    }
    let mut padding = vec![0_u8; padding_len];
    reader.read_exact(&mut padding).await?;
    Ok(target)
}

/// Reads a TCP response header and its padding.
pub(crate) async fn read_tcp_response<R>(reader: &mut R) -> io::Result<TcpResponse>
where
    R: AsyncRead + Unpin,
{
    let mut status = [0_u8; 1];
    reader.read_exact(&mut status).await?;
    let message_len = usize::try_from(read_varint(reader).await?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "message length"))?;
    if message_len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 message is too large",
        ));
    }
    let mut message = vec![0_u8; message_len];
    reader.read_exact(&mut message).await?;
    let message = std::str::from_utf8(&message)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Hysteria2 message"))?
        .to_owned();
    let padding_len = usize::try_from(read_varint(reader).await?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "padding length"))?;
    if padding_len > MAX_PADDING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 padding is too large",
        ));
    }
    let mut padding = vec![0_u8; padding_len];
    reader.read_exact(&mut padding).await?;
    Ok(TcpResponse {
        status: status[0],
        message,
        consumed: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(value: u64) -> Vec<u8> {
        match value {
            0..=63 => vec![value as u8],
            64..=16_383 => vec![0x40 | ((value >> 8) as u8), value as u8],
            _ => panic!("test varint is too large"),
        }
    }

    fn request(address: &[u8], padding: usize) -> Vec<u8> {
        let mut bytes = varint(TCP_REQUEST_ID);
        bytes.extend(varint(address.len() as u64));
        bytes.extend_from_slice(address);
        bytes.extend(varint(padding as u64));
        bytes.extend(vec![0_u8; padding]);
        bytes
    }

    fn response(status: u8, message: &[u8], padding: usize) -> Vec<u8> {
        let mut bytes = vec![status];
        bytes.extend(varint(message.len() as u64));
        bytes.extend_from_slice(message);
        bytes.extend(varint(padding as u64));
        bytes.extend(vec![0_u8; padding]);
        bytes
    }

    async fn read_request(bytes: &[u8]) -> io::Result<Endpoint> {
        let mut input = bytes;
        read_tcp_request(&mut input).await
    }

    async fn read_response(bytes: &[u8]) -> io::Result<TcpResponse> {
        let mut input = bytes;
        read_tcp_response(&mut input).await
    }

    #[tokio::test]
    async fn reads_tcp_request_and_response_headers() {
        let bytes = request(b"example.com:443", 2);
        let endpoint = read_request(&bytes).await.expect("request");
        assert_eq!(endpoint.to_string(), "example.com:443");

        let bytes = response(0, b"ok", 1);
        let response = read_response(&bytes).await.expect("response");
        assert_eq!(response.status, 0);
        assert_eq!(response.message, "ok");
    }

    #[tokio::test]
    async fn rejects_bad_tcp_request_headers() {
        let mut bad_command = varint(TCP_REQUEST_ID + 1);
        bad_command.extend(varint(3));
        bad_command.extend_from_slice(b"a:1");
        bad_command.extend(varint(0));
        assert_eq!(
            read_request(&bad_command)
                .await
                .expect_err("bad command")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut empty_address = varint(TCP_REQUEST_ID);
        empty_address.extend(varint(0));
        assert_eq!(
            read_request(&empty_address)
                .await
                .expect_err("empty address")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut oversized_address = varint(TCP_REQUEST_ID);
        oversized_address.extend(varint((MAX_ADDRESS_LEN + 1) as u64));
        assert_eq!(
            read_request(&oversized_address)
                .await
                .expect_err("oversized address")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut invalid_utf8 = varint(TCP_REQUEST_ID);
        invalid_utf8.extend(varint(1));
        invalid_utf8.push(0xff);
        assert_eq!(
            read_request(&invalid_utf8)
                .await
                .expect_err("invalid utf8")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut invalid_endpoint = varint(TCP_REQUEST_ID);
        invalid_endpoint.extend(varint(3));
        invalid_endpoint.extend_from_slice(b"???");
        invalid_endpoint.extend(varint(0));
        assert_eq!(
            read_request(&invalid_endpoint)
                .await
                .expect_err("invalid endpoint")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut oversized_padding = request(b"example.com:443", 0);
        let length = oversized_padding.len();
        oversized_padding.truncate(length - 1);
        oversized_padding.extend(varint((MAX_PADDING + 1) as u64));
        assert_eq!(
            read_request(&oversized_padding)
                .await
                .expect_err("oversized padding")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut truncated = varint(TCP_REQUEST_ID);
        truncated.extend(varint(4));
        truncated.extend_from_slice(b"a:1");
        assert_eq!(
            read_request(&truncated)
                .await
                .expect_err("truncated")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn rejects_bad_tcp_response_headers() {
        let mut oversized_message = vec![0_u8];
        oversized_message.extend(varint((MAX_MESSAGE + 1) as u64));
        assert_eq!(
            read_response(&oversized_message)
                .await
                .expect_err("oversized message")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut invalid_utf8 = vec![0_u8];
        invalid_utf8.extend(varint(1));
        invalid_utf8.push(0xff);
        assert_eq!(
            read_response(&invalid_utf8)
                .await
                .expect_err("invalid utf8")
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut oversized_padding = vec![0_u8];
        oversized_padding.extend(varint(0));
        oversized_padding.extend(varint((MAX_PADDING + 1) as u64));
        assert_eq!(
            read_response(&oversized_padding)
                .await
                .expect_err("oversized padding")
                .kind(),
            io::ErrorKind::InvalidData
        );

        assert_eq!(
            read_response(&[0, 2, b'o'][..])
                .await
                .expect_err("truncated message")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
