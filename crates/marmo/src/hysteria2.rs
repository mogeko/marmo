//! Hysteria2 stream helpers shared by the inbound and outbound.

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
