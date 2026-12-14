//! WebSocket client handshake.

use tokio::io::AsyncWriteExt;
use ws_net::{ClientHandshake, DeflateConfig, HeadReader};

use super::connection::WsConnection;
use super::error::WsError;
use super::options::{MAX_HEAD, WsClientOptions, connection_limits};
use super::stream::{WsStream, read_more};
use crate::stream::{BoxFuture, BoxStream, Layer, LayerError};

/// A WebSocket client with a fixed host, path, and subprotocol list.
#[derive(Clone, Debug)]
pub struct WsClient {
    options: WsClientOptions,
}

impl WsClient {
    /// Builds a client from config values.
    #[must_use]
    pub fn new(options: WsClientOptions) -> Self {
        Self { options }
    }

    /// Performs the opening handshake over `inner`.
    pub async fn connect(&self, mut inner: BoxStream) -> Result<WsConnection, WsError> {
        let mut handshake =
            ClientHandshake::try_new().map_err(|error| WsError::Handshake(error.to_string()))?;
        let protocols: Vec<&str> = self
            .options
            .subprotocols
            .iter()
            .map(String::as_str)
            .collect();
        if !protocols.is_empty() {
            handshake = handshake.with_protocols(&protocols);
        }
        if self.options.compression {
            handshake = handshake.with_deflate(DeflateConfig::new());
        }

        let mut request = Vec::new();
        handshake
            .write_request(&self.options.host, &self.options.path, &mut request)
            .map_err(|error| WsError::Handshake(error.to_string()))?;
        inner.write_all(&request).await?;

        let mut buffer = Vec::new();
        let (verified, consumed) = loop {
            read_more(&mut inner, &mut buffer).await?;
            if let Some(found) = HeadReader::new()
                .client(&handshake, &buffer)
                .map_err(|error| WsError::Handshake(error.to_string()))?
            {
                break found;
            }
            if buffer.len() > MAX_HEAD {
                return Err(WsError::Handshake("response head is too large".into()));
            }
        };
        let selected = verified.protocol.map(str::to_owned);
        if let Some(selected) = selected.as_deref()
            && !self
                .options
                .subprotocols
                .iter()
                .any(|protocol| protocol == selected)
        {
            return Err(WsError::Subprotocol(selected.to_owned()));
        }
        let compression = verified.extensions.deflate().is_some();
        let mut conn = handshake
            .connection(&verified)
            .with_limits(connection_limits());
        if consumed < buffer.len() {
            let _ = conn.feed(&buffer[consumed..]);
        }
        Ok(WsConnection {
            stream: Box::new(WsStream::new(inner, conn)),
            subprotocol: selected,
            compression,
        })
    }
}

impl Layer for WsClient {
    fn wrap<'a>(&'a self, inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async move {
            self.connect(inner)
                .await
                .map(|connection| connection.stream)
                .map_err(LayerError::Ws)
        })
    }
}
