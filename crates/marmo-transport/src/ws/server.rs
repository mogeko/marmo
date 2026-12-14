//! WebSocket server handshake.

use tokio::io::AsyncWriteExt;
use ws_net::{AcceptPolicy, Acceptor, DeflateConfig, OriginPolicy};

use super::connection::WsConnection;
use super::error::WsError;
use super::options::{MAX_HEAD, WsServerOptions, connection_limits};
use super::stream::{WsStream, read_more};
use crate::stream::{BoxFuture, BoxStream, Layer, LayerError};

/// A WebSocket server with a fixed path and subprotocol list.
#[derive(Clone, Debug)]
pub struct WsServer {
    options: WsServerOptions,
}

impl WsServer {
    /// Builds a server from config values.
    #[must_use]
    pub fn new(options: WsServerOptions) -> Self {
        Self { options }
    }

    /// Performs the opening handshake over `inner`.
    pub async fn accept(&self, mut inner: BoxStream) -> Result<WsConnection, WsError> {
        let origins = if self.options.origins.is_empty() {
            OriginPolicy::any_origin()
        } else {
            let values: Vec<&str> = self.options.origins.iter().map(String::as_str).collect();
            OriginPolicy::allow(&values).map_err(|error| WsError::Handshake(error.to_string()))?
        };
        let mut policy = AcceptPolicy::new()
            .with_origins(origins)
            .with_limits(connection_limits());
        let protocols: Vec<&str> = self
            .options
            .subprotocols
            .iter()
            .map(String::as_str)
            .collect();
        if !protocols.is_empty() {
            policy = policy
                .with_protocols(&protocols)
                .map_err(|error| WsError::Handshake(error.to_string()))?
                .require_protocol();
        }
        if self.options.compression {
            policy = policy.with_deflate(DeflateConfig::new());
        }

        let mut acceptor = Acceptor::with_policy(policy);
        let mut buffer = Vec::new();
        loop {
            read_more(&mut inner, &mut buffer).await?;
            match acceptor.accept(&buffer) {
                Ok(Some(accepted)) => {
                    if accepted.handshake.target() != self.options.path {
                        inner
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                            .await?;
                        return Err(WsError::Path);
                    }
                    inner.write_all(&accepted.response).await?;
                    let selected = accepted
                        .handshake
                        .select_protocol(&protocols)
                        .map(str::to_owned);
                    let compression = accepted.connection.negotiated().deflate().is_some();
                    return Ok(WsConnection {
                        stream: Box::new(WsStream::new(inner, accepted.connection)),
                        subprotocol: selected,
                        compression,
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    let mut out = Vec::new();
                    error.write_response(&mut out);
                    let _ = inner.write_all(&out).await;
                    return Err(WsError::Handshake(error.to_string()));
                }
            }
            if buffer.len() > MAX_HEAD {
                return Err(WsError::Handshake("request head is too large".into()));
            }
        }
    }
}

impl Layer for WsServer {
    fn wrap<'a>(&'a self, _inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async { Err(LayerError::Unsupported) })
    }

    fn accept<'a>(&'a self, inner: BoxStream) -> BoxFuture<'a, Result<BoxStream, LayerError>> {
        Box::pin(async move {
            self.accept(inner)
                .await
                .map(|connection| connection.stream)
                .map_err(LayerError::Ws)
        })
    }
}
