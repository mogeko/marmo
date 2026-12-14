//! XHTTP request modes, session tables, padding, and pairing.

#![cfg_attr(
    not(any(feature = "http2", feature = "http3")),
    allow(dead_code, unused_imports)
)]

mod options;
mod request;
mod session;

pub use self::options::{
    CONTENT_TYPE, MAX_BUFFERED_BYTES, MAX_BUFFERED_POSTS, MAX_PADDING, MAX_PATH, MAX_POST_BYTES,
    MAX_REQUEST_PADDING, MAX_SESSION_ID, MAX_SESSIONS, MIN_PADDING, PADDING_KEY, PacketPost,
    PacketPoster, RESPONSE_CONTENT_TYPE, SESSION_TTL, XhttpError, XhttpMode, XhttpOptions,
    XhttpSessionRole,
};
pub use self::session::{XhttpAutoTable, XhttpPacketTable, XhttpSessionTable};

pub(crate) use self::request::{
    XhttpRequestKind, classify_request, generate_session_id, padding, response_headers,
};
pub(crate) use self::session::{packet_client, pair_client};

#[cfg(test)]
mod tests;
