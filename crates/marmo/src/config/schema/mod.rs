//! Shared configuration schema values.

mod dns;
mod limits;
mod protocol;
mod route;
mod tls;
mod transport;

pub use self::dns::{Dns, DnsProtocol, DnsServer, DnsTls};
pub use self::limits::{Limits, Process};
pub use self::protocol::{
    Bandwidth, CongestionControl, Hysteria2Congestion, Masquerade, MasqueradeKind, ObfsKind,
    UdpRelayMode,
};
pub use self::route::{HealthCheck, Route, Rule, Strategy};
pub use self::tls::{ClientAuth, InboundTls, Tls, VmessSecurity};
pub use self::transport::{
    Mux, MuxMode, MuxUdp, SniffProtocol, Sniffing, StreamNetwork, StreamTransport, XhttpMode, Xmux,
    XmuxRange,
};

pub(crate) use self::transport::XmuxPolicy;
