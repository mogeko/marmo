//! Protocol capabilities on the connection plane (ADR-0043, ADR-0044).
//!
//! Transport carriers are selected by the configured transport, not by the
//! protocol. This type records only the protocol-owned capabilities.

/// What one outbound protocol can carry on the connection plane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct MuxCapability {
    /// The protocol has a Mux.Cool carrier.
    pub(crate) protocol: bool,
    /// The protocol has an XUDP single-target carrier.
    pub(crate) xudp: bool,
}

impl MuxCapability {
    /// VLESS supports Mux.Cool and XUDP.
    pub(crate) const VLESS: Self = Self {
        protocol: true,
        xudp: true,
    };

    /// VMess supports Mux.Cool but has no XUDP subset.
    pub(crate) const VMESS: Self = Self {
        protocol: true,
        xudp: false,
    };
}
