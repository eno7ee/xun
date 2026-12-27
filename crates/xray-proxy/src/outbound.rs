//! Destination type shared by the routing and outbound paths.
//!
//! The target shape — a parsed [`xray_vless::protocol::Address`] plus port — is defined in
//! `xray-vless` next to the wire types, because the VLESS request header and
//! mux New frames carry it too. Keeping one definition means a target keeps
//! its parsed form from the wire to the socket instead of being flattened
//! into `"host:port"` and re-classified by every hop.

pub use xray_vless::protocol::Destination;
