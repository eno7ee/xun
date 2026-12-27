//! Connection handler implementations.
//!
//! This module provides concrete inbound and outbound handlers:
//! - SOCKS5 inbound handler (SOCKS5 protocol support)
//! - HTTP inbound handler (HTTP/1.1 CONNECT tunnel + absolute-URI forwarding)
//! - VLESS inbound handler (plain VLESS over TCP)
//! - REALITY inbound handler (VLESS over REALITY)
//! - REALITY outbound handler (VLESS+REALITY upstream connection)
//! - Direct outbound handler (direct connection to destination)

pub(crate) mod direct;
pub(crate) mod dns_outbound;
mod dokodemo;
mod flow;
mod http;
pub(crate) mod mux_common;
pub(crate) mod mux_inbound;
pub(crate) mod mux_outbound;
mod mux_udp;
pub(crate) mod reality;
mod session;
pub(crate) mod socks;
pub(crate) mod timeouts;
pub(crate) mod tls;
mod traffic;
pub(crate) mod udp_datagram;
pub(crate) mod upstream;
pub(crate) mod vision;
mod vless;
pub(crate) mod vless_outbound;
pub(crate) mod xudp;
mod xudp_registry;

pub(crate) use direct::DirectOutbound;
pub(crate) use dokodemo::DokodemoInbound;
pub(crate) use dokodemo::DokodemoUdpListener;
pub(crate) use http::HttpInbound;
pub(crate) use http::{HttpAuth, HttpSettings};
pub(crate) use reality::RealityVlessInbound;
pub use reality::outbound::{RealityOutbound, RealityOutboundConfig, RealityOutboundConnection};
pub(crate) use socks::SocksInbound;
pub(crate) use socks::SocksSettings;
pub(crate) use vless::VlessInbound;
