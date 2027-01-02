//! # xray-proxy
//!
//! Proxy core implementation for XUN.
//!
//! This crate provides the main proxy functionality:
//! - Runtime server ([`ProxyServer`]): listener binding, accept loops and
//!   connection dispatch
//! - Inbound handlers: SOCKS5, HTTP, VLESS, VLESS-over-REALITY
//! - Outbound table and dispatcher: [`config::OutboundProtocol`]
//! - Configuration model (JSON schema)
//! - Routing engine

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub(crate) mod api;
pub mod compile;
pub mod config;
pub mod dispatcher;
pub(crate) mod dns;
pub(crate) mod fakedns;
pub(crate) mod final_rule;
pub mod geodata;
pub mod handler;
pub mod inbound;
pub(crate) mod matcher;
pub mod outbound;
pub(crate) mod protocol;
pub mod router;
pub(crate) mod server;
pub(crate) mod sniff;
pub mod stats;
pub mod status;

mod error;
#[cfg(test)]
#[path = "../../test-support/test_alloc.rs"]
mod test_alloc;

pub use error::{ErrorClass, ProxyError, ProxyResult, Stage};
pub use protocol::INBOUND_PROTOCOLS;
pub use server::{ProxyServer, ShutdownOutcome};
pub use status::ServerStatus;

/// Pre-authentication SOCKS5 request parsers for the standalone fuzz harness.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::handler::socks::{parse_socks5_destination, socks5_request_needed_len};
}
