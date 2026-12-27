//! # xray-vless
//!
//! VLESS protocol implementation for XUN.
//!
//! VLESS is a lightweight proxy protocol that provides:
//! - Minimal overhead
//! - UUID-based authentication
//! - Optional flow control (xtls-rprx-vision)

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod addons;
pub mod ingress;
pub mod mux;
pub mod protocol;
pub mod udp;

mod error;

pub use error::{VlessError, VlessResult};

/// VLESS protocol version.
pub const PROTOCOL_VERSION: u8 = 0;
