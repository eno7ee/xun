//! # xray-transport
//!
//! Transport layer implementation for XUN.
//!
//! This crate provides network transport functionality:
//! - TCP connection handling with proxy socket defaults (TCP_NODELAY,
//!   keepalive, buffer sizes, bounded connect)
//! - UDP transport support
//! - Bidirectional data forwarding with a shared idle deadline
//!
//! ## Example
//!
//! ```ignore
//! use xray_transport::TcpStream;
//!
//! let stream = TcpStream::connect("127.0.0.1:8080").await?;
//! ```

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod http_head;
pub mod httpupgrade;
pub mod prefixed;
pub mod relay;
pub mod tcp;
pub mod udp;
pub mod websocket;
pub mod xhttp;

mod udp_transparent;

mod error;

pub use error::{TransportError, TransportResult};

#[cfg(target_os = "linux")]
pub use tcp::original_destination;
pub use tcp::{TcpServer, TcpStream};

pub use udp::UdpSocket;

#[cfg(target_os = "linux")]
pub use udp_transparent::{TransparentUdpListener, fake_udp_socket};

pub use relay::{
    CONN_IDLE, Deadline, RelayConfig, RelayResult, SharedIdleTimer, relay_with_config,
};

pub use websocket::{WebSocketConfig, WebSocketStream};

pub use httpupgrade::{HttpUpgradeConfig, HttpUpgradeStream};

// Re-export HTTP head primitives (single authority for the HTTP/1.1 head
// format across proxy, API and handshake transports)
pub use http_head::{HeadError, HttpHead, MAX_HANDSHAKE_HEAD, find_head_end, parse_http_head};

pub use prefixed::Prefixed;

/// Parser entry points for the standalone fuzz harness.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    use crate::http_head::HttpHead;

    /// Token-list membership (RFC 7230) test on a parsed request head.
    pub fn header_contains_token(head: &HttpHead, name: &str, token: &str) -> bool {
        head.contains_token(name, token)
    }
}
