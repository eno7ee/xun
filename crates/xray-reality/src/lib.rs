//! # xray-reality
//!
//! REALITY protocol implementation for XUN.
//!
//! This crate provides the core REALITY protocol functionality:
//! - Session ID encryption/decryption
//! - Server-side authentication and validation
//! - Client-side handshake handling
//! - Temporary X.509 certificate generation (REALITY HMAC tail)
//! - Fallback mechanism
//!
//! ## Protocol Overview
//!
//! REALITY is a TLS-based protocol that provides:
//! - Perfect forward secrecy
//! - No distinguishable server fingerprint
//! - No need for domain ownership or certificates
//! - Protection against active probing

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod auth;
pub mod cert;
pub mod client;
pub mod config;
pub mod fallback;
pub mod handshake;
pub mod secret;
pub mod server;
pub mod server_handshake;
pub mod transport;

/// Default camouflage destination (`dest`) when the server config leaves it
/// unset.
pub const DEFAULT_REALITY_DEST: &str = "www.microsoft.com:443";

/// SNI half of [`DEFAULT_REALITY_DEST`], used where the client config wants
/// the bare server name.
pub const DEFAULT_REALITY_SNI: &str = "www.microsoft.com";

/// Base64 engine for every REALITY key/seed encoding: URL-safe, no padding.
pub use base64::engine::general_purpose::URL_SAFE_NO_PAD as REALITY_B64;

mod error;

pub use error::{RealityError, RealityResult};
pub use secret::SecretString;
