//! # xray-crypto
//!
//! Cryptographic primitives for XUN.
//!
//! This crate provides cryptographic operations required by the REALITY protocol:
//! - X25519 key exchange
//! - Ed25519 signatures
//! - AES-GCM and ChaCha20-Poly1305 AEAD
//! - HKDF key derivation
//! - HMAC message authentication
//! - Public-key signature verification (RSA, ECDSA)

#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

pub mod aead;
pub mod block;
pub mod ecdh;
pub mod hkdf;
pub mod hmac;
pub mod mldsa;
pub mod mlkem;
pub mod sign;
pub mod verify;

mod error;

pub use error::{CryptoError, CryptoResult};
