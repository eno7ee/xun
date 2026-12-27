//! VLESS protocol error types.

use thiserror::Error;

/// VLESS protocol error.
#[derive(Debug, Error)]
pub enum VlessError {
    /// Invalid protocol version.
    #[error("invalid protocol version: {0}")]
    InvalidVersion(u8),

    /// Invalid UUID.
    #[error("invalid UUID")]
    InvalidUuid,

    /// Invalid command.
    #[error("invalid command: {0}")]
    InvalidCommand(u8),

    /// Invalid address type.
    #[error("invalid address type: {0}")]
    InvalidAddressType(u8),

    /// Invalid address.
    #[error("invalid address: {0}")]
    InvalidAddress(String),

    /// UDP datagram exceeds the 2-byte length prefix capacity (65535).
    #[error("UDP datagram too large: {0} bytes (max 65535)")]
    DatagramTooLarge(usize),

    /// Invalid mux.cool session status byte.
    #[error("invalid mux session status: {0}")]
    InvalidMuxStatus(u8),

    /// Invalid mux.cool target network byte.
    #[error("invalid mux target network: {0}")]
    InvalidMuxNetwork(u8),

    /// mux.cool metadata exceeds the 512-byte receive limit
    /// (docs/01a-protocol-details.md §8.2); fatal to the whole tunnel.
    #[error("mux metadata too large: {0} bytes (max 512)")]
    MuxMetadataTooLarge(usize),

    /// mux.cool payload chunk exceeds the u16 length prefix capacity (65535).
    #[error("mux chunk too large: {0} bytes (max 65535)")]
    MuxChunkTooLarge(usize),

    /// New frame without a target (docs/01a §8.2: New frames must carry
    /// Target); fatal to the whole tunnel.
    #[error("mux New frame missing target")]
    MuxMissingTarget,

    /// Packet-mode (666) read rules violated: `MetaLen < 4` or a status
    /// other than Keep/KeepAlive. Both end the association.
    #[error("XUDP packet stream ended: {0}")]
    MuxPacketEof(&'static str),

    /// Buffer too short.
    #[error("buffer too short: need {needed}, have {available}")]
    BufferTooShort {
        /// Bytes needed.
        needed: usize,
        /// Bytes available.
        available: usize,
    },

    /// Authentication failed.
    #[error("authentication failed")]
    AuthenticationFailed,

    /// Authentication error with message.
    #[error("authentication error: {0}")]
    Authentication(String),
    /// Protocol error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Unsupported flow.
    #[error("unsupported flow: {0}")]
    UnsupportedFlow(String),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result type for VLESS operations.
pub type VlessResult<T> = std::result::Result<T, VlessError>;
