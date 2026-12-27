//! Transport layer error types.

use thiserror::Error;

/// Transport layer error.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Connection failed.
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// Connection timeout.
    #[error("connection timeout")]
    Timeout,

    /// Address resolution failed.
    #[error("address resolution failed: {0}")]
    AddressResolutionFailed(String),

    /// Bind failed.
    #[error("bind failed: {0}")]
    BindFailed(String),

    /// Listen failed.
    #[error("listen failed: {0}")]
    ListenFailed(String),

    /// Accept failed.
    #[error("accept failed: {source}")]
    AcceptFailed {
        /// The underlying OS error; its [`std::io::ErrorKind`] drives the
        /// accept loop's transient-vs-backoff classification (M-6).
        source: std::io::Error,
    },

    /// Malformed or otherwise invalid input (handshake, frame, config).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// HTTP/1.1 head parse failure (see [`crate::http_head`]).
    #[error("invalid input: {0}")]
    HttpHead(#[from] crate::http_head::HeadError),
}

/// Result type for transport operations.
pub type TransportResult<T> = std::result::Result<T, TransportError>;

/// Map a head-read failure into the handshake error vocabulary: EOF before
/// completion and over-budget are the peer's handshake behavior
/// (`InvalidInput` carrying the local message), while real I/O failures
/// keep their [`TransportError::Io`] variant.
pub(crate) fn handshake_head_error(e: std::io::Error) -> TransportError {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData => {
            TransportError::InvalidInput(e.to_string())
        }
        _ => TransportError::Io(e),
    }
}
