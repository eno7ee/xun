//! Proxy error types.
//!
//! Layer errors (crypto, TLS, REALITY, transport, VLESS) are not redefined
//! here: they converge into the private [`LayerError`] aggregation,
//! which this enum carries in its [`ProxyError::Layer`] variant. Only
//! proxy-domain errors are declared locally.
//!
//! Also owns the diagnostics contract ([`Stage`], [`ErrorClass`]): log sites
//! declare their stage; the error class is derived from the error value via
//! exhaustive matches, so a new error variant fails to compile until it is
//! classified. Stages deliberately do not live inside error types — they are
//! static context of the log site, not data carried by errors.

use thiserror::Error;

/// Aggregation of the layer crates' error types.
///
/// Exists so [`ProxyError`] needs a single variant for everything bubbling up
/// from the layer crates. Each arm prefixes the inner error with a fixed
/// Display text, keeping user-visible messages stable across layers.
#[derive(Debug, Error)]
pub enum LayerError {
    /// Error from `xray-crypto`.
    #[error("crypto error: {0}")]
    Crypto(#[from] xray_crypto::CryptoError),

    /// Error from `xray-tls`.
    #[error("TLS error: {0}")]
    Tls(#[from] xray_tls::TlsError),

    /// Error from `xray-reality`.
    #[error("REALITY error: {0}")]
    Reality(#[from] xray_reality::RealityError),

    /// Error from `xray-transport`.
    #[error("transport error: {0}")]
    Transport(#[from] xray_transport::TransportError),

    /// Error from `xray-vless`.
    #[error("VLESS error: {0}")]
    Vless(#[from] xray_vless::VlessError),
}

/// Proxy error.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Configuration error.
    #[error("config error: {0}")]
    Config(String),

    /// Outbound error.
    #[error("outbound error: {0}")]
    Outbound(String),

    /// Protocol error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Connection error: dial, bind, resolve and handshake failures.
    #[error("connection error: {0}")]
    Connection(String),

    /// A SOCKS5 upstream rejected CONNECT with this RFC 1928 reply code.
    #[error("SOCKS5 CONNECT failed: {0}")]
    SocksReply(u8),

    /// Timeout error.
    #[error("timeout")]
    Timeout,

    /// Error from an underlying layer, wrapped by the private layer
    /// aggregation.
    #[error(transparent)]
    Layer(#[from] LayerError),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An outer step failed while carrying an already-typed error.
    ///
    /// The call site adds what it was doing without demoting the inner
    /// variant, so [`ErrorClass::of_proxy`] still sees the original kind
    /// (a string-payload variant would classify as `Internal`).
    #[error("{context}: {source}")]
    Context {
        /// What the call site was doing.
        context: String,
        /// The error being carried.
        source: Box<ProxyError>,
    },
}

impl ProxyError {
    /// Prefix this error with what the call site was doing, keeping the
    /// original variant reachable for [`ErrorClass::of_proxy`].
    pub fn context(self, context: impl std::fmt::Display) -> Self {
        Self::Context {
            context: context.to_string(),
            source: Box::new(self),
        }
    }
}

impl From<xray_reality::RealityError> for ProxyError {
    fn from(e: xray_reality::RealityError) -> Self {
        Self::Layer(e.into())
    }
}

impl From<xray_transport::TransportError> for ProxyError {
    fn from(e: xray_transport::TransportError) -> Self {
        Self::Layer(e.into())
    }
}

impl From<xray_vless::VlessError> for ProxyError {
    fn from(e: xray_vless::VlessError) -> Self {
        Self::Layer(e.into())
    }
}

impl From<xray_tls::TlsError> for ProxyError {
    fn from(e: xray_tls::TlsError) -> Self {
        Self::Layer(e.into())
    }
}

impl From<xray_crypto::CryptoError> for ProxyError {
    fn from(e: xray_crypto::CryptoError) -> Self {
        Self::Layer(e.into())
    }
}

/// Result type for proxy operations.
pub type ProxyResult<T> = std::result::Result<T, ProxyError>;

/// Observability stage of a diagnostics log site (closed set).
///
/// Declared by the log site, never carried inside error types: an error's
/// stage is the context where it is *observed*, and threading it through
/// every layer signature would couple the protocol surface to the log
/// surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Config parsing, compile validation, startup failures.
    Config,
    /// Listener bind/accept and per-inbound connection limits.
    ListenerLimit,
    /// Transport upgrades, protocol handshakes, REALITY fallback demux.
    HandshakeFallback,
    /// Resolution (resolver, DoH, FakeDNS) and the DNS outbound.
    Dns,
    /// Routing rules and balancer selection.
    Route,
    /// Outbound dialing (freedom/VLESS/REALITY outbound) and dial timeouts.
    Dial,
    /// Bidirectional relay, mux logical streams, UDP sessions.
    Relay,
    /// Shutdown sequence, drain, port release.
    Shutdown,
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Stage::Config => "config",
            Stage::ListenerLimit => "listener-limit",
            Stage::HandshakeFallback => "handshake-fallback",
            Stage::Dns => "dns",
            Stage::Route => "route",
            Stage::Dial => "dial",
            Stage::Relay => "relay",
            Stage::Shutdown => "shutdown",
        };
        f.write_str(name)
    }
}

/// Error class of a diagnostics log site (closed set).
///
/// Derived from the error value by [`ErrorClass::of_proxy`] and friends; the
/// matches below must stay exhaustive over the crate-owned error enums so a
/// newly added variant fails to compile until classified. Malformed or
/// protocol-violating peer input has no dedicated class and lands in
/// [`ErrorClass::Internal`] (unexpected input from the server's point of
/// view). `NoRoute` and `Limit` are declared by their log sites directly —
/// no error value carries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    /// The remote endpoint refused the connection.
    Refused,
    /// A deadline expired.
    Timeout,
    /// The network path is unreachable.
    Unreachable,
    /// TLS/REALITY/VLESS authentication or certificate verification failed.
    TlsAuth,
    /// Address resolution failed.
    DnsFail,
    /// No matching route (and no default outbound).
    NoRoute,
    /// A per-inbound limit rejected the connection.
    Limit,
    /// Everything else: malformed peer input, crypto failure, or unexpected.
    Internal,
}

impl std::fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            ErrorClass::Refused => "refused",
            ErrorClass::Timeout => "timeout",
            ErrorClass::Unreachable => "unreachable",
            ErrorClass::TlsAuth => "tls-auth",
            ErrorClass::DnsFail => "dns-fail",
            ErrorClass::NoRoute => "no-route",
            ErrorClass::Limit => "limit",
            ErrorClass::Internal => "internal",
        };
        f.write_str(name)
    }
}

impl ErrorClass {
    /// Classify by OS error kind. `ErrorKind` is `non_exhaustive` in std,
    /// so this one match keeps a catch-all arm by necessity; every
    /// crate-owned error enum below must not.
    pub fn of_io(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::ConnectionRefused => Self::Refused,
            std::io::ErrorKind::TimedOut => Self::Timeout,
            std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkDown => Self::Unreachable,
            _ => Self::Internal,
        }
    }

    /// Crypto failures are protocol-internal; every variant maps the same.
    pub fn of_crypto(_err: &xray_crypto::CryptoError) -> Self {
        // Crypto failures are protocol-internal; no dedicated class.
        Self::Internal
    }

    /// TLS errors: certificate failures are auth, timeouts stay timeouts,
    /// everything else is internal.
    pub fn of_tls(err: &xray_tls::TlsError) -> Self {
        match err {
            xray_tls::TlsError::CertificateError(_) => Self::TlsAuth,
            xray_tls::TlsError::Timeout => Self::Timeout,
            xray_tls::TlsError::Io(e) => Self::of_io(e),
            xray_tls::TlsError::InvalidRecord(_)
            | xray_tls::TlsError::SequenceNumberExhausted
            | xray_tls::TlsError::InvalidHandshake(_)
            | xray_tls::TlsError::BufferTooShort { .. }
            | xray_tls::TlsError::InvalidContentType(_)
            | xray_tls::TlsError::InvalidHandshakeType(_)
            | xray_tls::TlsError::CryptoError(_)
            | xray_tls::TlsError::DecryptionFailed => Self::Internal,
        }
    }

    /// REALITY errors: authentication and certificate verification are
    /// auth failures; timeouts surface through the I/O arm.
    pub fn of_reality(err: &xray_reality::RealityError) -> Self {
        match err {
            xray_reality::RealityError::AuthenticationFailed(_)
            | xray_reality::RealityError::CertificateVerificationFailed(_) => Self::TlsAuth,
            xray_reality::RealityError::Io(e) => Self::of_io(e),
            xray_reality::RealityError::Crypto(e) => Self::of_crypto(e),
            xray_reality::RealityError::Tls(e) => Self::of_tls(e),
            xray_reality::RealityError::InvalidSessionId
            | xray_reality::RealityError::SessionExpired { .. }
            | xray_reality::RealityError::InvalidShortId
            | xray_reality::RealityError::ClientVersionOutOfRange { .. }
            | xray_reality::RealityError::ServerNameMismatch { .. }
            | xray_reality::RealityError::FallbackFailed(_)
            | xray_reality::RealityError::HandshakeFailed(_)
            | xray_reality::RealityError::InvalidPublicKey
            | xray_reality::RealityError::InvalidPrivateKey
            | xray_reality::RealityError::Config(_) => Self::Internal,
        }
    }

    /// VLESS errors: authentication failures are the auth class; malformed
    /// or protocol-violating peer input is internal.
    pub fn of_vless(err: &xray_vless::VlessError) -> Self {
        match err {
            xray_vless::VlessError::AuthenticationFailed
            | xray_vless::VlessError::Authentication(_) => Self::TlsAuth,
            xray_vless::VlessError::Io(e) => Self::of_io(e),
            xray_vless::VlessError::InvalidVersion(_)
            | xray_vless::VlessError::InvalidUuid
            | xray_vless::VlessError::InvalidCommand(_)
            | xray_vless::VlessError::InvalidAddressType(_)
            | xray_vless::VlessError::InvalidAddress(_)
            | xray_vless::VlessError::DatagramTooLarge(_)
            | xray_vless::VlessError::InvalidMuxStatus(_)
            | xray_vless::VlessError::InvalidMuxNetwork(_)
            | xray_vless::VlessError::MuxMetadataTooLarge(_)
            | xray_vless::VlessError::MuxChunkTooLarge(_)
            | xray_vless::VlessError::MuxMissingTarget
            | xray_vless::VlessError::MuxPacketEof(_)
            | xray_vless::VlessError::BufferTooShort { .. }
            | xray_vless::VlessError::Protocol(_)
            | xray_vless::VlessError::UnsupportedFlow(_) => Self::Internal,
        }
    }

    /// Transport errors: resolution failures are DNS, timeouts stay
    /// timeouts, accept failures classify by their OS source.
    pub fn of_transport(err: &xray_transport::TransportError) -> Self {
        match err {
            xray_transport::TransportError::Timeout => Self::Timeout,
            xray_transport::TransportError::AddressResolutionFailed(_) => Self::DnsFail,
            xray_transport::TransportError::AcceptFailed { source } => Self::of_io(source),
            xray_transport::TransportError::Io(e) => Self::of_io(e),
            xray_transport::TransportError::ConnectionFailed(_)
            | xray_transport::TransportError::BindFailed(_)
            | xray_transport::TransportError::ListenFailed(_)
            | xray_transport::TransportError::InvalidInput(_)
            | xray_transport::TransportError::HttpHead(_) => Self::Internal,
        }
    }

    /// Aggregate one layer's error through its own classifier.
    pub fn of_layer(err: &LayerError) -> Self {
        match err {
            LayerError::Crypto(e) => Self::of_crypto(e),
            LayerError::Tls(e) => Self::of_tls(e),
            LayerError::Reality(e) => Self::of_reality(e),
            LayerError::Transport(e) => Self::of_transport(e),
            LayerError::Vless(e) => Self::of_vless(e),
        }
    }

    /// Classify a proxy-domain error (the aggregated layers included).
    /// String-payload variants carry no machine-readable kind and land in
    /// [`ErrorClass::Internal`]; log sites that know better classify the
    /// original error before wrapping. [`ProxyError::context`] keeps the
    /// inner error's class instead of taking that loss.
    pub fn of_proxy(err: &ProxyError) -> Self {
        match err {
            ProxyError::Timeout => Self::Timeout,
            ProxyError::SocksReply(3 | 4) => Self::Unreachable,
            ProxyError::SocksReply(5) => Self::Refused,
            ProxyError::SocksReply(6) => Self::Timeout,
            ProxyError::SocksReply(_) => Self::Internal,
            ProxyError::Io(e) => Self::of_io(e),
            ProxyError::Layer(e) => Self::of_layer(e),
            ProxyError::Context { source, .. } => Self::of_proxy(source),
            // String payloads carry no machine-readable kind.
            ProxyError::Config(_)
            | ProxyError::Outbound(_)
            | ProxyError::Protocol(_)
            | ProxyError::Connection(_) => Self::Internal,
        }
    }
}
