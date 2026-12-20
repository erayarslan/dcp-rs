use std::fmt;
use thiserror::Error;

/// Memcached / Couchbase binary protocol response status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    Success,
    KeyNotFound,
    KeyExists,
    ValueTooBig,
    InvalidArguments,
    ItemNotStored,
    IncrDecrNonNumeric,
    NotMyVBucket,
    NoBucket,
    AuthStale,
    AuthError,
    AuthContinue,
    RangeError,
    Rollback,
    NoAccess,
    NotInitialized,
    UnknownCommand,
    OutOfMemory,
    NotSupported,
    InternalError,
    Busy,
    TemporaryFailure,
    UnknownCollection,
    NoCollectionsManifest,
    CannotApplyCollectionsManifest,
    CollectionsManifestIsAhead,
    UnknownScope,
    Unknown(u16),
}

impl From<u16> for Status {
    fn from(code: u16) -> Self {
        match code {
            0x0000 => Self::Success,
            0x0001 => Self::KeyNotFound,
            0x0002 => Self::KeyExists,
            0x0003 => Self::ValueTooBig,
            0x0004 => Self::InvalidArguments,
            0x0005 => Self::ItemNotStored,
            0x0006 => Self::IncrDecrNonNumeric,
            0x0007 => Self::NotMyVBucket,
            0x0008 => Self::NoBucket,
            0x001f => Self::AuthStale,
            0x0020 => Self::AuthError,
            0x0021 => Self::AuthContinue,
            0x0022 => Self::RangeError,
            0x0023 => Self::Rollback,
            0x0024 => Self::NoAccess,
            0x0025 => Self::NotInitialized,
            0x0081 => Self::UnknownCommand,
            0x0082 => Self::OutOfMemory,
            0x0083 => Self::NotSupported,
            0x0084 => Self::InternalError,
            0x0085 => Self::Busy,
            0x0086 => Self::TemporaryFailure,
            0x0088 => Self::UnknownCollection,
            0x0089 => Self::NoCollectionsManifest,
            0x008a => Self::CannotApplyCollectionsManifest,
            0x008b => Self::CollectionsManifestIsAhead,
            0x008c => Self::UnknownScope,
            other => Self::Unknown(other),
        }
    }
}

impl From<Status> for u16 {
    fn from(status: Status) -> Self {
        match status {
            Status::Success => 0x0000,
            Status::KeyNotFound => 0x0001,
            Status::KeyExists => 0x0002,
            Status::ValueTooBig => 0x0003,
            Status::InvalidArguments => 0x0004,
            Status::ItemNotStored => 0x0005,
            Status::IncrDecrNonNumeric => 0x0006,
            Status::NotMyVBucket => 0x0007,
            Status::NoBucket => 0x0008,
            Status::AuthStale => 0x001f,
            Status::AuthError => 0x0020,
            Status::AuthContinue => 0x0021,
            Status::RangeError => 0x0022,
            Status::Rollback => 0x0023,
            Status::NoAccess => 0x0024,
            Status::NotInitialized => 0x0025,
            Status::UnknownCommand => 0x0081,
            Status::OutOfMemory => 0x0082,
            Status::NotSupported => 0x0083,
            Status::InternalError => 0x0084,
            Status::Busy => 0x0085,
            Status::TemporaryFailure => 0x0086,
            Status::UnknownCollection => 0x0088,
            Status::NoCollectionsManifest => 0x0089,
            Status::CannotApplyCollectionsManifest => 0x008a,
            Status::CollectionsManifestIsAhead => 0x008b,
            Status::UnknownScope => 0x008c,
            Status::Unknown(code) => code,
        }
    }
}

impl Status {
    /// Returns the raw 16-bit memcached status code.
    pub fn as_u16(self) -> u16 {
        u16::from(self)
    }

    /// Returns true when status is `Success` (`0x0000`).
    pub fn is_success(self) -> bool {
        self == Self::Success
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (0x{:04x})", self.as_u16())
    }
}

/// Errors produced by the Couchbase DCP client.
#[derive(Debug, Error)]
pub enum DcpError {
    /// Underlying network or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid client configuration.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Wire protocol framing, decoding, or unexpected response error.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Non-zero status code returned by Couchbase Server.
    #[error("server returned {status} for command 0x{command:02x}: {message}")]
    ServerStatus {
        command: u8,
        status: Status,
        message: String,
    },

    /// SASL authentication failure.
    #[error("authentication failed: {0}")]
    Authentication(String),

    /// Server requested a vBucket sequence rollback before streaming can resume.
    #[error("vbucket {vbucket} requires rollback to seqno {rollback_seqno}")]
    Rollback { vbucket: u16, rollback_seqno: u64 },

    /// TLS configuration or handshake error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Snappy payload decompression error.
    #[error("decompression error: {0}")]
    Decompression(String),

    /// Error returned by the user-provided event listener.
    #[error("listener error: {0}")]
    Listener(String),

    /// Connection or stream was closed.
    #[error("DCP client closed")]
    Closed,
}

/// Convenience result alias for `dcp-rs`.
pub type Result<T> = std::result::Result<T, DcpError>;
