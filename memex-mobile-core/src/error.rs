use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    InvalidInput(String),
    VersionMismatch(String),
    PairingExpired,
    PairingInvalid(String),
    Crypto(String),
    Replay(String),
    Locked,
    NotFound(String),
    Forbidden(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::InvalidInput(s) => write!(f, "invalid input: {s}"),
            CoreError::VersionMismatch(s) => write!(f, "version mismatch: {s}"),
            CoreError::PairingExpired => write!(f, "pairing expired"),
            CoreError::PairingInvalid(s) => write!(f, "pairing invalid: {s}"),
            CoreError::Crypto(s) => write!(f, "crypto error: {s}"),
            CoreError::Replay(s) => write!(f, "replay rejected: {s}"),
            CoreError::Locked => write!(f, "host locked"),
            CoreError::NotFound(s) => write!(f, "not found: {s}"),
            CoreError::Forbidden(s) => write!(f, "forbidden: {s}"),
        }
    }
}

impl std::error::Error for CoreError {}

pub type CoreResult<T> = Result<T, CoreError>;
