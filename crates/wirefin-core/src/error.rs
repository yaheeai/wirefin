//! Shared error definitions for Wirefin core crates.

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum CoreError {
    TruncatedFrame { expected: usize, actual: usize },
    UnsupportedLinkType(u32),
    InvalidPacket(String),
    Io(io::Error),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedFrame { expected, actual } => {
                write!(
                    f,
                    "truncated frame: expected {expected} bytes, got {actual}"
                )
            }
            Self::UnsupportedLinkType(dlt) => write!(f, "unsupported link type DLT={dlt}"),
            Self::InvalidPacket(msg) => write!(f, "invalid packet: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for CoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
