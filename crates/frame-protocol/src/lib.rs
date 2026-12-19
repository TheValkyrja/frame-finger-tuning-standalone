//! Portable formats shared by the headset, PC relay and installers.
#![forbid(unsafe_code)]
pub mod ipc;
pub mod manifest;
pub mod pairing;
pub mod peer;
pub mod stream;
pub mod task;

use std::fmt;

/// Never retain input bytes or serde diagnostics in a printable error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidJson,
    InvalidLength,
    InvalidMagic,
    InvalidField,
    InvalidPath,
    DuplicatePath,
    UnsupportedVersion,
    TokenMismatch,
}
impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "protocol error: {self:?}")
    }
}
impl std::error::Error for ProtocolError {}
impl From<serde_json::Error> for ProtocolError {
    fn from(_: serde_json::Error) -> Self {
        Self::InvalidJson
    }
}
pub type Result<T> = std::result::Result<T, ProtocolError>;

fn lowercase_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && !s.chars().any(char::is_control)
}
