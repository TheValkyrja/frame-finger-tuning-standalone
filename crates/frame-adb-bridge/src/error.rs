use std::fmt;

/// Structured error codes that never embed remote stdout, secrets, or keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbError {
    InvalidSerial,
    InvalidInput(&'static str),
    AdbUnavailable,
    CommandFailed { step: &'static str, code: Option<i32> },
    TaskRunnerRejected(String),
    OutputTooLarge,
    NotNativeFrameHost { reason: &'static str },
    BundleVerificationFailed(&'static str),
    RemoteHashMismatch,
    InvalidPairingResponse,
    Protocol(frame_protocol::ProtocolError),
    RandomFailed,
    Io(&'static str),
}

impl fmt::Display for AdbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSerial => write!(f, "invalid USB ADB serial"),
            Self::InvalidInput(field) => write!(f, "invalid input: {field}"),
            Self::AdbUnavailable => write!(f, "adb executable unavailable"),
            Self::CommandFailed { step, code } => match code {
                Some(rc) => write!(f, "adb step '{step}' failed (rc={rc})"),
                None => write!(f, "adb step '{step}' terminated unexpectedly"),
            },
            Self::TaskRunnerRejected(code) => {
                write!(f, "headset task runner rejected operation ({code})")
            }
            Self::OutputTooLarge => write!(f, "adb command output exceeded safety bound"),
            Self::NotNativeFrameHost { reason } => {
                write!(f, "target is not a native Steam Frame Linux host ({reason})")
            }
            Self::BundleVerificationFailed(reason) => {
                write!(f, "bundle signature/integrity verification failed ({reason})")
            }
            Self::RemoteHashMismatch => write!(f, "remote pushed archive SHA-256 mismatch"),
            Self::InvalidPairingResponse => write!(f, "invalid USB direct-pairing response"),
            Self::Protocol(err) => write!(f, "{err}"),
            Self::RandomFailed => write!(f, "CSPRNG failure"),
            Self::Io(step) => write!(f, "local I/O error during '{step}'"),
        }
    }
}

impl std::error::Error for AdbError {}

impl From<frame_protocol::ProtocolError> for AdbError {
    fn from(value: frame_protocol::ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

pub type Result<T> = std::result::Result<T, AdbError>;
