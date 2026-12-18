use crate::{
    peer::{valid_peer_id, HeadsetPeerEntry},
    stream::{Fct1Telemetry, TELEMETRY_STALE_MS},
    valid_name, ProtocolError as Error, Result,
};
use serde::{Deserialize, Serialize};

pub const SOCKET_NAME: &str = "frame-tuning-relay-ctl.sock";
pub const MAX_LINE_LEN: usize = 8192;
pub const REQUEST_TIMEOUT_MS: u64 = 250;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayIpcRequest {
    Status,
    ListPeers,
    OpenPairing {
        ttl_secs: u32,
        allow_replace: bool,
    },
    ClosePairing,
    ConfirmPairing {
        session_id: String,
        accept: bool,
    },
    SetPaused {
        paused: bool,
    },
    RevokePeer {
        peer_id: String,
    },
    /// Only for the authorized local USB bridge, never a network listener.
    DirectPairUsb {
        pc_name: String,
        peer_id: String,
    },
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingPairingView {
    pub session_id: String,
    pub pc_name: String,
    pub sas: String,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayStatusSnapshot {
    pub streaming: bool,
    pub peer_id: Option<String>,
    pub pc_name: Option<String>,
    pub paused: bool,
    pub pairing_open: bool,
    pub remaining_secs: u32,
    pub pending: Option<PendingPairingView>,
    pub telemetry: Option<Fct1Telemetry>,
    pub telemetry_age_ms: Option<u64>,
    pub telemetry_stale: bool,
}
impl RelayStatusSnapshot {
    pub fn set_telemetry(&mut self, sample: Option<(Fct1Telemetry, u64)>) {
        (self.telemetry, self.telemetry_age_ms) = sample.unzip();
        self.telemetry_stale = self
            .telemetry_age_ms
            .is_none_or(|age| age > TELEMETRY_STALE_MS);
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayIpcResponse {
    Ok,
    Status { snapshot: RelayStatusSnapshot },
    Peers { peers: Vec<HeadsetPeerEntry> },
    PairingOpened { port: u16 },
    Error { code: String },
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut b = serde_json::to_vec(value)?;
    b.push(b'\n');
    if b.len() > MAX_LINE_LEN {
        return Err(Error::InvalidLength);
    }
    Ok(b)
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_LINE_LEN {
        return Err(Error::InvalidLength);
    }
    let json = bytes.strip_suffix(b"\n").ok_or(Error::InvalidLength)?;
    if json.contains(&b'\n') || json.contains(&b'\r') {
        return Err(Error::InvalidJson);
    }
    Ok(serde_json::from_slice(json)?)
}

impl RelayIpcRequest {
    fn validate(&self) -> Result<()> {
        let valid = match self {
            Self::RevokePeer { peer_id } => valid_peer_id(peer_id),
            Self::ConfirmPairing { session_id, .. } => valid_peer_id(session_id),
            Self::DirectPairUsb { pc_name, peer_id } => {
                valid_name(pc_name) && valid_peer_id(peer_id)
            }
            Self::OpenPairing { ttl_secs, .. } => *ttl_secs > 0,
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidField)
        }
    }
    pub fn encode_line(&self) -> Result<Vec<u8>> {
        self.validate()?;
        encode(self)
    }
    pub fn decode_line(bytes: &[u8]) -> Result<Self> {
        let msg: Self = decode(bytes)?;
        msg.validate()?;
        Ok(msg)
    }
}
impl RelayIpcResponse {
    pub fn encode_line(&self) -> Result<Vec<u8>> {
        encode(self)
    }
    pub fn decode_line(bytes: &[u8]) -> Result<Self> {
        decode(bytes)
    }
}
