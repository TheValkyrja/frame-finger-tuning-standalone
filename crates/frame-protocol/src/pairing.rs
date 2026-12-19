use crate::{
    lowercase_hex,
    peer::{valid_local_hostname, valid_peer_id, valid_port},
    valid_name, ProtocolError as Error, Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_FRAME_LEN: usize = 16384;
pub const COMMIT_LABEL: &[u8] = b"FCP1-COMMIT-v2";
pub const TRANSCRIPT_LABEL: &[u8] = b"FCP1-TRANSCRIPT-v2";
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-framecurl-pair-v2";
pub const SAS_LABEL: &[u8] = b"FCP1-SAS-v2";
pub const KC_LABEL: &[u8] = b"FCP1-KC-v2";
pub const PC_CONFIRM_LABEL: &[u8] = b"FCP1-PC-CONFIRM-v2";
pub const GRANT_LABEL: &[u8] = b"FCP1-GRANT-v2";
pub const PERSISTED_LABEL: &[u8] = b"FCP1-PERSISTED-v2";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Fcp1Message {
    #[serde(rename = "FCP1_START")]
    Start {
        proto_ver: u16,
        role: String,
        pc_name: String,
        peer_id: String,
    },
    #[serde(rename = "FCP1_COMMIT")]
    Commit {
        proto_ver: u16,
        role: String,
        session_id: String,
        frame_name: String,
        commit: String,
    },
    #[serde(rename = "FCP1_PC_NONCE")]
    PcNonce {
        session_id: String,
        pc_nonce: String,
    },
    #[serde(rename = "FCP1_REVEAL")]
    Reveal {
        session_id: String,
        frame_nonce: String,
    },
    #[serde(rename = "FCP1_PC_CONFIRM")]
    PcConfirm { session_id: String, mac_pc: String },
    #[serde(rename = "FCP1_GRANT")]
    Grant {
        session_id: String,
        key: String,
        stream_port: u16,
        hostname: String,
        mac_frame: String,
    },
    #[serde(rename = "FCP1_PERSISTED")]
    Persisted { session_id: String, mac_ack: String },
    #[serde(rename = "FCP1_DONE")]
    Done { session_id: String },
    #[serde(rename = "FCP1_ABORT")]
    Abort { reason: String },
}

impl Drop for Fcp1Message {
    fn drop(&mut self) {
        match self {
            Self::PcNonce { pc_nonce, .. } => pc_nonce.zeroize(),
            Self::Reveal { frame_nonce, .. } => frame_nonce.zeroize(),
            Self::Grant { key, .. } => key.zeroize(),
            _ => {}
        }
    }
}
impl Fcp1Message {
    pub fn validate(&self) -> Result<()> {
        let valid = match self {
            Self::Start {
                proto_ver,
                role,
                pc_name,
                peer_id,
            } => *proto_ver == 2 && role == "pc" && valid_name(pc_name) && valid_peer_id(peer_id),
            Self::Commit {
                proto_ver,
                role,
                session_id,
                frame_name,
                commit,
            } => {
                *proto_ver == 2
                    && role == "frame"
                    && valid_peer_id(session_id)
                    && valid_name(frame_name)
                    && lowercase_hex(commit, 64)
            }
            Self::PcNonce {
                session_id,
                pc_nonce: value,
            }
            | Self::Reveal {
                session_id,
                frame_nonce: value,
            }
            | Self::PcConfirm {
                session_id,
                mac_pc: value,
            }
            | Self::Persisted {
                session_id,
                mac_ack: value,
            } => valid_peer_id(session_id) && lowercase_hex(value, 64),
            Self::Grant {
                session_id,
                key,
                stream_port,
                hostname,
                mac_frame,
            } => {
                valid_peer_id(session_id)
                    && lowercase_hex(key, 64)
                    && valid_port(*stream_port)
                    && (hostname.is_empty() || valid_local_hostname(hostname))
                    && lowercase_hex(mac_frame, 64)
            }
            Self::Done { session_id } => valid_peer_id(session_id),
            Self::Abort { reason } => valid_name(reason),
        };
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidField)
        }
    }
}

/// Encode one complete frame. The length excludes the four-byte prefix.
pub fn encode_frame(message: &Fcp1Message) -> Result<Zeroizing<Vec<u8>>> {
    message.validate()?;
    // Avoid leaving intermediate allocations containing secrets on growth.
    let mut out = Zeroizing::new(Vec::with_capacity(4 + MAX_FRAME_LEN));
    out.extend_from_slice(&[0; 4]);
    serde_json::to_writer(&mut *out, message)?;
    let len = out.len() - 4;
    if len > MAX_FRAME_LEN {
        return Err(Error::InvalidLength);
    }
    out[..4].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(out)
}

pub fn payload_len(prefix: [u8; 4]) -> Result<usize> {
    let n = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_FRAME_LEN).contains(&n) {
        return Err(Error::InvalidLength);
    }
    Ok(n)
}
pub fn decode_frame(bytes: &[u8]) -> Result<Fcp1Message> {
    let (prefix, json) = bytes.split_first_chunk::<4>().ok_or(Error::InvalidLength)?;
    if payload_len(*prefix)? != json.len() {
        return Err(Error::InvalidLength);
    }
    let msg: Fcp1Message = serde_json::from_slice(json)?;
    msg.validate()?;
    Ok(msg)
}

fn field(h: &mut Sha256, data: &[u8]) -> Result<()> {
    let n = u32::try_from(data.len()).map_err(|_| Error::InvalidLength)?;
    h.update(n.to_be_bytes());
    h.update(data);
    Ok(())
}

pub fn compute_commit(
    session_id: &[u8; 16],
    frame_cert_der: &[u8],
    frame_nonce: &[u8; 32],
    peer_id: &[u8; 16],
    pc_name: &str,
) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(COMMIT_LABEL);
    h.update(session_id);
    field(&mut h, frame_cert_der)?;
    h.update(frame_nonce);
    h.update(peer_id);
    field(&mut h, pc_name.as_bytes())?;
    Ok(h.finalize().into())
}

pub fn compute_transcript(
    session_id: &[u8; 16],
    frame_cert_der: &[u8],
    peer_id: &[u8; 16],
    pc_name: &str,
    frame_name: &str,
    frame_nonce: &[u8; 32],
    pc_nonce: &[u8; 32],
) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_LABEL);
    h.update(session_id);
    field(&mut h, frame_cert_der)?;
    h.update(peer_id);
    field(&mut h, pc_name.as_bytes())?;
    field(&mut h, frame_name.as_bytes())?;
    h.update(frame_nonce);
    h.update(pc_nonce);
    Ok(h.finalize().into())
}

pub fn format_sas_from_bytes(bytes: [u8; 4]) -> String {
    format!("{:06}", u32::from_be_bytes(bytes) % 1_000_000)
}
