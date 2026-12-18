use crate::{ProtocolError as Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub const FCA1_LEN: usize = 52;
pub const FCA1_ACK: &[u8; 12] = b"FrameCurl-1\n";
pub const FCA2_LEN: usize = 64;
pub const FCA2_ACK_LEN: usize = 16;
pub const FC01_LEN: usize = 1992;
pub const FCC1_LEN: usize = 16;
pub const FCT1_LEN: usize = 36;
pub const FCS2_LEN: usize = 20 + FC01_LEN;
const _: () = assert!(FCT1_LEN == 36);
pub const CAP_CONTROL_FCC1: u32 = 1;
pub const CAP_TELEMETRY_FCT1: u32 = 2;
pub const CAP_DIRECT_RELAY: u32 = 4;
pub const TELEMETRY_INTERVAL_MS: u64 = 500;
pub const TELEMETRY_STALE_MS: u64 = 1500;

fn check(bytes: &[u8], len: usize, magic: &[u8]) -> Result<()> {
    if bytes.len() != len {
        return Err(Error::InvalidLength);
    }
    if !bytes.starts_with(magic) {
        return Err(Error::InvalidMagic);
    }
    Ok(())
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Error::InvalidLength)
}

#[derive(PartialEq, Eq)]
pub struct Fca1Hello {
    pub peer_id: [u8; 16],
    pub key: [u8; 32],
}
impl Drop for Fca1Hello {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl Fca1Hello {
    pub fn encode(&self) -> [u8; FCA1_LEN] {
        let mut b = [0; FCA1_LEN];
        b[..4].copy_from_slice(b"FCA1");
        b[4..20].copy_from_slice(&self.peer_id);
        b[20..].copy_from_slice(&self.key);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        check(b, FCA1_LEN, b"FCA1")?;
        Ok(Self {
            peer_id: array(&b[4..20])?,
            key: array(&b[20..])?,
        })
    }
}

#[derive(PartialEq, Eq)]
pub struct Fca2Hello {
    pub peer_id: [u8; 16],
    pub key: [u8; 32],
    pub caps: u32,
}
impl Drop for Fca2Hello {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
impl Fca2Hello {
    pub fn encode(&self) -> [u8; FCA2_LEN] {
        let mut b = [0; FCA2_LEN];
        b[..4].copy_from_slice(b"FCA2");
        b[4..20].copy_from_slice(&self.peer_id);
        b[20..52].copy_from_slice(&self.key);
        b[52..54].copy_from_slice(&2u16.to_le_bytes());
        b[54..58].copy_from_slice(&self.caps.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        check(b, FCA2_LEN, b"FCA2")?;
        if b[52..54] != [2, 0] {
            return Err(Error::UnsupportedVersion);
        }
        if b[58..] != [0; 6] {
            return Err(Error::InvalidField);
        }
        Ok(Self {
            peer_id: array(&b[4..20])?,
            key: array(&b[20..52])?,
            caps: u32::from_le_bytes(array(&b[54..58])?),
        })
    }
    pub fn negotiate(&self, server_caps: u32) -> Fca2Ack {
        Fca2Ack {
            negotiated_caps: self.caps & server_caps,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Fca2Ack {
    pub negotiated_caps: u32,
}
impl Fca2Ack {
    pub fn encode(&self) -> [u8; FCA2_ACK_LEN] {
        let mut b = [0; FCA2_ACK_LEN];
        b[..8].copy_from_slice(b"FC2ACK\0\0");
        b[8..10].copy_from_slice(&2u16.to_le_bytes());
        b[10..14].copy_from_slice(&self.negotiated_caps.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        check(b, FCA2_ACK_LEN, b"FC2ACK\0\0")?;
        if b[8..10] != [2, 0] {
            return Err(Error::UnsupportedVersion);
        }
        if b[14..] != [0; 2] {
            return Err(Error::InvalidField);
        }
        Ok(Self {
            negotiated_caps: u32::from_le_bytes(array(&b[10..14])?),
        })
    }
    pub fn downstream_len(&self, magic: &[u8; 4]) -> Result<usize> {
        match magic {
            b"FC01" => Ok(FC01_LEN),
            b"FCC1" if self.negotiated_caps & CAP_CONTROL_FCC1 != 0 => Ok(FCC1_LEN),
            _ => Err(Error::InvalidMagic),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fc01Header {
    pub mode: u8,
    pub flags: u8,
    pub timestamp: u16,
}
impl Fc01Header {
    pub fn timestamp_from_ms(ms: u64) -> u16 {
        (ms % 65535) as u16 + 1
    }
    pub fn validate(&self) -> Result<()> {
        if self.mode > 14 || self.mode & 3 == 3 || self.flags > 3 {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<[u8; 8]> {
        self.validate()?;
        let [lo, hi] = self.timestamp.to_le_bytes();
        Ok([b'F', b'C', b'0', b'1', self.mode, self.flags, lo, hi])
    }
    pub fn decode(header: &[u8]) -> Result<Self> {
        check(header, 8, b"FC01")?;
        let h = Self {
            mode: header[4],
            flags: header[5],
            timestamp: u16::from_le_bytes([header[6], header[7]]),
        };
        h.validate()?;
        Ok(h)
    }
}
pub fn validate_fc01(frame: &[u8]) -> Result<Fc01Header> {
    check(frame, FC01_LEN, b"FC01")?;
    Fc01Header::decode(&frame[..8])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlOpcode {
    PauseSync = 1,
    ResumeSync = 2,
    Keepalive = 3,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Fcc1Control {
    pub opcode: ControlOpcode,
    pub seq: u16,
    pub sent_monotonic_ms: u64,
}
impl Fcc1Control {
    pub fn encode(&self) -> [u8; FCC1_LEN] {
        let mut b = [0; FCC1_LEN];
        b[..4].copy_from_slice(b"FCC1");
        b[4] = self.opcode as u8;
        b[6..8].copy_from_slice(&self.seq.to_le_bytes());
        b[8..].copy_from_slice(&self.sent_monotonic_ms.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        check(b, FCC1_LEN, b"FCC1")?;
        if b[5] != 0 {
            return Err(Error::InvalidField);
        }
        let opcode = match b[4] {
            1 => ControlOpcode::PauseSync,
            2 => ControlOpcode::ResumeSync,
            3 => ControlOpcode::Keepalive,
            _ => return Err(Error::InvalidField),
        };
        Ok(Self {
            opcode,
            seq: u16::from_le_bytes(array(&b[6..8])?),
            sent_monotonic_ms: u64::from_le_bytes(array(&b[8..])?),
        })
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DriverState {
    Unknown = 0,
    Ready = 1,
    WaitingDriver = 2,
    UnsupportedApi = 3,
    UnsupportedLayout = 4,
    Paused = 5,
    RestoreFailed = 6,
}
impl TryFrom<u8> for DriverState {
    type Error = Error;
    fn try_from(n: u8) -> Result<Self> {
        use DriverState::*;
        [
            Unknown,
            Ready,
            WaitingDriver,
            UnsupportedApi,
            UnsupportedLayout,
            Paused,
            RestoreFailed,
        ]
        .get(n as usize)
        .copied()
        .ok_or(Error::InvalidField)
    }
}

pub const fn pack_version(major: u16, minor: u8, patch: u8) -> u32 {
    (major as u32) << 16 | (minor as u32) << 8 | patch as u32
}
pub const fn unpack_version(ver: u32) -> (u16, u8, u8) {
    ((ver >> 16) as u16, (ver >> 8) as u8, ver as u8)
}
pub fn steamvr_version(s: &str) -> Result<[u8; 12]> {
    if !s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(Error::InvalidField);
    }
    let mut result = [0; 12];
    let len = s.len().min(result.len());
    result[..len].copy_from_slice(&s.as_bytes()[..len]);
    Ok(result)
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Fct1Telemetry {
    pub driver_state: DriverState,
    pub received_mask: u8,
    pub synced_mask: u8,
    pub direct_relay: bool,
    pub paused_ack: bool,
    pub input_hz_x10: u16,
    pub output_hz_x10: u16,
    pub left_submit_hz_x10: u16,
    pub right_submit_hz_x10: u16,
    pub missed_window: u32,
    pub pc_addon_ver: u32,
    pub steamvr_ver: String,
}
impl Fct1Telemetry {
    pub fn encode(&self) -> Result<[u8; FCT1_LEN]> {
        if self.received_mask > 3 || self.synced_mask > 3 {
            return Err(Error::InvalidField);
        }
        let mut b = [0; FCT1_LEN];
        b[..4].copy_from_slice(b"FCT1");
        b[4] = self.driver_state as u8;
        b[5] = self.received_mask;
        b[6] = self.synced_mask;
        b[7] = u8::from(self.direct_relay) | u8::from(self.paused_ack) << 1;
        b[8..10].copy_from_slice(&self.input_hz_x10.to_le_bytes());
        b[10..12].copy_from_slice(&self.output_hz_x10.to_le_bytes());
        b[12..14].copy_from_slice(&self.left_submit_hz_x10.to_le_bytes());
        b[14..16].copy_from_slice(&self.right_submit_hz_x10.to_le_bytes());
        b[16..20].copy_from_slice(&self.missed_window.to_le_bytes());
        b[20..24].copy_from_slice(&self.pc_addon_ver.to_le_bytes());
        b[24..].copy_from_slice(&steamvr_version(&self.steamvr_ver)?);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        check(b, FCT1_LEN, b"FCT1")?;
        if b[5..8].iter().any(|&v| v > 3) {
            return Err(Error::InvalidField);
        }
        let version = std::str::from_utf8(&b[24..])
            .map_err(|_| Error::InvalidField)?
            .trim_end_matches('\0');
        steamvr_version(version)?;
        Ok(Self {
            driver_state: b[4].try_into()?,
            received_mask: b[5],
            synced_mask: b[6],
            direct_relay: b[7] & 1 != 0,
            paused_ack: b[7] & 2 != 0,
            input_hz_x10: u16::from_le_bytes(array(&b[8..10])?),
            output_hz_x10: u16::from_le_bytes(array(&b[10..12])?),
            left_submit_hz_x10: u16::from_le_bytes(array(&b[12..14])?),
            right_submit_hz_x10: u16::from_le_bytes(array(&b[14..16])?),
            missed_window: u32::from_le_bytes(array(&b[16..20])?),
            pc_addon_ver: u32::from_le_bytes(array(&b[20..24])?),
            steamvr_ver: version.to_owned(),
        })
    }
}

#[derive(PartialEq, Eq)]
pub struct Fcs2UdpEnvelope {
    pub session_token: [u8; 16],
    pub payload: [u8; FC01_LEN],
}
impl Drop for Fcs2UdpEnvelope {
    fn drop(&mut self) {
        self.session_token.zeroize();
    }
}
impl Fcs2UdpEnvelope {
    pub fn encode(&self) -> Result<[u8; FCS2_LEN]> {
        validate_fc01(&self.payload)?;
        let mut b = [0; FCS2_LEN];
        b[..4].copy_from_slice(b"FCS2");
        b[4..20].copy_from_slice(&self.session_token);
        b[20..].copy_from_slice(&self.payload);
        Ok(b)
    }
    pub fn decode(b: &[u8], expected: &[u8; 16]) -> Result<Self> {
        check(b, FCS2_LEN, b"FCS2")?;
        // Always consume all 16 bytes; prevent substitution with a short-circuit comparison.
        let mut diff = 0u8;
        for (&a, &b) in b[4..20].iter().zip(expected) {
            diff |= std::hint::black_box(a ^ b);
        }
        if diff != 0 {
            return Err(Error::TokenMismatch);
        }
        validate_fc01(&b[20..])?;
        Ok(Self {
            session_token: *expected,
            payload: array(&b[20..])?,
        })
    }
}
