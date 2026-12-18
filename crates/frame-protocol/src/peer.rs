use crate::{lowercase_hex, ProtocolError as Error, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use zeroize::Zeroize;

pub fn valid_peer_id(s: &str) -> bool {
    lowercase_hex(s, 32)
}
pub fn valid_local_hostname(s: &str) -> bool {
    s.len() <= 80
        && s.strip_suffix(".local").is_some_and(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn is_valid_private_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() && !ip.is_loopback()
}
pub fn valid_port(port: u16) -> bool {
    port >= 1024
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolHint {
    Fca1,
    Fca2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairedVia {
    WirelessSas,
    UsbAdb,
    LegacySsh,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct HeadsetPeerEntry {
    pub peer_id: String,
    pub pc_name: String,
    pub paired_via: PairedVia,
    pub created_unix_ms: u64,
    pub protocol_ver: u16,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerConfigV2 {
    pub version: u8,
    pub id: String,
    pub key: [u8; 32],
    pub cert_der: Vec<u8>,
    pub port: u16,
    pub hostname: Option<String>,
    pub host_cache: Option<Ipv4Addr>,
    pub protocol_hint: ProtocolHint,
    pub paired_via: PairedVia,
}

impl Zeroize for PeerConfigV2 {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.id.zeroize();
        self.cert_der.zeroize();
        self.hostname.zeroize();
        self.host_cache = None;
        self.port = 0;
    }
}

impl Drop for PeerConfigV2 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    id: String,
    key: [u8; 32],
    cert: Vec<u8>,
    port: u16,
    hostname: Option<String>,
    host: Ipv4Addr,
}
impl Drop for Legacy {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl PeerConfigV2 {
    /// Only the exact unversioned legacy schema may select implicit FCA1.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let peer = match serde_json::from_slice::<Self>(bytes) {
            Ok(p) => p,
            Err(_) => {
                let mut p: Legacy = serde_json::from_slice(bytes)?;
                Self {
                    version: 2,
                    id: std::mem::take(&mut p.id),
                    key: p.key,
                    cert_der: std::mem::take(&mut p.cert),
                    port: p.port,
                    hostname: p.hostname.take(),
                    host_cache: Some(p.host),
                    protocol_hint: ProtocolHint::Fca1,
                    paired_via: PairedVia::LegacySsh,
                }
            }
        };
        peer.validate()?;
        Ok(peer)
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != 2 {
            return Err(Error::UnsupportedVersion);
        }
        if !valid_peer_id(&self.id)
            || !(129..=8192).contains(&self.cert_der.len())
            || !valid_port(self.port)
            || self
                .hostname
                .as_deref()
                .is_some_and(|h| !h.is_empty() && !valid_local_hostname(h))
            || self.host_cache.is_some_and(|ip| !is_valid_private_ipv4(ip))
        {
            return Err(Error::InvalidField);
        }
        Ok(())
    }
}
