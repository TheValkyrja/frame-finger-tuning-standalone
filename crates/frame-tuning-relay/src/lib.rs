mod frames;
#[cfg(target_os = "linux")]
mod linux;
mod service;
mod storage;
use frame_protocol::{
    ipc::{
        RelayIpcRequest as Request, RelayIpcResponse as Response, RelayStatusSnapshot, MAX_LINE_LEN,
    },
    peer::*,
    stream::*,
};
pub use frames::{Driver, Frames, Packet};
use ring::rand::{SecureRandom, SystemRandom};
pub use service::Relay;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use storage::{Device, Store};
use zeroize::Zeroizing;
type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::Error::other("invalid relay state")
}
fn clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn hex(id: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in id {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub trait Host: Send + Sync + 'static {
    fn session(&self) -> Option<u32>;
    fn permitted(&self, ip: Ipv4Addr) -> bool;
    fn driver(&self) -> Driver;
    fn now_ns(&self) -> u64;
    fn uid(&self) -> u32;
}
pub trait Input {
    fn packet(&self, buf: &mut [u8; 1009]) -> Result<(usize, u32, i32)>;
}
pub fn addresses(log: &str) -> Vec<Ipv4Addr> {
    let Some((_, block)) = log.rsplit_once("UDPServerAddresses:") else {
        return vec![];
    };
    let mut out = vec![];
    for line in block.lines().take(18) {
        if line.trim().is_empty() {
            continue;
        }
        let s = line
            .split_once("] - ")
            .map_or(line, |(_, v)| v)
            .trim()
            .trim_end_matches('*')
            .trim();
        match s.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) if is_valid_private_ipv4(ip) => out.push(ip),
            Ok(_) => (),
            Err(_) => break,
        }
    }
    out
}
#[cfg(target_os = "linux")]
pub fn serve(home: &Path) -> Result<()> {
    linux::serve(home)
}
#[cfg(not(target_os = "linux"))]
pub fn serve(_: &Path) -> Result<()> {
    Err(invalid())
}

pub fn direct_pair(home: &Path, mut input: impl Read, mut output: impl Write) -> Result<()> {
    use serde::{Deserialize, Serialize};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pair {
        #[serde(default)]
        paired_via: Option<PairedVia>,
        pc_name: String,
        peer_id: String,
    }
    #[derive(Serialize)]
    struct Reply<'a> {
        id: &'a str,
        key: &'a [u8; 32],
        cert_der: &'a [u8],
        port: u16,
        hostname: &'a str,
    }
    let line = line(&mut input)?;
    let pair: Pair = serde_json::from_slice(&line).map_err(|_| invalid())?;
    Request::DirectPairUsb {
        pc_name: pair.pc_name.clone(),
        peer_id: pair.peer_id.clone(),
    }
    .encode_line()
    .map_err(|_| invalid())?;
    let store = Store::open(home)?;
    let device = store.device()?;
    let mut key = Zeroizing::new([0; 32]);
    SystemRandom::new().fill(&mut *key).map_err(|_| invalid())?;
    let via = pair.paired_via.unwrap_or(PairedVia::UsbAdb);
    if via == PairedVia::WirelessSas {
        return Err(invalid());
    }
    store.issue(&pair.peer_id, &pair.pc_name, &mut key, via)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(20000));
    serde_json::to_writer(
        &mut *bytes,
        &Reply {
            id: &pair.peer_id,
            key: &key,
            cert_der: &device.der,
            port: device.port,
            hostname: &device.hostname,
        },
    )
    .map_err(|_| invalid())?;
    bytes.push(b'\n');
    if bytes.len() > 20000 {
        return Err(invalid());
    }
    output.write_all(&bytes)?;
    output.flush()
}
/// Local-only compensation. No peer secrets or caller-provided paths in argv.
pub fn revoke_local(home: &Path, mut input: impl Read, mut output: impl Write) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Revoke {
        peer_id: String,
    }
    let req: Revoke = serde_json::from_slice(&line(&mut input)?).map_err(|_| invalid())?;
    if !valid_peer_id(&req.peer_id) {
        return Err(invalid());
    }
    Store::open(home)?.revoke(&req.peer_id)?;
    output.write_all(b"{\"revoked\":true}\n")?;
    output.flush()
}
fn line(input: &mut impl Read) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    while buf.len() < MAX_LINE_LEN {
        let mut b = [0];
        input.read_exact(&mut b)?;
        buf.push(b[0]);
        if b[0] == b'\n' {
            return Ok(buf);
        }
    }
    Err(invalid())
}
#[cfg(test)]
mod tests;
