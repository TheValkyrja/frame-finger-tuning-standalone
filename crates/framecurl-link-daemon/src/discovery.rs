//! Multi-tier headset address discovery:
//! 1. SteamVR `remote_connections.txt` (recent Frame broadcasts)
//! 2. `peer.host_cache` (optional; may be None after USB direct pairing)
//! 3. OS mDNS / `.local` hostname resolution (`peer.hostname` + fallback Frame names)
use frame_protocol::peer::{
    is_valid_private_ipv4, valid_local_hostname, valid_port, PeerConfigV2,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
};

pub trait DiscoverySources {
    fn remote_connections_tail(&self) -> Option<String>;
    fn resolve_hostname(&self, hostname: &str, port: u16) -> Vec<Ipv4Addr>;
}

pub struct SystemDiscovery {
    openvr_paths_file: PathBuf,
}

impl SystemDiscovery {
    pub fn from_local_appdata() -> Option<Self> {
        let base = std::env::var_os("LOCALAPPDATA")?;
        Some(Self {
            openvr_paths_file: PathBuf::from(base).join("openvr/openvrpaths.vrpath"),
        })
    }

    pub fn openvr_log_dir(&self) -> Option<PathBuf> {
        let json: serde_json::Value =
            serde_json::from_reader(File::open(&self.openvr_paths_file).ok()?).ok()?;
        let path = Path::new(json["log"][0].as_str()?);
        if !path.is_absolute() || path.to_string_lossy().starts_with(r"\\") {
            return None;
        }
        Some(path.to_path_buf())
    }
}

impl DiscoverySources for SystemDiscovery {
    fn remote_connections_tail(&self) -> Option<String> {
        let log_dir = self.openvr_log_dir()?;
        let mut f = File::open(log_dir.join("remote_connections.txt")).ok()?;
        let len = f.metadata().ok()?.len();
        let start = len.saturating_sub(256 * 1024);
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut bytes = Vec::new();
        f.take(256 * 1024).read_to_end(&mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn resolve_hostname(&self, hostname: &str, port: u16) -> Vec<Ipv4Addr> {
        let mut out = Vec::new();
        if let Ok(iter) = (hostname, port).to_socket_addrs() {
            for addr in iter.take(8) {
                if let IpAddr::V4(ip) = addr.ip() {
                    if is_valid_private_ipv4(ip) && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        out
    }
}

fn is_frame_client_name(s: &str) -> bool {
    let n = s.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "frame" | "steam frame" | "steamframe" | "steam-frame"
    ) || ["frame-", "steamframe-", "steam-frame-", "steam frame "]
        .iter()
        .any(|prefix| {
            n.strip_prefix(prefix).is_some_and(|tail| {
                !tail.is_empty()
                    && tail.len() <= 32
                    && tail
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || x == b'-')
            })
        })
}

pub fn parse_broadcast_line(line: &str) -> Option<Ipv4Addr> {
    let (_, body) = line.split_once("] Received broadcast message from client ")?;
    let (client, addr) = body.rsplit_once("): ")?;
    let (_, name) = client.split_once(" (")?;
    if !is_frame_client_name(name) {
        return None;
    }
    match addr.trim().parse::<SocketAddr>().ok()? {
        SocketAddr::V4(a) if a.port() > 0 && is_valid_private_ipv4(*a.ip()) => Some(*a.ip()),
        _ => None,
    }
}

fn push_unique(out: &mut Vec<SocketAddr>, ip: Ipv4Addr, port: u16) {
    if is_valid_private_ipv4(ip) && valid_port(port) {
        let addr = SocketAddr::from((ip, port));
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
}

/// Build ordered, deduplicated private IPv4 candidates according to v2.0 priority:
/// 1. `remote_connections.txt` (newest Frame broadcasts first)
/// 2. `peer.host_cache` (optional)
/// 3. `peer.hostname` + fallback `.local` names
pub fn resolve_candidates(
    peer: &PeerConfigV2,
    sources: &dyn DiscoverySources,
    preferred: Option<SocketAddr>,
    allow_mdns: bool,
) -> Vec<SocketAddr> {
    let port = peer.port;
    if !valid_port(port) {
        return Vec::new();
    }

    let mut out = Vec::new();

    if let Some(SocketAddr::V4(addr)) = preferred {
        if addr.port() == port {
            push_unique(&mut out, *addr.ip(), port);
        }
    }

    // Priority 1: SteamVR remote_connections.txt (newest first).
    if let Some(tail) = sources.remote_connections_tail() {
        for ip in tail.lines().rev().filter_map(parse_broadcast_line) {
            push_unique(&mut out, ip, port);
            if out.len() >= 8 {
                break;
            }
        }
    }

    // Priority 2: Cached IPv4 from previous session (may be None after USB direct pairing).
    if let Some(ip) = peer.host_cache {
        push_unique(&mut out, ip, port);
    }

    // Priority 3: mDNS / OS `.local` resolution (always attempted if no IP found yet).
    if allow_mdns || out.is_empty() {
        let mut names: Vec<String> = Vec::new();
        if let Some(h) = peer.hostname.as_deref() {
            if valid_local_hostname(h) {
                names.push(h.to_ascii_lowercase());
            }
        }
        for fallback in [
            "steamframe.local",
            "frame.local",
            "steam-frame.local",
        ] {
            if !names.iter().any(|n| n == fallback) {
                names.push(fallback.to_owned());
            }
        }
        for name in names {
            for ip in sources.resolve_hostname(&name, port) {
                push_unique(&mut out, ip, port);
            }
        }
    }

    out.truncate(12);
    out
}
