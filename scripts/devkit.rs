//! SteamOS Devkit (:32000) mDNS discovery and ephemeral RSA-3072 enrollment.
//! Generates a fresh in-memory key per operation and removes only its exact
//! authorized_keys line via stdin before closing the SSH session.
use ring::rand::SecureRandom;
use russh::keys::{
    ssh_key::private::{KeypairData, RsaKeypair},
    PrivateKey,
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SERVICE: &str = "_steamos-devkit._tcp.local";
// SteamOS steamos-devkit-service uses a single-threaded TCPServer; serialize
// HTTP calls so probes never collide with an in-flight 30s approval dialog.
static HTTP: RwLock<()> = RwLock::new(());

pub const REVOKE_SCRIPT: &str = r#"import fcntl, json, os, stat, sys, tempfile
blob, tag = [v.encode("ascii") for v in json.load(sys.stdin)]
if not blob or not tag or not tag.startswith(b"FrameFingerTuning-"):
    sys.exit(2)
os.umask(0o077)
root = os.path.expanduser("~/.ssh")
if os.path.islink(root) or os.stat(root).st_uid != os.getuid():
    sys.exit(2)
path = os.path.join(root, "authorized_keys")
directory = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
fcntl.flock(directory, fcntl.LOCK_EX)
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
    fcntl.flock(source, fcntl.LOCK_EX)
    before = os.fstat(source.fileno())
    if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_size > 4194304:
        sys.exit(2)
    raw = source.read(4194305)
    if len(raw) != before.st_size:
        sys.exit(2)
    lines = raw.splitlines(keepends=True)
    kept = [line for line in lines if line.split()[:3] != [b"ssh-rsa", blob, tag]]
    if len(kept) != len(lines) - 1:
        sys.exit(3)
    fd, tmp = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(fd, 0o600)
            out.writelines(kept)
            out.flush()
            os.fsync(fd)
        current = os.stat(path, follow_symlinks=False)
        if not os.path.samestat(before, current) or current.st_mtime_ns != before.st_mtime_ns or current.st_size != before.st_size:
            sys.exit(4)
        os.replace(tmp, path)
        os.fsync(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
if any(blob in line.split() for line in kept):sys.exit(5)
print("removed")
"#;

pub struct OneTimeKey {
    pub key: Arc<PrivateKey>,
    pub line: Zeroizing<String>,
    pub tag: String,
    pub blob: String,
}

impl OneTimeKey {
    pub fn generate(host: &str) -> Result<Self, &'static str> {
        let mut suffix = [0u8; 4];
        ring::rand::SystemRandom::new()
            .fill(&mut suffix)
            .map_err(|_| "无法生成临时开发主机密钥。")?;
        let label: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(24)
            .collect();
        let tag = format!(
            "FrameFingerTuning-{}-{:08x}",
            if label.is_empty() { "PC" } else { &label },
            u32::from_be_bytes(suffix)
        );
        // SteamOS steamos-devkit-service.py strictly requires an "ssh-rsa " key
        // with a 3rd whitespace-free token and no trailing newline.
        let rsa =
            RsaKeypair::random(&mut rand::rng(), 3072).map_err(|_| "无法生成临时开发主机密钥。")?;
        let key = PrivateKey::new(KeypairData::from(rsa), tag.clone())
            .map_err(|_| "无法生成临时开发主机密钥。")?;
        let public = key
            .public_key()
            .to_openssh()
            .map_err(|_| "无法生成临时开发主机密钥。")?;
        let blob = public
            .split_ascii_whitespace()
            .nth(1)
            .ok_or("无法生成临时开发主机密钥。")?
            .to_owned();
        let line = Zeroizing::new(format!("ssh-rsa {blob} {tag}"));
        Ok(Self {
            key: Arc::new(key),
            line,
            tag,
            blob,
        })
    }
}

fn read_http(stream: TcpStream, deadline: Instant, max: usize) -> io::Result<(u16, Vec<u8>)> {
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    stream.set_read_timeout(Some(left()?))?;
    let mut reader = BufReader::new(stream);
    let mut header_budget = 16384usize;
    let mut read_line = |buf: &mut Vec<u8>| -> io::Result<String> {
        buf.clear();
        let n = (&mut reader)
            .take(header_budget as u64)
            .read_until(b'\n', buf)?;
        header_budget = header_budget.saturating_sub(n);
        if !buf.ends_with(b"\r\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf.truncate(n - 2);
        String::from_utf8(buf.clone()).map_err(|_| io::ErrorKind::InvalidData.into())
    };
    let mut scratch = Vec::new();
    let status_line = read_line(&mut scratch)?;
    let mut parts = status_line.split(' ');
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let code = parts
        .next()
        .and_then(|s| (s.len() == 3).then(|| s.parse::<u16>().ok()).flatten())
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut content_len = None;
    loop {
        let h = read_line(&mut scratch)?;
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
        if k.eq_ignore_ascii_case("content-length") {
            if content_len.is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            content_len = Some(
                v.trim()
                    .parse::<usize>()
                    .map_err(|_| io::ErrorKind::InvalidData)?,
            );
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    let mut body = Vec::new();
    if let Some(n) = content_len {
        if n > max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        body.resize(n, 0);
        reader.get_ref().set_read_timeout(Some(left()?))?;
        reader.read_exact(&mut body)?;
    } else {
        reader.get_ref().set_read_timeout(Some(left()?))?;
        reader.take(max as u64 + 1).read_to_end(&mut body)?;
        if body.len() > max {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok((code, body))
}

pub fn probe(ip: Ipv4Addr) -> bool {
    if !ip.is_private() {
        return false;
    }
    let Ok(_guard) = HTTP.try_read() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let get = |path: &str, max: usize| -> Option<Vec<u8>> {
        let rem = deadline.checked_duration_since(Instant::now())?;
        let mut s = TcpStream::connect_timeout(&(ip, 32000).into(), rem).ok()?;
        let _ = s.set_write_timeout(Some(rem));
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: {ip}:32000\r\nConnection: close\r\n\r\n"
        )
        .ok()?;
        let (code, body) = read_http(s, deadline, max).ok()?;
        (code == 200).then_some(body)
    };
    if get("/login-name", 256).as_deref() != Some(b"steamos") {
        return false;
    }
    let Some(raw) = get("/properties.json", 8192) else {
        return false;
    };
    serde_json::from_slice::<Value>(&raw).is_ok_and(|info| {
        info["login"] == "steamos"
            && info["txtvers"] == 1
            && info["devkit1"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "devkit-1"))
    })
}

fn classify_register(code: u16, body: &[u8]) -> Result<(), &'static str> {
    match code {
        200 if body == b"Registered\n" => Ok(()),
        403 => {
            let reason = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_ascii_lowercase))
                .unwrap_or_default();
            Err(if reason.contains("timeout") {
                "头显确认超时，请重新发起操作。"
            } else if reason.contains("pairing mode") {
                "请在头显开发者设置中开启「配对新主机」。"
            } else if reason.contains("steam is not running") {
                "请先在头显启动 Steam 客户端。"
            } else if reason.contains("failed to write") {
                "头显拒绝了临时公钥格式。"
            } else {
                "头显未批准此次开发主机授权。"
            })
        }
        500 => Err("头显未能写入临时开发主机授权。"),
        _ => Err("开发主机服务响应无效，已停止。"),
    }
}

#[derive(Debug, PartialEq)]
pub enum Approval {
    Approved,
    Declined(&'static str),
    Uncertain(&'static str),
}
fn approval(response: io::Result<(u16, Vec<u8>)>) -> Approval {
    match response {
        Ok((status, body)) => match classify_register(status, &body) {
            Ok(()) => Approval::Approved,
            Err(e)
                if status == 403
                    && serde_json::from_slice::<Value>(&body).is_ok_and(|v| {
                        v["error"].as_str().is_some_and(|s| {
                            let reason = s.trim().to_ascii_lowercase();
                            !reason.is_empty()
                                && !reason.contains("timeout")
                                && !reason.contains("failed to write")
                        })
                    }) =>
            {
                Approval::Declined(e)
            }
            Err(e) => Approval::Uncertain(e),
        },
        Err(_) => Approval::Uncertain("未收到完整开发主机授权结果。"),
    }
}
pub fn register(ip: Ipv4Addr, key_line: &str) -> Result<Approval, &'static str> {
    if !ip.is_private() {
        return Err(super::headset::INVALID);
    }
    let _guard = HTTP.write().map_err(|_| "正在等待头显授权，请稍后重试。")?;
    let deadline = Instant::now() + Duration::from_secs(50);
    let mut s = TcpStream::connect_timeout(&(ip, 32000).into(), Duration::from_secs(4))
        .map_err(|_| "无法连接开发主机服务，请确认头显已开启开发者模式。")?;
    let _ = s.set_write_timeout(Some(Duration::from_secs(4)));
    if write!(
        s,
        "POST /register HTTP/1.1\r\nHost: {ip}:32000\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{key_line}",
        key_line.len()
    ).is_err() {return Ok(Approval::Uncertain("未收到完整开发主机授权结果。"));}
    Ok(approval(read_http(s, deadline, 65536)))
}

fn mdns_query() -> Vec<u8> {
    let mut q = vec![0u8; 12];
    q[5] = 1;
    for label in SERVICE.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 12, 0x80, 1]);
    q
}

fn u16_at(data: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]))
}

fn dns_name(data: &[u8], cursor: &mut usize) -> Option<String> {
    let mut p = *cursor;
    let mut jumped = false;
    let mut labels = Vec::new();
    let mut total = 0usize;
    for _ in 0..64 {
        let n = *data.get(p)? as usize;
        if n & 0xc0 == 0xc0 {
            if !jumped {
                *cursor = p + 2;
                jumped = true;
            }
            let ptr = (u16_at(data, p)? & 0x3fff) as usize;
            if ptr >= p {
                return None;
            }
            p = ptr;
            continue;
        }
        if n > 63 {
            return None;
        }
        p += 1;
        if n == 0 {
            if !jumped {
                *cursor = p;
            }
            return Some(labels.join("."));
        }
        total += n + 1;
        if total > 255 {
            return None;
        }
        let s = std::str::from_utf8(data.get(p..p + n)?).ok()?;
        if s.chars().any(char::is_control) {
            return None;
        }
        labels.push(s.to_ascii_lowercase());
        p += n;
    }
    None
}

fn has_devkit_ptr(data: &[u8]) -> bool {
    let Some(flags) = u16_at(data, 2) else {
        return false;
    };
    if flags & 0x800f != 0x8000 {
        return false;
    }
    let mut p = 12;
    let Some(qd) = u16_at(data, 4) else {
        return false;
    };
    for _ in 0..qd.min(20) {
        if dns_name(data, &mut p).is_none() {
            return false;
        }
        p += 4;
    }
    let count = u16_at(data, 6).unwrap_or(0) as usize
        + u16_at(data, 8).unwrap_or(0) as usize
        + u16_at(data, 10).unwrap_or(0) as usize;
    for _ in 0..count.min(128) {
        let Some(owner) = dns_name(data, &mut p) else {
            return false;
        };
        let (Some(ty), Some(cls), Some(ttl_hi), Some(ttl_lo), Some(n)) = (
            u16_at(data, p),
            u16_at(data, p + 2),
            u16_at(data, p + 4),
            u16_at(data, p + 6),
            u16_at(data, p + 8),
        ) else {
            return false;
        };
        p += 10;
        let n = n as usize;
        if data.get(p..p + n).is_none() {
            return false;
        }
        if ty == 12 && (cls & 0x7fff) == 1 && owner == SERVICE && (ttl_hi | ttl_lo) > 0 {
            let mut end = p;
            if dns_name(data, &mut end)
                .is_some_and(|t| t.ends_with(&format!(".{SERVICE}")) && end == p + n)
            {
                return true;
            }
        }
        p += n;
    }
    false
}

pub fn discover() -> Vec<Ipv4Addr> {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let _ = sock.set_multicast_ttl_v4(1);
    if sock
        .send_to(&mdns_query(), (Ipv4Addr::new(224, 0, 0, 251), 5353))
        .is_err()
    {
        return Vec::new();
    }
    let deadline = Instant::now() + Duration::from_millis(1400);
    let mut senders = BTreeSet::new();
    let mut pkt = [0u8; 8192];
    while senders.len() < 8 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let _ = sock.set_read_timeout(Some(left));
        match sock.recv_from(&mut pkt) {
            Ok((n, SocketAddr::V4(src)))
                if src.port() == 5353 && src.ip().is_private() && has_devkit_ptr(&pkt[..n]) =>
            {
                senders.insert(*src.ip());
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    thread::scope(|s| {
        let jobs: Vec<_> = senders
            .into_iter()
            .map(|ip| s.spawn(move || probe(ip).then_some(ip)))
            .collect();
        jobs.into_iter()
            .filter_map(|j| j.join().ok().flatten())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ephemeral_key_matches_steamos_format() {
        let k = OneTimeKey::generate("My PC / 测试").unwrap();
        assert!(k.line.starts_with("ssh-rsa "));
        assert_eq!(k.line.split(' ').count(), 3);
        assert!(!k.line.contains(['\n', '\r', '\0']));
        assert!(k.tag.starts_with("FrameFingerTuning-"));
    }
    #[test]
    fn register_response_classification() {
        assert_eq!(classify_register(200, b"Registered\n"), Ok(()));
        assert!(classify_register(200, b"Registered").is_err());
        assert!(
            classify_register(403, br#"{"error":"timeout - Steam did not respond"}"#)
                .unwrap_err()
                .contains("超时")
        );
        assert!(
            classify_register(403, br#"{"error":"not in pairing mode"}"#)
                .unwrap_err()
                .contains("配对新主机")
        );
        assert!(
            classify_register(403, br#"{"error":"Steam is not running"}"#)
                .unwrap_err()
                .contains("Steam")
        );
        assert!(classify_register(500, b"install-ssh-key: fail").is_err());
    }
    #[test]
    fn mdns_ptr_filter_rejects_bad_packets() {
        let mut q = mdns_query();
        q[2] = 0x84;
        q[7] = 1;
        q.extend([
            192, 12, 0, 12, 0, 1, 0, 0, 0, 30, 0, 8, 5, b'f', b'r', b'a', b'm', b'e', 192, 12,
        ]);
        assert!(has_devkit_ptr(&q));
        q.pop();
        assert!(!has_devkit_ptr(&q));
    }
}

// The Devkit pin is public. Never copy the SSH password into this store.
pub fn pin_path(root: &std::path::Path, ip: Ipv4Addr) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    root.join(format!("devkit-{:x}.pin", Sha256::digest(ip.octets())))
}
pub fn pinned(path: &std::path::Path, saved: Option<String>) -> io::Result<Option<String>> {
    let data = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(saved),
        Ok(m) if m.is_file() && m.len() < 128 => std::fs::read_to_string(path)?,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    if !data.starts_with("SHA256:") || saved.is_some_and(|s| s != data) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(data))
}
pub fn remember(path: &std::path::Path, fp: &str) -> io::Result<()> {
    if let Some(old) = pinned(path, None)? {
        return if old == fp {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        };
    }
    std::fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let mut f = std::fs::File::create_new(path)?;
    f.write_all(fp.as_bytes())?;
    f.sync_all()
}
#[test]
fn approval_is_explicit() {
    assert_eq!(
        approval(Ok((200, b"Registered\n".to_vec()))),
        Approval::Approved
    );
    assert!(matches!(
        approval(Ok((403, br#"{"error":"denied"}"#.to_vec()))),
        Approval::Declined(_)
    ));
    assert!(matches!(
        approval(Ok((403, br#"{"error":"timeout"}"#.to_vec()))),
        Approval::Uncertain(_)
    ));
    for code in [200, 403, 500] {
        assert!(matches!(
            approval(Ok((code, vec![]))),
            Approval::Uncertain(_)
        ))
    }
    for kind in [
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionReset,
    ] {
        assert!(matches!(approval(Err(kind.into())), Approval::Uncertain(_)));
    }
}
#[test]
fn pins_reuse_saved_identity_and_fail_closed() {
    let addr = Ipv4Addr::LOCALHOST;
    let root = std::env::temp_dir().join(format!("pin-{}", std::process::id()));
    let path = pin_path(&root, addr);
    let fp = "SHA256:mock";
    assert_eq!(pinned(&path, Some(fp.into())).unwrap().as_deref(), Some(fp));
    remember(&path, fp).unwrap();
    assert_eq!(pinned(&path, None).unwrap().as_deref(), Some(fp));
    assert!(remember(&path, "SHA256:other").is_err());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(root).unwrap();
}
