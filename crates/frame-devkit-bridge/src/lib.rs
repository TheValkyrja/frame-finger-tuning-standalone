//! Explicit, short-lived SteamOS developer-host enrollment.
//! Discovery is read-only. Only with_session may submit a public key.
#![forbid(unsafe_code)]
mod discovery;
pub use discovery::discover;
#[cfg(windows)]
mod ssh;
#[cfg(windows)]
pub use ssh::with_session;

use frame_http::{read_response, Timed};
use frame_protocol::peer::is_valid_private_ipv4;
use serde_json::Value;
use std::{
    io::Write,
    net::Ipv4Addr,
    sync::RwLock,
    time::{Duration, Instant},
};

// SteamOS handles one request at a time, including the 30 s approval dialog.
static HTTP: RwLock<()> = RwLock::new(());
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Error {
    InvalidTarget,
    Busy,
    Unreachable,
    Timeout,
    SteamOffline,
    InvalidKey,
    Declined(String),
    PairingMode,
    InstallFailed,
    BadResponse,
    Uncertain,
    HostKeyChanged,
    Ssh,
    Local,
}
impl Error {
    pub fn message(&self) -> &'static str {
        match self {
            Self::InvalidTarget => "请选择受信任局域网内的 Steam Frame。",
            Self::Busy => "正在等待头显授权，请稍后重试。",
            Self::Unreachable => "无法连接开发主机服务，请检查网络和开发者设置。",
            Self::Timeout => "头显确认超时，请重新发起配对。",
            Self::SteamOffline => "请先在头显启动 Steam 客户端。",
            Self::InvalidKey => "头显拒绝了临时公钥格式。",
            Self::Declined(_) => "头显未批准此次开发主机授权。",
            Self::PairingMode => "请在头显的开发者设置中开启「配对新主机」。",
            Self::InstallFailed => "头显未能写入临时开发主机授权。",
            Self::BadResponse => "开发主机服务响应无效，已停止。",
            Self::Uncertain => "未收到完整授权结果。",
            Self::HostKeyChanged => "SSH 主机指纹已改变，已停止部署。请通过 USB 核实设备。",
            Self::Ssh => "无法建立已认证的 SSH 会话。",
            Self::Local => "无法创建临时授权或读取本机信任记录。",
        }
    }
}
pub const UNCLEAN: &str = "临时开发主机授权可能尚未自动清理，请在头显开发者设置中手动撤销。";
pub fn address(s: &str) -> Result<Ipv4Addr, Error> {
    s.trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| is_valid_private_ipv4(*ip))
        .ok_or(Error::InvalidTarget)
}
pub fn probe(ip: Ipv4Addr) -> Result<(), Error> {
    if !is_valid_private_ipv4(ip) {
        return Err(Error::InvalidTarget);
    }
    let _lock = HTTP.try_read().map_err(|_| Error::Busy)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let get = |path: &str, max| -> Result<Vec<u8>, Error> {
        let mut s = Timed::connect((ip, 32000).into(), deadline).map_err(|_| Error::Unreachable)?;
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: {ip}:32000\r\nConnection: close\r\n\r\n"
        )
        .map_err(|_| Error::Unreachable)?;
        let r = read_response(s, max).map_err(|_| Error::BadResponse)?;
        if r.status != 200 {
            return Err(Error::BadResponse);
        }
        Ok(r.body)
    };
    if get("/login-name", 256)? != b"steamos" {
        return Err(Error::InvalidTarget);
    }
    let info: Value = serde_json::from_slice(&get("/properties.json", 8192)?)
        .map_err(|_| Error::InvalidTarget)?;
    if info["login"] != "steamos"
        || info["txtvers"] != 1
        || !info["devkit1"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == "devkit-1"))
    {
        return Err(Error::InvalidTarget);
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn classify(status: u16, body: &[u8]) -> Result<(), Error> {
    match status {
        200 if body == b"Registered\n" => Ok(()),
        403 => {
            let v: Value = serde_json::from_slice(body).map_err(|_| Error::BadResponse)?;
            let diagnostic = v["error"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Error::BadResponse)?;
            let reason = diagnostic.to_ascii_lowercase();
            Err(if reason.contains("timeout") {
                Error::Timeout
            } else if reason.contains("pairing mode") {
                Error::PairingMode
            } else if reason.contains("steam is not running") {
                Error::SteamOffline
            } else if reason.contains("failed to write the ssh key") {
                Error::InvalidKey
            } else {
                // Never display control sequences, unrelated markup or an oversized body.
                let detail = diagnostic
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || " -_.".contains(*c))
                    .take(96)
                    .collect();
                Error::Declined(detail)
            })
        }
        500 if body.starts_with(b"install-ssh-key:") => Err(Error::InstallFailed),
        _ => Err(Error::BadResponse),
    }
}

#[cfg(any(windows, test))]
fn register(addr: std::net::SocketAddr, public: &str) -> Result<(), Error> {
    let _lock = HTTP.write().map_err(|_| Error::Busy)?;
    let mut socket = Timed::connect(addr, Instant::now() + Duration::from_secs(4))
        .map_err(|_| Error::Unreachable)?;
    socket.1 = Instant::now() + Duration::from_secs(50);
    let request=format!("POST /register HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{public}",public.len());
    socket
        .write_all(request.as_bytes())
        .map_err(|_| Error::Uncertain)?;
    let r = read_response(socket, 65536).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            Error::BadResponse
        } else {
            Error::Uncertain
        }
    })?;
    classify(r.status, &r.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read},
        net::TcpListener,
        thread,
    };
    fn exchange(status: u16, body: &str, len: usize) -> Result<(), Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: {len}\r\n\r\n{body}");
        let serve = thread::spawn(move || {
            let mut r = BufReader::new(listener.accept().unwrap().0);
            let mut size = None;
            loop {
                let mut l = String::new();
                assert!(r.read_line(&mut l).unwrap() > 0);
                if l == "\r\n" {
                    break;
                }
                assert!(!l.to_lowercase().contains("transfer-encoding"));
                if let Some(n) = l.strip_prefix("Content-Length: ") {
                    size = Some(n.trim().parse::<usize>().unwrap());
                }
            }
            let mut input = vec![0; size.unwrap()];
            r.read_exact(&mut input).unwrap();
            assert_eq!(input, b"ssh-rsa YWJj FrameFingerTuning-PC-12345678");
            assert_eq!(probe(Ipv4Addr::new(192, 168, 0, 1)), Err(Error::Busy));
            r.get_mut().write_all(response.as_bytes()).unwrap();
        });
        let res = register(addr, "ssh-rsa YWJj FrameFingerTuning-PC-12345678");
        serve.join().unwrap();
        res
    }
    #[test]
    fn devkit_http_classification() {
        assert_eq!(exchange(200, "Registered\n", 11), Ok(()));
        assert_eq!(exchange(200, "Registered", 10), Err(Error::BadResponse));
        for (s, e) in [
            ("Failed to write the ssh key", Error::InvalidKey),
            ("Steam is not running", Error::SteamOffline),
            ("timeout - Steam did not respond", Error::Timeout),
            ("denied", Error::Declined("denied".into())),
            ("not in pairing mode", Error::PairingMode),
        ] {
            let b = serde_json::json!({"error":s}).to_string();
            assert_eq!(exchange(403, &b, b.len()), Err(e));
        }
        let b = "install-ssh-key: failed";
        assert_eq!(exchange(500, b, b.len()), Err(Error::InstallFailed));
        for status in [201, 302, 503] {
            assert_eq!(exchange(status, "", 0), Err(Error::BadResponse))
        }
        assert_eq!(exchange(200, "", 65537), Err(Error::BadResponse));
        assert_eq!(exchange(200, "Reg", 11), Err(Error::Uncertain));
        for ip in ["127.0.0.1", "169.254.1.2", "8.8.8.8", "host.local"] {
            assert!(address(ip).is_err())
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn cleanup_removes_exact_line_by_stdin_only() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };
    let home = std::env::temp_dir().join(format!("devkit-clean-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    fs::create_dir(home.join(".ssh")).unwrap();
    let keys = home.join(".ssh/authorized_keys");
    let invoke = |blob: &str, tag: &str| {
        let program = include_str!("revoke.py");
        assert!(!program.contains('\'') && !program.contains(tag) && !program.contains(blob));
        let mut child = Command::new("python3")
            .args(["-B", "-c", program])
            .env("HOME", &home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(serde_json::json!([blob, tag]).to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let before=b"# custom\xff\r\nssh-rsa YWJj FrameFingerTuning-test\nssh-rsa ZGVm FrameFingerTuning-test\r\nssh-ed25519 Z2hp another";
    fs::write(&keys, before).unwrap();
    assert!(!invoke("YWJj", "FrameFingerTuning-wrong").status.success());
    assert_eq!(fs::read(&keys).unwrap(), before);
    let out = invoke("YWJj", "FrameFingerTuning-test");
    assert!(out.status.success());
    assert_eq!(out.stdout, b"removed\n");
    assert_eq!(
        fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read(&keys).unwrap(),
        b"# custom\xff\r\nssh-rsa ZGVm FrameFingerTuning-test\r\nssh-ed25519 Z2hp another"
    );
    fs::write(
        &keys,
        b"ssh-rsa YWJj FrameFingerTuning-test\nssh-rsa YWJj someone_else\n",
    )
    .unwrap();
    assert!(!invoke("YWJj", "FrameFingerTuning-test").status.success());
    assert_eq!(fs::read(&keys).unwrap(), b"ssh-rsa YWJj someone_else\n");
    fs::remove_file(keys).unwrap();
    fs::remove_dir(home.join(".ssh")).unwrap();
    fs::remove_dir(home).unwrap();
}
