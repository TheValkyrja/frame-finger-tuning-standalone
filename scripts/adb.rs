//! Physical USB ADB transport for Steam Frame. Strictly rejects TCP/IP ADB,
//! emulators, unauthorized devices, and non-Steam-Frame Linux/Android hosts.
use std::{
    env,
    io::{Read, Write},
    net::Ipv4Addr,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc::Sender,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn valid_serial(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.starts_with("emulator-")
        && !s.contains(':')
        && !s.contains("._adb")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn find_adb() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("adb.exe"));
            candidates.push(dir.join("platform-tools/adb.exe"));
        }
    }
    if let Ok(local) = super::local() {
        candidates.push(local.join("Android/Sdk/platform-tools/adb.exe"));
        let tools = local.join("FrameCurlLink/tools");
        if let Ok(entries) = std::fs::read_dir(tools) {
            for e in entries.flatten() {
                let p = e.path().join("adb.exe");
                if p.is_file() {
                    candidates.push(p);
                }
            }
        }
    }
    for p in candidates {
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path) {
            let p = dir.join("adb.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn parse_usb_devices(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("List of devices") || t.starts_with('*') {
            continue;
        }
        let mut parts = t.split_ascii_whitespace();
        let (Some(serial), Some(state)) = (parts.next(), parts.next()) else {
            continue;
        };
        if state != "device" || !valid_serial(serial) {
            continue;
        }
        let mut tid = None;
        for tok in parts {
            if let Some(id) = tok.strip_prefix("transport_id:") {
                if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) {
                    tid = Some(id.to_owned());
                }
            }
        }
        if let Some(id) = tid {
            out.push((serial.to_owned(), id));
        }
    }
    out
}

pub fn scan_usb() -> Vec<String> {
    let Some(adb) = find_adb() else {
        return Vec::new();
    };
    let Ok(out) = Command::new(adb)
        .creation_flags(CREATE_NO_WINDOW)
        .args(["devices", "-l"])
        .stdin(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_usb_devices(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .map(|(s, _)| s)
        .collect()
}

pub struct UsbConn {
    adb: PathBuf,
    transport_id: String,
    tx: Sender<super::headset::Event>,
}

// Keep argv small even on Windows. Use one buffered reader for the script
// and the binary body so any bytes read ahead stay available to the manager.
pub fn manager(op: &str, mode: &str, script: &[u8], body: &[u8]) -> (String, Zeroizing<Vec<u8>>) {
    let mut frame = Zeroizing::new(Vec::with_capacity(8 + script.len() + body.len()));
    frame.extend_from_slice(&(script.len() as u64).to_be_bytes());
    frame.extend_from_slice(script);
    frame.extend_from_slice(body);
    let bootstrap = r#"import sys;f=sys.stdin.buffer;n=int.from_bytes(f.read(8),"big");s=f.read(n);assert len(s)==n;exec(s)"#;
    (
        format!(
            "python3 -B -c '{bootstrap}' {op} {mode} {}",
            env!("FRAME_SHA")
        ),
        frame,
    )
}
fn user_shell(cmd: &str) -> String {
    format!(
        "export XDG_RUNTIME_DIR=/run/user/$(id -u); export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus; {cmd}"
    )
}

impl UsbConn {
    pub fn open(serial: &str, tx: &Sender<super::headset::Event>) -> Result<Self, &'static str> {
        if !valid_serial(serial) {
            return Err("未找到已授权的 USB 头显。");
        }
        let adb = find_adb()
            .ok_or("未找到 adb.exe，请安装 Android Platform-Tools 或切换开发主机连接。")?;
        let out = Command::new(&adb)
            .creation_flags(CREATE_NO_WINDOW)
            .args(["devices", "-l"])
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "无法启动 adb.exe。")?;
        if !out.status.success() {
            return Err("无法查询 USB 设备，请检查数据线与调试授权。");
        }
        let tid = parse_usb_devices(&String::from_utf8_lossy(&out.stdout))
            .into_iter()
            .find_map(|(s, id)| (s == serial).then_some(id))
            .ok_or("未找到已授权的 USB 头显，请检查连接。")?;
        let conn = Self {
            adb,
            transport_id: tid,
            tx: tx.clone(),
        };
        let probe = conn.request(
            "printf '%s:%s:%s:%s\n' \"$(uname -s)\" \"$(uname -m)\" \"$(id -u)\" \"$(test -f /opt/steamvr/bin/linuxarm64/vrpathreg && echo 1 || echo 0)\"".into(),
            &[],
        )?;
        let line = std::str::from_utf8(&probe).unwrap_or("").trim();
        let mut fields = line.split(':');
        let ok = fields.next() == Some("Linux")
            && fields.next() == Some("aarch64")
            && fields.next().is_some_and(|u| u != "0" && !u.is_empty())
            && fields.next() == Some("1");
        if !ok {
            return Err("请确认所选设备是 Steam Frame。");
        }
        Ok(conn)
    }

    pub fn request(
        &self,
        command: String,
        input: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let mut child = Command::new(&self.adb)
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-t",
                &self.transport_id,
                "shell",
                "-T",
                &user_shell(&command),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "USB 命令执行失败，请检查连接。")?;
        let mut stdin = child.stdin.take();
        let data = Zeroizing::new(input.to_vec());
        let writer = thread::spawn(move || {
            if let Some(mut s) = stdin.take() {
                return s.write_all(&data);
            }
            Err(std::io::ErrorKind::BrokenPipe.into())
        });
        let mut stderr = child.stderr.take();
        let tx = self.tx.clone();
        let err_reader = thread::spawn(move || {
            let mut trace = super::headset::TraceReader::default();
            if let Some(mut e) = stderr.take() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = e.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    trace.feed(&buf[..n], &tx);
                }
            }
        });
        let mut stdout = child.stdout.take();
        let out_reader = thread::spawn(move || -> Result<Zeroizing<Vec<u8>>, &'static str> {
            let mut out = Zeroizing::new(Vec::new());
            if let Some(mut s) = stdout.take() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if out.len() + n > 32768 {
                        return Err("头显操作失败，请检查 USB 和 SteamVR 状态。");
                    }
                    out.extend_from_slice(&buf[..n]);
                }
            }
            Ok(out)
        });
        let deadline = Instant::now() + Duration::from_secs(450);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(30)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("等待头显响应超时，请先查询安装状态。");
                }
            }
        };
        writer
            .join()
            .ok()
            .and_then(Result::ok)
            .ok_or("USB 命令执行失败，请检查连接。")?;
        let _ = err_reader.join();
        let out = out_reader
            .join()
            .map_err(|_| "头显操作失败，请检查 USB 和 SteamVR 状态。")??;
        if !status.success() {
            return Err("头显操作失败，请检查 USB 和 SteamVR 状态。");
        }
        Ok(out)
    }

    pub fn lan_ip(&self) -> Option<Ipv4Addr> {
        let out = self
            .request(
                "python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect((\"192.0.2.1\",1)); print(s.getsockname()[0])' 2>/dev/null || hostname -I".into(),
                &[],
            )
            .ok()?;
        std::str::from_utf8(&out)
            .ok()?
            .split_ascii_whitespace()
            .find_map(|tok| tok.parse::<Ipv4Addr>().ok().filter(|ip| ip.is_private()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filters_only_physical_authorized_usb_devices() {
        let sample = "\
List of devices attached
SF2026USB001           device usb:1-2 transport_id:17
192.168.1.20:5555      device transport_id:18
adb-SF._adb-tls._tcp   device transport_id:19
emulator-5554          device transport_id:20
SF2026UNAUTH           unauthorized usb:1-3 transport_id:21
";
        assert_eq!(
            parse_usb_devices(sample),
            vec![("SF2026USB001".to_owned(), "17".to_owned())]
        );
        for bad in ["", "-s", "192.168.1.20:5555", "emulator-5554", "a;id"] {
            assert!(!valid_serial(bad));
        }
    }
}

#[test]
fn windows_manager_frame_roundtrip() {
    // A real Windows child emulates adb's argv, executes only the fixed
    // bootstrap, intercepts exec and echoes the two byte streams separately.
    let script = include_bytes!("manage-head.py");
    assert!(script.len() > 33700);
    let child = r#"import sys,ctypes
cmd=ctypes.windll.kernel32.GetCommandLineW
cmd.restype=ctypes.c_wchar_p
assert len(cmd().encode("utf-16-le"))//2<2048
def capture(s):
    sys.stdout.buffer.write(len(s).to_bytes(8,"big")+s+sys.stdin.buffer.read())
exec(sys.argv[-1].split(" -c '")[1].split("'")[0],{"exec":capture})"#;
    for op in ["query", "inspect", "install", "uninstall"] {
        let payload: &[u8] = match op {
            "query" => b"",
            "inspect" => br#"{"release":"test"}"#,
            _ => super::PAYLOAD,
        };
        let (command, frame) = manager(op, "normal", script, payload);
        let shell = user_shell(&command);
        assert!(shell.encode_utf16().count() + 64 < 1024);
        let mut proc =
            Command::new(env::var_os("FRAME_TEST_PYTHON").unwrap_or_else(|| "python".into()))
                .args([
                    "-I", "-B", "-S", "-c", child, "-t", "1", "shell", "-T", &shell,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
        proc.stdin.take().unwrap().write_all(&frame).unwrap();
        let result = proc.wait_with_output().unwrap();
        assert!(result.status.success());
        assert_eq!(&result.stdout[..8], &(script.len() as u64).to_be_bytes());
        assert!(result.stdout[8..].starts_with(script));
        assert!(&result.stdout[8 + script.len()..] == payload);
    }
}
