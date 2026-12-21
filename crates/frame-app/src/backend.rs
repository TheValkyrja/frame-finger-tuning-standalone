//! Non-blocking backend bridges to `frame-task-runner` CLI and `frame-tuning-relay` Unix IPC.
//! NEVER writes `ui-heartbeat.txt` or modifies SteamVR driver authorization state directly.
use crate::state::{CurlRuntimeStatus, RunnerStatus};
use frame_protocol::{
    ipc::{RelayIpcRequest, RelayIpcResponse, RelayStatusSnapshot},
    peer::HeadsetPeerEntry,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

pub struct AppSnapshot {
    pub sampled: std::time::Instant,
    pub runner_reachable: bool,
    pub runner: RunnerStatus,
    pub curl: Option<CurlRuntimeStatus>,
    pub relay_reachable: bool,
    pub relay: Option<RelayStatusSnapshot>,
    pub peers: Vec<HeadsetPeerEntry>,
}

#[derive(Debug, Clone)]
pub enum RunnerAction {
    Install {
        bundle: PathBuf,
        allow_stream_interrupt: bool,
        allow_downgrade: bool,
    },
    Enable {
        allow_stream_interrupt: bool,
    },
    Disable {
        allow_stream_interrupt: bool,
    },
    Repair {
        allow_stream_interrupt: bool,
    },
    Rollback {
        allow_stream_interrupt: bool,
    },
    Uninstall {
        allow_stream_interrupt: bool,
    },
    Resume,
}

impl RunnerAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Install { .. } => "安装 / 升级",
            Self::Enable { .. } => "启用本地调校",
            Self::Disable { .. } => "禁用本地调校",
            Self::Repair { .. } => "修复安装",
            Self::Rollback { .. } => "回退上一稳定版",
            Self::Uninstall { .. } => "卸载并保留校准",
            Self::Resume => "恢复上次中断的任务",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate {
        current: String,
    },
    Available {
        version: String,
        candidate_id: String,
    },
    Unavailable(String),
}

pub trait Backend: Send + Sync {
    fn poll_snapshot(&self) -> AppSnapshot;
    fn run_task(&self, action: RunnerAction) -> Result<String, String>;
    fn relay_request(&self, req: RelayIpcRequest) -> Result<RelayIpcResponse, String>;
    fn launch_vr_calibration(&self) -> Result<(), String>;
    fn stop_all_runtime(&self) -> Result<(), String> {
        Ok(())
    }
    fn relaunch_self(&self) -> Result<(), String> {
        Err("当前环境不支持自动重启界面。".into())
    }
    fn check_update(&self)->UpdateCheckResult;
 fn install_update(&self,candidate_id:&str,allow_stream_interrupt:bool)->Result<String,String>;
}
pub struct FrameBackend {
    updates:crate::update::Updates,
    home: PathBuf,
    runner_bin: PathBuf,
    relay_socket: PathBuf,
}

impl FrameBackend {
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/home/steamos"));
        let runner_bin =
            home.join(".local/share/frame-finger-release/manager/current/frame-task-runner");
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(m) = fs::metadata("/proc/self") {
                        return PathBuf::from(format!("/run/user/{}", m.uid()));
                    }
                }
                home.join(".missing-runtime")
            });
        let relay_socket = runtime_dir.join(frame_protocol::ipc::SOCKET_NAME);
        Self {
            home,
            runner_bin,
            relay_socket,
            updates:Default::default(),
        }
    }

    fn read_curl_status(&self) -> Option<CurlRuntimeStatus> {
        let path = self
            .home
            .join(".local/share/frame-finger-release/state/settings-ui/curl-status.txt");
        let meta = fs::metadata(&path).ok()?;
        let fresh = meta
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(3));
        let text = fs::read_to_string(&path).ok()?;
        Some(CurlRuntimeStatus::parse(&text, fresh))
    }

    fn query_runner_status(&self) -> Option<RunnerStatus> {
        let out = runner_output(
            Command::new(&self.runner_bin).arg("status"),
            Duration::from_millis(800),
        )
        .ok()?;
        out.status
            .success()
            .then(|| serde_json::from_slice(&out.stdout).ok())
            .flatten()
    }
}

pub(crate) fn runner_output(cmd: &mut Command, budget: Duration) -> io::Result<std::process::Output> {
    use std::io::Read;
    use std::time::Instant;
    let deadline = Instant::now() + budget;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    fn drain(reader: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<io::Result<Vec<u8>>> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let result = reader.take(4_194_305).read_to_end(&mut buf).and_then(|n| {
                if n <= 4_194_304 {
                    Ok(buf)
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                }
            });
            let _ = tx.send(result);
        });
        rx
    }
    let stdout = drain(child.stdout.take().expect("piped stdout"));
    let stderr = drain(child.stderr.take().expect("piped stderr"));
    let result = (|| {
        let read = |pipe: std::sync::mpsc::Receiver<io::Result<Vec<u8>>>| {
            pipe.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| io::ErrorKind::TimedOut)?
        };
        let stdout = read(stdout)?;
        let stderr = read(stderr)?;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(io::ErrorKind::TimedOut.into())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(unix)]
fn send_unix_ipc(socket_path: &Path, req: &RelayIpcRequest) -> io::Result<RelayIpcResponse> {
    use frame_protocol::ipc::REQUEST_TIMEOUT_MS;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A full listen queue can block UnixStream::connect before socket timeouts
    // apply. Limit outstanding connects and never send a request after expiry.
    static CONNECTING: AtomicUsize = AtomicUsize::new(0);
    let budget = Duration::from_millis(REQUEST_TIMEOUT_MS);
    let deadline = std::time::Instant::now() + budget;
    if CONNECTING.fetch_add(1, Ordering::AcqRel) >= 2 {
        CONNECTING.fetch_sub(1, Ordering::Release);
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let path = socket_path.to_owned();
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        let result = UnixStream::connect(path);
        CONNECTING.fetch_sub(1, Ordering::Release);
        let _ = tx.send(result);
    }) {
        CONNECTING.fetch_sub(1, Ordering::Release);
        return Err(e);
    }
    let stream = rx
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        .map_err(|_| io::ErrorKind::TimedOut)??;
    exchange(stream, req, deadline)
}

#[cfg(unix)]
fn exchange(
    mut stream: std::os::unix::net::UnixStream,
    req: &RelayIpcRequest,
    deadline: std::time::Instant,
) -> io::Result<RelayIpcResponse> {
    use frame_protocol::ipc::MAX_LINE_LEN;
    use std::io::{Read, Write};
    let left = || {
        deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut)
    };
    let msg = req.encode_line().map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut pending = &msg[..];
    while !pending.is_empty() {
        stream.set_write_timeout(Some(left()?))?;
        let n = stream.write(pending)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        pending = &pending[n..];
    }
    let mut buf = [0; MAX_LINE_LEN];
    let mut n = 0;
    while n < buf.len() {
        stream.set_read_timeout(Some(left()?))?;
        let size = stream.read(&mut buf[n..])?;
        if size == 0 {
            break;
        }
        n += size;
        if buf[n - size..n].contains(&b'\n') {
            break;
        }
    }
    left()?;
    RelayIpcResponse::decode_line(&buf[..n])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid_ipc_response"))
}

#[cfg(not(unix))]
fn send_unix_ipc(_socket_path: &Path, _req: &RelayIpcRequest) -> io::Result<RelayIpcResponse> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "unix_ipc_unavailable",
    ))
}

fn friendly_runner_error(stderr: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(stderr) {
        if let Some(code) = v.get("error").and_then(|x| x.as_str()) {
            return match code {
                "stream" => {
                    "检测到正在 Steam Link 串流。如需中断串流请勾选「允许中断当前串流」后重试。"
                        .into()
                }
                "busy" => "另一个维护任务正在执行，请等待完成后重试。".into(),
                "downgrade" => "安装包版本低于当前版本。如确需降级请勾选「允许降级」。".into(),
                "NoPreviousGeneration" => {
                    "首次安装没有上一稳定版本，如需移除请使用「卸载并保留校准」。".into()
                }
                "signature" | "untrusted_key" => "安装包签名校验未通过，已拒绝安装。".into(),
                "restore_failed" => "自动恢复未完成，已保留备份目录，请查看任务记录排查。".into(),
                "absent" => "当前尚未安装插件。".into(),
                other => format!("执行失败（错误码：{other}）"),
            };
        }
    }
    "执行器返回错误，请检查 SteamVR 状态或任务记录。".into()
}

impl Backend for FrameBackend {
 fn check_update(&self)->UpdateCheckResult{self.updates.check(self.query_runner_status())}
 fn install_update(&self,id:&str,allow:bool)->Result<String,String>{self.updates.install(id,self.query_runner_status(),&self.runner_bin,allow)}

    fn poll_snapshot(&self) -> AppSnapshot {
        let curl = self.read_curl_status();
        std::thread::scope(|scope| {
            let query = scope.spawn(|| self.query_runner_status());
            let sampled = std::time::Instant::now();
            let mut relay_reachable = false;
            let mut relay = None;
            let mut peers = Vec::new();

            if let Ok(RelayIpcResponse::Status { snapshot }) =
                send_unix_ipc(&self.relay_socket, &RelayIpcRequest::Status)
            {
                relay_reachable = true;
                relay = Some(snapshot);
                if let Ok(RelayIpcResponse::Peers { peers: list }) =
                    send_unix_ipc(&self.relay_socket, &RelayIpcRequest::ListPeers)
                {
                    peers = list;
                }
            }

            let status = query.join().ok().flatten();
            let runner_reachable = status.is_some();
            let runner = status.unwrap_or_default();
            AppSnapshot {
                sampled,
                runner_reachable,
                runner,
                curl,
                relay_reachable,
                relay,
                peers,
            }
        })
    }

    fn run_task(&self, action: RunnerAction) -> Result<String, String> {
        let mut cmd = Command::new(&self.runner_bin);
        match &action {
            RunnerAction::Install {
                bundle,
                allow_stream_interrupt,
                allow_downgrade,
            } => {
                cmd.arg("install").arg("--bundle").arg(bundle);
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
                if *allow_downgrade {
                    cmd.arg("--allow-downgrade");
                }
            }
            RunnerAction::Enable {
                allow_stream_interrupt,
            } => {
                cmd.arg("enable");
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
            }
            RunnerAction::Disable {
                allow_stream_interrupt,
            } => {
                cmd.arg("disable");
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
            }
            RunnerAction::Repair {
                allow_stream_interrupt,
            } => {
                cmd.arg("repair");
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
            }
            RunnerAction::Rollback {
                allow_stream_interrupt,
            } => {
                cmd.arg("rollback");
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
            }
            RunnerAction::Uninstall {
                allow_stream_interrupt,
            } => {
                cmd.arg("uninstall");
                if *allow_stream_interrupt {
                    cmd.arg("--allow-stream-interrupt");
                }
            }
            RunnerAction::Resume => {
                cmd.arg("resume");
            }
        }

        let out = runner_output(&mut cmd, Duration::from_secs(600)).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                "任务超时，结果未确认。请检查任务记录并恢复中断的任务。".to_owned()
            } else {
                "无法运行 frame-task-runner，请检查独立管理组件是否已安装。".to_owned()
            }
        })?;
        if !out.status.success() {
            return Err(friendly_runner_error(&out.stderr));
        }
        let task_id = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| v.get("task_id")?.as_str().map(str::to_owned));
        Ok(match task_id {
            Some(id) => format!(
                "{}完成（任务 {}）",
                action.label(),
                id.chars().take(8).collect::<String>()
            ),
            None => format!("{}完成。", action.label()),
        })
    }

    fn relay_request(&self, req: RelayIpcRequest) -> Result<RelayIpcResponse, String> {
        let resp = send_unix_ipc(&self.relay_socket, &req)
            .map_err(|_| "后台中继服务（frame-tuning-relay）暂未响应。".to_owned())?;
        if let RelayIpcResponse::Error { code } = resp {
            return Err(match code.as_str() {
                "busy" => "当前已有待确认的配对请求，请先处理。".into(),
                "already_paired" => "该电脑已配对；如需覆盖请勾选「允许替换已有配对」。".into(),
                "closed" | "timeout" => "配对窗口已关闭或超时，请重新开启。".into(),
                other => format!("操作未完成（{other}）"),
            });
        }
        Ok(resp)
    }

    fn launch_vr_calibration(&self) -> Result<(), String> {
        let launcher = self
            .home
            .join(".local/share/frame-finger-release/dashboard-launch");
        if !launcher.is_file() {
            return Err("未找到 VR 校准启动器，请先执行安装或修复。".into());
        }
        Command::new(&launcher)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "启动 VR 校准面板失败。".to_owned())?;
        Ok(())
    }

    fn stop_all_runtime(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            use frame_task_runner::{linux::Linux, SystemOps};
            let ops = Linux::new(&self.home)
                .map_err(|_| "无法初始化系统控制接口。".to_owned())?;
            let pids = ops
                .running_panel_pids()
                .map_err(|_| "无法检查校准面板进程。".to_owned())?;
            for pid in pids {
                let _ = ops.terminate_panel(pid);
            }
        }
        Ok(())
    }

    fn relaunch_self(&self) -> Result<(), String> {
        let exe = self
            .home
            .join(".local/share/frame-finger-release/manager/current/frame-app");
        if !exe.is_file() {
            return Err("未找到新版管理台程序。".into());
        }
        Command::new(&exe)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "启动新版管理台失败。".to_owned())?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use frame_protocol::ipc::{PendingPairingView, MAX_LINE_LEN};
    use std::{io::Write, os::unix::net::UnixStream, time::Instant};

    #[test]
    fn hung_runner_is_reaped() {
        let start = Instant::now();
        let error = runner_output(
            Command::new("/bin/sh").args(["-c", "exec sleep 10"]),
            Duration::from_millis(150),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    #[test]
    fn rejects_full_buffer_without_newline() {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(&[b'x'; MAX_LINE_LEN]).unwrap();
        let err = exchange(
            a,
            &RelayIpcRequest::Status,
            Instant::now() + Duration::from_secs(1),
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    #[test]
    fn slow_drip_cannot_extend_deadline() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..100 {
                if b.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        let err = exchange(
            a,
            &RelayIpcRequest::Status,
            start + Duration::from_millis(90),
        )
        .err()
        .unwrap();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(start.elapsed() < Duration::from_millis(850));
        writer.join().unwrap();
    }
    #[test]
    fn pending_sas_survives_snapshot_decode() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let expected = RelayIpcResponse::Status {
            snapshot: RelayStatusSnapshot {
                streaming: false,
                peer_id: None,
                pc_name: None,
                paused: false,
                pairing_open: true,
                remaining_secs: 22,
                pending: Some(PendingPairingView {
                    session_id: "a".repeat(32),
                    pc_name: "Desk PC".into(),
                    sas: "012345".into(),
                }),
                telemetry: None,
                telemetry_age_ms: None,
                telemetry_stale: true,
            },
        };
        b.write_all(&expected.encode_line().unwrap()).unwrap();
        let got = exchange(
            a,
            &RelayIpcRequest::Status,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert!(got == expected);
    }
}
