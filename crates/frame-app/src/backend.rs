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

pub trait Backend: Send + Sync {
    fn poll_snapshot(&self) -> AppSnapshot;
    fn run_task(&self, action: RunnerAction) -> Result<String, String>;
    fn relay_request(&self, req: RelayIpcRequest) -> Result<RelayIpcResponse, String>;
    fn launch_vr_calibration(&self) -> Result<(), String>;
}

pub struct FrameBackend {
    home: PathBuf,
    runner_bin: PathBuf,
    relay_socket: PathBuf,
}

impl FrameBackend {
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/home/steamos"));
        let runner_bin = home.join(".local/share/frame-finger-release/manager/current/frame-task-runner");
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(||{
 #[cfg(unix)]{use std::os::unix::fs::MetadataExt;
 if let Ok(m)=fs::metadata("/proc/self"){return PathBuf::from(format!("/run/user/{}",m.uid()));}}
 home.join(".missing-runtime")
 });
        let relay_socket = runtime_dir.join(frame_protocol::ipc::SOCKET_NAME);
        Self {
            home,
            runner_bin,
            relay_socket,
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
        use std::io::Read;
        let mut child = Command::new(&self.runner_bin)
            .arg("status")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped()).spawn().ok()?;
 let reader=child.stdout.take()?;
 let (tx,rx)=std::sync::mpsc::sync_channel(1);
 std::thread::spawn(move||{
 let mut buf=Vec::new();
 let result=reader.take(4_194_305).read_to_end(&mut buf).ok().filter(|n|*n<=4_194_304).map(|_|buf);
 let _=tx.send(result);
 });
 let deadline=std::time::Instant::now()+Duration::from_millis(800);
 let output=rx.recv_timeout(Duration::from_millis(800)).ok().flatten();
 while output.is_some() && std::time::Instant::now()<deadline{
 match child.try_wait(){
 Ok(Some(exit)) if exit.success()=>return serde_json::from_slice(output.as_deref()?).ok(),
 Ok(Some(_))=>return None,
 Ok(None)=>std::thread::sleep(Duration::from_millis(5)),
 Err(_)=>break
 }
 }
 let _=child.kill();let _=child.wait();None
    }
}

#[cfg(unix)]
fn send_unix_ipc(socket_path: &Path, req: &RelayIpcRequest) -> io::Result<RelayIpcResponse> {
    use frame_protocol::ipc::{MAX_LINE_LEN, REQUEST_TIMEOUT_MS};
    use std::io::{Read,Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path)?;
    let deadline=std::time::Instant::now()+Duration::from_millis(REQUEST_TIMEOUT_MS);
 let left=||deadline.checked_duration_since(std::time::Instant::now()).ok_or(io::ErrorKind::TimedOut);
 stream.set_write_timeout(Some(left()?))?;
 stream.write_all(&req.encode_line().map_err(|_|io::ErrorKind::InvalidInput)?)?;
 let mut buf=[0;MAX_LINE_LEN];let mut n=0;
 while n<buf.len(){
 stream.set_read_timeout(Some(left()?))?;
 let size=stream.read(&mut buf[n..])?;
 if size==0{break}
 n+=size;if buf[n-size..n].contains(&b'\n'){break}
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
                "stream" => "检测到正在 Steam Link 串流。如需中断串流请勾选「允许中断当前串流」后重试。".into(),
                "busy" => "另一个维护任务正在执行，请等待完成后重试。".into(),
                "downgrade" => "安装包版本低于当前版本。如确需降级请勾选「允许降级」。".into(),
                "NoPreviousGeneration" => "首次安装没有上一稳定版本，如需移除请使用「卸载并保留校准」。".into(),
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
    fn poll_snapshot(&self) -> AppSnapshot {
        let curl = self.read_curl_status();
        std::thread::scope(|scope|{
 let query=scope.spawn(||self.query_runner_status());
 let sampled=std::time::Instant::now();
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

        let status=query.join().ok().flatten();
 let runner_reachable=status.is_some();
 let runner=status.unwrap_or_default();
 AppSnapshot {
 sampled,
 runner_reachable,
            runner,
            curl,
            relay_reachable,
            relay,
            peers,
        }
    })}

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

        let out = cmd
            .stdin(Stdio::null())
            .output()
            .map_err(|_| "无法启动 frame-task-runner，请检查独立管理组件是否已安装。".to_owned())?;
        if !out.status.success() {
            return Err(friendly_runner_error(&out.stderr));
        }
        let task_id = serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| v.get("task_id")?.as_str().map(str::to_owned));
        Ok(match task_id {
            Some(id) => format!("{}完成（任务 {}）", action.label(), &id[..id.len().min(8)]),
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
}