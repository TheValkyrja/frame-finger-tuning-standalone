use crate::error::{AdbError, Result};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

pub struct CommandOutput {
    pub exit_code: Option<i32>,
    /// Bounded raw stdout bytes (zeroized on drop so pairing secrets never linger).
    pub stdout: Zeroizing<Vec<u8>>,
}

/// Abstract ADB transport so all security boundaries can be deterministically unit-tested.
pub trait AdbExecutor {
    fn run_capture(
        &self,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        max_stdout: usize,
    ) -> Result<CommandOutput>;

    fn run_streaming(&self, args: &[&str], on_line: &mut dyn FnMut(&str)) -> Result<Option<i32>>;

    fn push_file(&self, transport_id: &str, local_path: &Path, remote_path: &str) -> Result<()>;
}

/// Production ADB executor backed by an explicitly provided `adb` binary path.
#[derive(Debug, Clone)]
pub struct ProcessAdbExecutor {
    adb_path: PathBuf,
}

impl ProcessAdbExecutor {
    pub fn new(adb_path: impl Into<PathBuf>) -> Self {
        Self {
            adb_path: adb_path.into(),
        }
    }

    fn base_command(&self) -> Command {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut cmd = Command::new(&self.adb_path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd
    }
}

fn reject_forbidden_subcommand(args: &[&str]) -> Result<()> {
    if args
        .iter()
        .any(|a| matches!(*a, "forward" | "reverse" | "connect" | "tcpip"))
    {
        return Err(AdbError::InvalidInput("forbidden_adb_subcommand"));
    }
    Ok(())
}

impl AdbExecutor for ProcessAdbExecutor {
    fn run_capture(
        &self,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        max_stdout: usize,
    ) -> Result<CommandOutput> {
        reject_forbidden_subcommand(args)?;
        let mut cmd = self.base_command();
        cmd.args(args)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            // Keep stderr strictly separated from stdout so diagnostics never taint pairing payloads.
            .stderr(Stdio::null());

        use std::{
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        };
        let limit = if args.contains(&"push") || args.iter().any(|a| a.contains("install --bundle"))
        {
            240
        } else {
            15
        };
        let deadline = Instant::now() + Duration::from_secs(limit);
        let mut child = cmd.spawn().map_err(|_| AdbError::AdbUnavailable)?;
        let result = (|| {
            let stdout = child.stdout.take().ok_or(AdbError::Io("stdout"))?;
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let mut buf = Zeroizing::new(Vec::new());
                let res = stdout
                    .take(max_stdout.saturating_add(1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|_| AdbError::Io("read_stdout"))
                    .and_then(|len| {
                        if len > max_stdout {
                            Err(AdbError::OutputTooLarge)
                        } else {
                            Ok(buf)
                        }
                    });
                let _ = tx.send(res);
            });
            if let Some(payload) = stdin_bytes {
                if payload.len() > 8192 {
                    return Err(AdbError::InvalidInput("stdin"));
                }
                let mut input = child.stdin.take().ok_or(AdbError::Io("stdin"))?;
                let data = Zeroizing::new(payload.to_vec());
                let (done, wait) = mpsc::channel();
                thread::spawn(move || {
                    let res = input.write_all(&data);
                    drop(input);
                    let _ = done.send(res);
                });
                wait.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| AdbError::Io("timeout"))?
                    .map_err(|_| AdbError::Io("stdin"))?;
            }
            let stdout = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| AdbError::Io("timeout"))??;
            while Instant::now() < deadline {
                if let Some(exit) = child.try_wait().map_err(|_| AdbError::Io("wait_adb"))? {
                    return Ok(CommandOutput {
                        exit_code: exit.code(),
                        stdout,
                    });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(AdbError::Io("timeout"))
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
    fn run_streaming(&self, args: &[&str], on_line: &mut dyn FnMut(&str)) -> Result<Option<i32>> {
        // The task runner emits one bounded final task record.
        let out = self.run_capture(args, None, 65536)?;
        for line in std::str::from_utf8(&out.stdout)
            .map_err(|_| AdbError::Io("utf8"))?
            .lines()
        {
            on_line(line)
        }
        Ok(out.exit_code)
    }
    fn push_file(&self, transport_id: &str, local_path: &Path, remote_path: &str) -> Result<()> {
        let local_str = local_path
            .to_str()
            .ok_or(AdbError::InvalidInput("local_path_utf8"))?;
        let out = self.run_capture(
            &["-t", transport_id, "push", local_str, remote_path],
            None,
            65536,
        )?;
        if out.exit_code != Some(0) {
            return Err(AdbError::CommandFailed {
                step: "push",
                code: out.exit_code,
            });
        }
        Ok(())
    }
}
