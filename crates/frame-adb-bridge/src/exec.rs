use crate::error::{AdbError, Result};
use std::{
    io::{BufRead, BufReader, Read, Write},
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

    fn run_streaming(
        &self,
        args: &[&str],
        on_line: &mut dyn FnMut(&str),
    ) -> Result<Option<i32>>;

    fn push_file(&self, serial: &str, local_path: &Path, remote_path: &str) -> Result<()>;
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

        let mut child = cmd.spawn().map_err(|_| AdbError::AdbUnavailable)?;
        if let Some(payload) = stdin_bytes {
            if let Some(mut stdin) = child.stdin.take() {
                let write_res = stdin.write_all(payload);
                drop(stdin);
                if write_res.is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AdbError::CommandFailed {
                        step: "stdin_write",
                        code: None,
                    });
                }
            }
        }

        let mut stdout_buf = Zeroizing::new(Vec::new());
        if let Some(stdout) = child.stdout.take() {
            let mut limited = stdout.take(max_stdout.saturating_add(1) as u64);
            limited
                .read_to_end(&mut stdout_buf)
                .map_err(|_| AdbError::Io("read_stdout"))?;
            if stdout_buf.len() > max_stdout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AdbError::OutputTooLarge);
            }
        }

        let status = child.wait().map_err(|_| AdbError::Io("wait_adb"))?;
        Ok(CommandOutput {
            exit_code: status.code(),
            stdout: stdout_buf,
        })
    }

    fn run_streaming(
        &self,
        args: &[&str],
        on_line: &mut dyn FnMut(&str),
    ) -> Result<Option<i32>> {
        reject_forbidden_subcommand(args)?;
        let mut cmd = self.base_command();
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().map_err(|_| AdbError::AdbUnavailable)?;
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .map_err(|_| AdbError::Io("read_stream"))?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    on_line(trimmed);
                }
            }
        }
        let status = child.wait().map_err(|_| AdbError::Io("wait_adb"))?;
        Ok(status.code())
    }

    fn push_file(&self, serial: &str, local_path: &Path, remote_path: &str) -> Result<()> {
        let local_str = local_path
            .to_str()
            .ok_or(AdbError::InvalidInput("local_path_utf8"))?;
        let out = self.run_capture(&["-s", serial, "push", local_str, remote_path], None, 65536)?;
        if out.exit_code != Some(0) {
            return Err(AdbError::CommandFailed {
                step: "push",
                code: out.exit_code,
            });
        }
        Ok(())
    }
}
