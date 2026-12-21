use super::*;
use std::{
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
const VR: &str = "/opt/steamvr/bin/linuxarm64/vrpathreg";
pub(super) fn exchange(a: &Path, b: &Path) -> Result<()> {
    use std::ffi::CString;
    let a = CString::new(a.as_os_str().as_bytes()).map_err(|_| err("path"))?;
    let b = CString::new(b.as_os_str().as_bytes()).map_err(|_| err("path"))?;
    // SAFETY: both absolute, NUL-terminated paths remain live for the syscall.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub struct Linux {
    root: PathBuf,
}
impl Linux {
    pub fn new(home: &Path) -> Result<Self> {
        // SAFETY: getuid has no arguments or preconditions.
        require(
            unsafe { libc::getuid() } != 0 && std::env::consts::ARCH == "aarch64",
            "device",
        )?;
        Ok(Self {
            root: home.join(ROOT),
        })
    }
    fn panel(&self, pid: u32) -> bool {
        let p = PathBuf::from(format!("/proc/{pid}"));
        // SAFETY: getuid has no arguments or preconditions.
        let uid = unsafe { libc::getuid() };
        let Ok(exe) = fs::read_link(p.join("exe")) else {
            return false;
        };
        let prefs = self.root.join(STATE).join("preferences.txt");
        p.metadata().is_ok_and(|m| m.uid() == uid)
            && exe
                .file_name()
                .is_some_and(|s| s == "frame-finger-settings-beta")
            && exe.parent().and_then(Path::parent) == Some(self.root.join("releases").as_path())
            && fs::read(p.join("cmdline")).is_ok_and(|b| {
                b.split(|x| *x == 0)
                    .any(|s| s == prefs.as_os_str().as_bytes())
            })
    }
    fn manager_app(&self, pid: u32) -> bool {
        if pid == std::process::id() {
            return false;
        }
        // SAFETY: getppid/getuid have no preconditions.
        let ppid = unsafe { libc::getppid() } as u32;
        if pid == ppid {
            return false;
        }
        let p = PathBuf::from(format!("/proc/{pid}"));
        let uid = unsafe { libc::getuid() };
        if !p.metadata().is_ok_and(|m| m.uid() == uid) {
            return false;
        }
        let Ok(exe) = fs::read_link(p.join("exe")) else {
            return false;
        };
        let manager_root = self.root.join("manager");
        if !exe.starts_with(&manager_root) {
            return false;
        }
        exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n == "frame-app" || n == "frame-app (deleted)"
        })
    }
}
fn run(c: &mut Command, seconds: u64) -> Result<i32> {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return status.code().ok_or_else(|| err("signal"));
        }
        if start.elapsed() >= Duration::from_secs(seconds) {
            let _ = child.kill();
            child.wait()?;
            return Err(err("timeout"));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}
fn ok(c: &mut Command, timeout: u64) -> Result<()> {
    require(run(c, timeout)? == 0, "command")
}
fn system(action: &str, unit: &str) -> Result<()> {
    let mut c = Command::new("systemctl");
    c.args(["--user", action]);
    if !unit.is_empty() {
        c.arg(unit);
    }
    ok(&mut c, 65)
}
fn dash(helper: &Path, manifest: &Path, action: &str) -> Result<()> {
    ok(
        Command::new(helper)
            .env("LD_LIBRARY_PATH", "/opt/steamvr/bin/linuxarm64")
            .arg(action)
            .arg(manifest),
        16,
    )
}
impl SystemOps for Linux {
    fn systemctl_is_active(&self, u: &str) -> Result<bool> {
        match run(
            Command::new("systemctl").args(["--user", "is-active", "--quiet", u]),
            10,
        )? {
            0 => Ok(true),
            3 | 4 => Ok(false),
            _ => Err(err("service")),
        }
    }
    fn systemctl_is_enabled(&self, u: &str) -> Result<bool> {
        match run(
            Command::new("systemctl").args(["--user", "is-enabled", "--quiet", u]),
            10,
        )? {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(err("service")),
        }
    }
    fn systemctl_start(&self, u: &str) -> Result<()> {
        system("start", u)
    }
    fn systemctl_restart(&self, u: &str) -> Result<()> {
        system("restart", u)
    }
    fn systemctl_enable(&self, u: &str) -> Result<()> {
        system("enable", u)
    }
    fn systemctl_disable(&self, u: &str) -> Result<()> {
        ok(
            Command::new("systemctl").args(["--user", "disable", "--now", u]),
            30,
        )
    }
    fn systemctl_daemon_reload(&self) -> Result<()> {
        system("daemon-reload", "")
    }
    fn vrpathreg_add_driver(&self, p: &Path) -> Result<()> {
        ok(Command::new(VR).arg("adddriver").arg(p), 15)
    }
    fn vrpathreg_remove_driver(&self, p: &Path) -> Result<()> {
        ok(Command::new(VR).arg("removedriver").arg(p), 15)
    }
    fn vrpathreg_find_driver(&self, n: &str) -> Result<bool> {
        match run(Command::new(VR).args(["finddriver", n]), 15)? {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(err("registry")),
        }
    }
    fn dashboard_register(&self, h: &Path, m: &Path) -> Result<()> {
        dash(h, m, "register")
    }
    fn dashboard_unregister(&self, h: &Path, m: &Path) -> Result<()> {
        dash(h, m, "unregister")
    }
    fn dashboard_enable(&self, h: &Path, m: &Path) -> Result<()> {
        dash(h, m, "enable")
    }
    fn is_steam_link_streaming(&self) -> Result<bool> {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() }.to_string();
        match run(
            Command::new("pgrep").args(["-u", &uid, "-x", "vrlinkrunthread"]),
            5,
        )? {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(err("stream")),
        }
    }
    fn running_panel_pids(&self) -> Result<Vec<u32>> {
        Ok(fs::read_dir("/proc")?
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|&pid| self.panel(pid))
            .collect())
    }
    fn terminate_panel(&self, pid: u32) -> Result<()> {
        // SAFETY: kernel validates PID. Recheck identity after opening to guard PID reuse.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) } as i32;
        if fd < 0 {
            return require(!self.panel(pid), "pidfd");
        }
        // SAFETY: fd is live and closed exactly once. NULL siginfo requests regular SIGTERM.
        let sent = !self.panel(pid)
            || unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    libc::SIGTERM,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            } == 0;
        unsafe { libc::close(fd) };
        require(sent, "panel")
    }
    fn launch_panel(&self, launcher: &Path) -> Result<()> {
        if !launcher.is_file() {
            return Ok(());
        }
        let _ = Command::new(launcher)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        Ok(())
    }
    fn running_manager_sessions(&self) -> Result<Vec<ops::ManagerSession>> {
        const KEEP_ENV: [&str; 6] = [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XAUTHORITY",
            "XDG_SESSION_TYPE",
        ];
        let mut sessions = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let Ok(entry) = entry else { continue };
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if !self.manager_app(pid) {
                continue;
            }
            let mut env_pairs = Vec::new();
            if let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) {
                for item in raw.split(|b| *b == 0) {
                    if let Ok(text) = std::str::from_utf8(item) {
                        if let Some((k, v)) = text.split_once('=') {
                            if KEEP_ENV.contains(&k) && !v.is_empty() && v.len() <= 512 {
                                env_pairs.push((k.to_owned(), v.to_owned()));
                            }
                        }
                    }
                }
            }
            sessions.push((pid, env_pairs));
        }
        Ok(sessions)
    }
    fn relaunch_manager(&self, exe: &Path, sessions: &[ops::ManagerSession]) -> Result<()> {
        if sessions.is_empty() || !exe.is_file() {
            return Ok(());
        }
        let Some((_, env_pairs)) = sessions.iter().find(|(_, env)| {
            env.iter()
                .any(|(k, _)| k == "WAYLAND_DISPLAY" || k == "DISPLAY")
        }) else {
            return Ok(());
        };
        let mut cmd = Command::new(exe);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in env_pairs {
            cmd.env(k, v);
        }
        if cmd.spawn().is_err() {
            return Ok(());
        }
        for (pid, _) in sessions {
            if !self.manager_app(*pid) {
                continue;
            }
            // SAFETY: kernel validates PID; recheck manager identity after pidfd_open.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, *pid, 0u32) } as i32;
            if fd >= 0 {
                if self.manager_app(*pid) {
                    // SAFETY: fd is live and closed once; NULL siginfo requests SIGTERM.
                    unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            fd,
                            libc::SIGTERM,
                            std::ptr::null::<libc::siginfo_t>(),
                            0u32,
                        );
                    }
                }
                unsafe { libc::close(fd) };
            }
        }
        Ok(())
    }
    fn capture_reference_poses(&self, s: &Path, p: &Path) -> Result<()> {
        ok(Command::new("python3").arg("-B").arg(s).arg(p), 6)
    }
    fn validate_desktop_file(&self, p: &Path) -> Result<()> {
        ok(Command::new("desktop-file-validate").arg(p), 10)
    }
}
