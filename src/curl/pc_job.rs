//! Minimal Win64 ABI for the standalone rustc cdylib build.
use super::*;
use std::{
    ffi::{OsStr, OsString},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(alg: P, out: *mut u8, len: u32, flags: u32) -> i32;
}
#[repr(C)]
#[derive(Default)]
struct Limits {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_ws: usize,
    max_ws: usize,
    processes: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
    io: [u64; 6],
    memory: [usize; 4],
}
#[repr(C)]
struct Startup {
    size: u32,
    reserved: P,
    desktop: P,
    title: P,
    geometry: [u32; 7],
    flags: u32,
    show: u16,
    reserved_len: u16,
    reserved_bytes: P,
    stdin: P,
    stdout: P,
    stderr: P,
    attrs: P,
}
#[repr(C)]
struct Process {
    process: P,
    thread: P,
    pid: u32,
    tid: u32,
}
#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attr: P, name: *const u16) -> P;
    fn SetInformationJobObject(job: P, class: u32, data: P, len: u32) -> i32;
    fn InitializeProcThreadAttributeList(list: P, count: u32, flags: u32, size: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(
        list: P,
        flags: u32,
        key: usize,
        value: P,
        len: usize,
        old: P,
        size: P,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: P);
    fn GetModuleHandleExW(flags: u32, addr: *const u16, module: *mut P) -> i32;
    fn GetModuleFileNameW(module: P, buf: *mut u16, size: u32) -> u32;
    fn CreateProcessW(
        app: *const u16,
        cmd: *mut u16,
        pa: P,
        ta: P,
        inherit: i32,
        flags: u32,
        env: P,
        cwd: *const u16,
        info: *mut Startup,
        process: *mut Process,
    ) -> i32;
    fn WaitForSingleObject(h: P, ms: u32) -> u32;
}
pub struct Token(pub [u8; 16]);
impl Token {
    pub fn new() -> Option<Self> {
        let mut bytes = Self([0; 16]);
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG
        (unsafe { BCryptGenRandom(ptr::null_mut(), bytes.0.as_mut_ptr(), 16, 2) } == 0)
            .then_some(bytes)
    }
}
impl Drop for Token {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { ptr::write_volatile(b, 0) }
        }
    }
}
struct Environment(Vec<u16>);
impl Drop for Environment {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { ptr::write_volatile(b, 0) }
        }
    }
}
fn environment(port: u16, token: &Token) -> Environment {
    let mut entries: Vec<_> = std::env::vars_os()
        .filter(|(k, _)| {
            !k.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("FRAMECURL_")
        })
        .collect();
    entries.push((
        "FRAMECURL_DRIVER_PID".into(),
        std::process::id().to_string().into(),
    ));
    entries.push(("FRAMECURL_UDP_PORT".into(), port.to_string().into()));
    entries.push(("FRAMECURL_SESSION_TOKEN".into(), OsString::new()));
    entries.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut env = Environment(Vec::with_capacity(
        40 + entries
            .iter()
            .map(|(k, v)| k.len() + v.len() + 2)
            .sum::<usize>(),
    ));
    for (key, value) in entries {
        env.0.extend(key.encode_wide());
        env.0.push(61);
        if key == "FRAMECURL_SESSION_TOKEN" {
            for b in token.0 {
                for n in [b >> 4, b & 15] {
                    env.0.push(b"0123456789abcdef"[n as usize] as u16)
                }
            }
        } else {
            env.0.extend(value.encode_wide());
        }
        env.0.push(0);
    }
    env.0.push(0);
    env
}
fn sibling() -> Option<PathBuf> {
    let mut module = ptr::null_mut();
    let mut buf = vec![0u16; 32768];
    // FROM_ADDRESS | UNCHANGED_REFCOUNT. Never search PATH or the working directory.
    unsafe {
        if GetModuleHandleExW(6, sibling as *const () as *const u16, &mut module) == 0 {
            return None;
        }
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        let path = PathBuf::from(OsString::from_wide(&buf[..n]));
        path.is_absolute()
            .then(|| path.with_file_name("framecurl-link-daemon.exe"))
    }
}
struct JobSupervisor(OwnedHandle);
impl JobSupervisor {
    fn new() -> Option<Self> {
        // NULL security attributes make the unnamed job non-inheritable.
        unsafe {
            let h = CreateJobObjectW(ptr::null_mut(), ptr::null());
            if h.is_null() {
                return None;
            }
            let job = Self(OwnedHandle::from_raw_handle(h));
            let mut limits = Limits {
                flags: 0x2000,
                ..Default::default()
            }; // KILL_ON_JOB_CLOSE
            if SetInformationJobObject(
                h,
                9,
                ptr::from_mut(&mut limits).cast(),
                std::mem::size_of::<Limits>() as u32,
            ) == 0
            {
                return None;
            }
            Some(job)
        }
    }
    fn spawn(&self, path: &Path, args: &str, port: u16, token: &Token) -> Option<OwnedHandle> {
        if !path.is_absolute() {
            return None;
        }
        let app: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut cmd = OsString::from("\"");
        cmd.push(path);
        cmd.push("\" ");
        cmd.push(OsStr::new(args));
        let mut cmd: Vec<u16> = cmd.encode_wide().chain([0]).collect();
        let mut env = environment(port, token);
        let mut size = 0;
        // The aligned backing store, job list and environment live through CreateProcessW.
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size);
            if size == 0 {
                return None;
            }
            let mut attrs = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
            let list = attrs.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
                return None;
            }
            let mut job = self.0.as_raw_handle();
            let mut startup: Startup = std::mem::zeroed();
            startup.size = std::mem::size_of::<Startup>() as u32;
            startup.attrs = list;
            let mut proc: Process = std::mem::zeroed();
            const JOB_LIST: usize = 0x0002000d;
            const FLAGS: u32 = 0x00080000 | 0x08000000 | 0x00000400; // EXTENDED_STARTUPINFO, NO_WINDOW, UNICODE_ENVIRONMENT
            let ok = UpdateProcThreadAttribute(
                list,
                0,
                JOB_LIST,
                ptr::from_mut(&mut job).cast(),
                std::mem::size_of::<P>(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) != 0
                && CreateProcessW(
                    app.as_ptr(),
                    cmd.as_mut_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    FLAGS,
                    env.0.as_mut_ptr().cast(),
                    ptr::null(),
                    &mut startup,
                    &mut proc,
                ) != 0;
            DeleteProcThreadAttributeList(list);
            if !ok {
                return None;
            }
            drop(OwnedHandle::from_raw_handle(proc.thread));
            Some(OwnedHandle::from_raw_handle(proc.process))
        }
    }
}
fn backoff(attempt: u32) -> Option<Duration> {
    (attempt < 10).then(|| Duration::from_secs(1 << attempt.min(3)))
}
static STATE: AtomicU32 = AtomicU32::new(0);
pub fn status() -> &'static str {
    match STATE.load(Acquire) {
        1 => "running",
        2 => "missing",
        3 => "backoff",
        4 => "exhausted",
        _ => "unavailable",
    }
}
pub struct Worker(mpsc::Sender<()>, Option<thread::JoinHandle<()>>);
impl Worker {
    pub fn start(port: u16, token: &Token) -> Option<Self> {
        Self::supervise(port, token, sibling()?, "")
    }
    fn supervise(port: u16, token: &Token, path: PathBuf, args: &'static str) -> Option<Self> {
        STATE.store(0, Release);
        let token = Token(token.0);
        let (tx, rx) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("frame-link".into())
            .spawn(move || {
                let Some(job) = JobSupervisor::new() else {
                    return;
                };
                for attempt in 0..=10 {
                    if !path.is_file() {
                        STATE.store(2, Release);
                        return;
                    }
                    if let Some(child) = job.spawn(&path, args, port, &token) {
                        STATE.store(1, Release);
                        loop {
                            if !matches!(
                                rx.recv_timeout(Duration::from_millis(500)),
                                Err(mpsc::RecvTimeoutError::Timeout)
                            ) {
                                return;
                            }
                            match unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } {
                                258 => continue,
                                0 => break,
                                _ => return,
                            }
                        }
                    }
                    let Some(delay) = backoff(attempt) else {
                        STATE.store(4, Release);
                        return;
                    };
                    STATE.store(3, Release);
                    if !matches!(rx.recv_timeout(delay), Err(mpsc::RecvTimeoutError::Timeout)) {
                        return;
                    }
                }
            })
            .ok()?;
        Some(Self(tx, Some(handle)))
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.send(());
        if let Some(h) = self.1.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crash_probe() {
        if !std::env::args().any(|v| v == "pc_job::tests::crash_probe")
            || std::env::var_os("FRAMECURL_UDP_PORT").is_none()
        {
            return;
        }
        let port = std::env::var("FRAMECURL_UDP_PORT").unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.send_to(
            &std::process::id().to_le_bytes(),
            format!("127.0.0.1:{port}"),
        )
        .unwrap();
        std::process::exit(1)
    }
    #[test]
    fn restarts_after_crash() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let _worker = Worker::supervise(
            socket.local_addr().unwrap().port(),
            &Token::new().unwrap(),
            std::env::current_exe().unwrap(),
            "--exact pc_job::tests::crash_probe --nocapture",
        )
        .unwrap();
        let mut buf = [0; 4];
        socket.recv(&mut buf).unwrap();
        let first = buf;
        let start = Instant::now();
        socket.recv(&mut buf).unwrap();
        assert_ne!(first, buf);
        assert!(start.elapsed() >= Duration::from_millis(950));
    }
    #[test]
    fn retry_limit() {
        assert_eq!(
            (0..12)
                .filter_map(backoff)
                .map(|d| d.as_secs())
                .collect::<Vec<_>>(),
            [1, 2, 4, 8, 8, 8, 8, 8, 8, 8]
        );
    }
    #[test]
    fn child_probe() {
        if std::env::var_os("FRAMECURL_PROBE").is_none()
            && !std::env::args().any(|v| v == "--nocapture")
        {
            return;
        }
        let Ok(port) = std::env::var("FRAMECURL_UDP_PORT") else {
            return;
        };
        let secret = std::env::var("FRAMECURL_SESSION_TOKEN").unwrap();
        assert!(secret.len() == 32 && !std::env::args().any(|a| a.contains(&secret)));
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.send_to(b"ready", format!("127.0.0.1:{port}")).unwrap();
        thread::sleep(Duration::from_secs(20));
    }
    #[test]
    fn child_dies_with_job() {
        extern "system" {
            fn GetExitCodeProcess(h: P, code: *mut u32) -> i32;
        }
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let job = JobSupervisor::new().unwrap();
        let args = "--exact pc_job::tests::child_probe --nocapture";
        let child = job
            .spawn(
                &std::env::current_exe().unwrap(),
                args,
                s.local_addr().unwrap().port(),
                &Token::new().unwrap(),
            )
            .unwrap();
        assert_eq!(s.recv(&mut [0; 8]).unwrap(), 5);
        drop(job);
        unsafe {
            assert_eq!(WaitForSingleObject(child.as_raw_handle(), 500), 0);
            let mut code = 0;
            assert_ne!(GetExitCodeProcess(child.as_raw_handle(), &mut code), 0);
            assert_ne!(code, 259);
        }
    }
}
