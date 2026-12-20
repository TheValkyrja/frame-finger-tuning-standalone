use super::*;
use frame_protocol::ipc::{REQUEST_TIMEOUT_MS, SOCKET_NAME};
use std::{
    io::{Seek, SeekFrom},
    mem::{size_of, size_of_val, zeroed},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixDatagram, UnixListener, UnixStream},
        },
    },
    sync::atomic::AtomicUsize,
};
struct Linux {
    home: PathBuf,
    uid: u32,
}
impl Linux {
    fn log(&self) -> Result<String> {
        let p = fs::read(self.home.join(".config/openvr/openvrpaths.vrpath"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v["log"][0].as_str().map(PathBuf::from))
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| self.home.join(".local/share/Steam/logs"));
        let mut file = File::open(p.join("vrlink.txt"))?;
        const MAX: u64 = 4 * 1024 * 1024;
        file.seek(SeekFrom::Start(file.metadata()?.len().saturating_sub(MAX)))?;
        let mut bytes = Vec::new();
        file.take(MAX).read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
    fn status(&self) -> Result<Driver> {
        let file = File::open(
            self.home
                .join(".local/share/frame-finger-release/state/settings-ui/curl-status.txt"),
        )?;
        let mut s = String::new();
        (&file).take(8192).read_to_string(&mut s)?;
        if file
            .metadata()?
            .modified()?
            .elapsed()
            .map_err(|_| invalid())?
            >= Duration::from_millis(1600)
        {
            return Err(invalid());
        }
        let fields: std::collections::HashMap<_, _> = s
            .split_whitespace()
            .filter_map(|s| s.split_once('='))
            .collect();
        let get = |k: &str| fields.get(k).copied().unwrap_or_default();
        let pid = get("pid").parse().map_err(|_| invalid())?;
        if pid <= 0 {
            return Err(invalid());
        }
        let mask = if get("live") == "true" && get("linked") == "true" {
            get("hands").parse().unwrap_or(0)
        } else {
            0
        };
        Ok(Driver { pid, mask })
    }
}
impl Host for Linux {
    fn uid(&self) -> u32 {
        self.uid
    }
    fn session(&self) -> Option<u32> {
        fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
            let pid = e.file_name().to_str()?.parse().ok()?;
            if e.metadata().ok()?.uid() != self.uid {
                return None;
            }
            (fs::read(e.path().join("comm")).ok()? == b"vrlinkrunthread\n").then_some(pid)
        })
    }
    fn permitted(&self, ip: Ipv4Addr) -> bool {
        self.log().is_ok_and(|s| addresses(&s).contains(&ip))
    }
    fn driver(&self) -> Driver {
        self.status().unwrap_or_default()
    }
    fn now_ns(&self) -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t is writable for the duration of clock_gettime.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } != 0 {
            return 0;
        }
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }
}
fn prepare(p: &Path, uid: u32) -> Result<()> {
    match p.symlink_metadata() {
        Ok(m) if m.uid() == uid && m.file_type().is_socket() => fs::remove_file(p),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
fn credentials(socket: &impl AsFd, pass: bool) -> Result<libc::ucred> {
    let fd = socket.as_fd().as_raw_fd();
    // SAFETY: both option buffers have the exact Linux ABI size and live through the call.
    unsafe {
        let mut cred: libc::ucred = zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let on: libc::c_int = 1;
        let rc = if pass {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as _,
            )
        } else {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if len as usize != size_of::<libc::ucred>() {
            return Err(invalid());
        }
        Ok(cred)
    }
}
impl Input for UnixDatagram {
    fn packet(&self, buf: &mut [u8; 1009]) -> Result<(usize, u32, i32)> {
        // SAFETY: aligned ancillary storage and iovec outlive recvmsg. Only consume
        // complete kernel-generated SCM_CREDENTIALS, never bytes in the payload.
        unsafe {
            let mut control = [0usize; 16];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = size_of_val(&control);
            let n = libc::recvmsg(self.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            let mut cred = None;
            while !c.is_null() {
                let h = &*c;
                if h.cmsg_level == libc::SOL_SOCKET {
                    if h.cmsg_type == libc::SCM_CREDENTIALS
                        && h.cmsg_len == libc::CMSG_LEN(size_of::<libc::ucred>() as _) as usize
                    {
                        cred = Some(libc::CMSG_DATA(c).cast::<libc::ucred>().read_unaligned());
                    } else if h.cmsg_type == libc::SCM_RIGHTS {
                        // recvmsg installs passed descriptors even if the packet is rejected.
                        let count =
                            (h.cmsg_len - libc::CMSG_LEN(0) as usize) / size_of::<libc::c_int>();
                        for i in 0..count {
                            libc::close(
                                libc::CMSG_DATA(c)
                                    .cast::<libc::c_int>()
                                    .add(i)
                                    .read_unaligned(),
                            );
                        }
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                return Err(invalid());
            }
            let u = cred.ok_or_else(invalid)?;
            Ok((n as usize, u.uid, u.pid))
        }
    }
}
fn ipc(mut sock: UnixStream, r: &Arc<Relay>) -> Result<()> {
    if credentials(&sock, false)?.uid != r.host.uid() {
        return Err(invalid());
    }
    let deadline = Instant::now() + Duration::from_millis(REQUEST_TIMEOUT_MS);
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(invalid)
    };
    let mut buf = [0; MAX_LINE_LEN];
    let mut n = 0;
    while n < buf.len() {
        sock.set_read_timeout(Some(remaining()?))?;
        let count = sock.read(&mut buf[n..])?;
        if count == 0 {
            return Err(invalid());
        }
        n += count;
        if buf[..n].contains(&b'\n') {
            break;
        }
    }
    let response = match Request::decode_line(&buf[..n]) {
        Ok(Request::Status) => r.request(Request::Status),
        Ok(req) => {
            // A slow peer transaction may finish after the caller's deadline.
            // Bound both the socket lifetime and the number of in-flight jobs.
            static JOBS: std::sync::OnceLock<Arc<AtomicUsize>> = std::sync::OnceLock::new();
            let jobs = JOBS.get_or_init(Arc::default);
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let relay = r.clone();
            service::worker(jobs, move || {
                if Instant::now() < deadline {
                    let _ = tx.send(relay.request(req));
                }
            });
            rx.recv_timeout(remaining()?).map_err(|_| invalid())?
        }
        Err(_) => Response::Error {
            code: "invalid_request".into(),
        },
    };
    sock.set_write_timeout(Some(remaining()?))?;
    sock.write_all(&response.encode_line().map_err(|_| invalid())?)
}
fn collect(input: &impl Input, r: &Relay, frames: &mut Frames) -> Result<()> {
    let driver = r.host.driver();
    frames.driver(driver.pid);
    let mut buf = [0; 1009];
    for _ in 0..32 {
        match input.packet(&mut buf) {
            Ok((n, uid, pid)) => frames.add(&buf[..n], r.host.now_ns(), r.host.uid(), uid, pid),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Other => continue,
            Err(e) => return Err(e),
        }
    }
    if let Some(p) = frames.publish(r.host.now_ns(), driver.mask) {
        r.publish(p)
    }
    Ok(())
}
pub fn serve(home: &Path) -> Result<()> {
    // SAFETY: getuid takes no arguments.
    let uid = unsafe { libc::getuid() };
    let root = PathBuf::from(format!("/run/user/{uid}"));
    let m = root.symlink_metadata()?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let lock = File::options()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("framecurl-v1.lock"))?;
    if !lock.metadata()?.is_file() || lock.metadata()?.uid() != uid {
        return Err(invalid());
    }
    lock.try_lock()?;
    let relay = Relay::new(
        home,
        Arc::new(Linux {
            home: home.into(),
            uid,
        }),
    )?;
    let data = root.join("framecurl-v1.sock");
    let ctl = root.join(SOCKET_NAME);
    prepare(&data, uid)?;
    prepare(&ctl, uid)?;
    let input = UnixDatagram::bind(&data)?;
    fs::set_permissions(&data, fs::Permissions::from_mode(0o600))?;
    credentials(&input, true)?;
    input.set_nonblocking(true)?;
    let listener = UnixListener::bind(&ctl)?;
    fs::set_permissions(&ctl, fs::Permissions::from_mode(0o600))?;
    let r = relay.clone();
    thread::Builder::new().spawn(move || {
        let workers = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            if let Ok(s) = stream {
                let relay = r.clone();
                service::worker(&workers, move || {
                    let _ = ipc(s, &relay);
                });
            } else {
                thread::sleep(Duration::from_millis(50))
            }
        }
    })?;
    let r = relay.clone();
    thread::Builder::new().spawn(move || {
        let mut listener = None;
        let mut failed = false;
        loop {
            match r.listen(&mut listener) {
                Ok(()) => failed = false,
                Err(e) => {
                    if !failed {
                        eprintln!("stream listener unavailable ({:?}), retrying", e.kind());
                    }
                    failed = true;
                    thread::sleep(Duration::from_secs(1));
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
    })?;
    let mut frames = Frames::default();
    loop {
        collect(&input, &relay, &mut frames)?;
        thread::sleep(Duration::from_millis(9));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_credentials_and_ipc() {
        let (a, b) = UnixDatagram::pair().unwrap();
        credentials(&b, true).unwrap();
        a.send(&[0; 1008]).unwrap();
        let uid = unsafe { libc::getuid() };
        assert_eq!(
            b.packet(&mut [0; 1009]).unwrap(),
            (1008, uid, std::process::id() as i32)
        );
        a.send(&[0; 1100]).unwrap();
        assert!(b.packet(&mut [0; 1009]).is_err());
        let home = crate::tests::Home::new();
        let r = Relay::new(
            &home.0,
            Arc::new(Linux {
                home: home.0.clone(),
                uid,
            }),
        )
        .unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .write_all(&Request::Status.encode_line().unwrap())
            .unwrap();
        ipc(server, &r).unwrap();
        assert!(matches!(
            Response::decode_line(&line(&mut client).unwrap()),
            Ok(Response::Status { .. })
        ));
    }
}
