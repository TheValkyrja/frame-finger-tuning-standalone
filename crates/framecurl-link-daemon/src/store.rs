//! DPAPI-protected `peer.bin` v1/v2 storage and testable abstraction.
use frame_protocol::peer::{is_valid_private_ipv4, PeerConfigV2};
use std::{
    fs, io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub trait PeerStore: Send + Sync {
    fn load(&self) -> io::Result<Option<Zeroizing<PeerConfigV2>>>;
    fn save(&self, peer: &PeerConfigV2) -> io::Result<()>;
    /// Disk implementations must serialize this check with replacement and deletion.
    fn refresh(&self, peer: &PeerConfigV2, ip: Ipv4Addr) -> io::Result<bool> {
        let Some(mut current) = self.load()? else {
            return Ok(false);
        };
        if *current != *peer {
            return Ok(false);
        }
        current.host_cache = Some(ip);
        self.save(&current)?;
        Ok(true)
    }
}

pub fn update_host_cache(
    store: &dyn PeerStore,
    peer: &mut PeerConfigV2,
    ip: Ipv4Addr,
) -> io::Result<bool> {
    if !is_valid_private_ipv4(ip) || peer.host_cache == Some(ip) {
        return Ok(false);
    }
    if !store.refresh(peer, ip)? {
        return Ok(false);
    }
    peer.host_cache = Some(ip);
    Ok(true)
}

#[cfg(windows)]
mod dpapi {
    use std::{ffi::c_void, io, ptr};
    use zeroize::Zeroizing;

    #[repr(C)]
    struct Blob {
        n: u32,
        p: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            src: *const Blob,
            label: *const u16,
            salt: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            out: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            src: *const Blob,
            label: *mut *mut u16,
            salt: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            out: *mut Blob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(b: *mut c_void) -> *mut c_void;
    }

    pub fn transform(data: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
        if data.len() > 20_000 {
            return Err(io::Error::other("pairing too large"));
        }
        let src = Blob {
            n: data.len() as u32,
            p: data.as_ptr() as *mut u8,
        };
        let mut out = Blob {
            n: 0,
            p: ptr::null_mut(),
        };
        // SAFETY: Win32 DPAPI reads `src` for `src.n` bytes and allocates `out.p` via LocalAlloc,
        // which we copy out and immediately release with LocalFree.
        unsafe {
            let ok = if protect {
                CryptProtectData(
                    &src,
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &src,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut out,
                )
            };
            if ok == 0 || out.p.is_null() {
                return Err(io::Error::last_os_error());
            }
            let slice = std::slice::from_raw_parts(out.p, out.n as usize);
            let result = Zeroizing::new(slice.to_vec());
            LocalFree(out.p.cast());
            Ok(result)
        }
    }
}

pub struct FilePeerStore {
    root: PathBuf,
}

impl FilePeerStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join("peer.bin")
    }
}

impl PeerStore for FilePeerStore {
    fn load(&self) -> io::Result<Option<Zeroizing<PeerConfigV2>>> {
        let path = self.path();
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        #[cfg(windows)]
        let plain = dpapi::transform(&raw, false)?;
        #[cfg(not(windows))]
        let plain = Zeroizing::new(raw);

        let peer = PeerConfigV2::from_json_bytes(&plain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid peer.bin"))?;
        Ok(Some(Zeroizing::new(peer)))
    }

    fn save(&self, peer: &PeerConfigV2) -> io::Result<()> {
        let _lock = self.lock()?;
        self.write_peer(peer)
    }
    fn refresh(&self, peer: &PeerConfigV2, ip: Ipv4Addr) -> io::Result<bool> {
        let _lock = self.lock()?;
        let Some(mut current) = self.load()? else {
            return Ok(false);
        };
        if *current != *peer || !is_valid_private_ipv4(ip) {
            return Ok(false);
        }
        current.host_cache = Some(ip);
        self.write_peer(&current)?;
        Ok(true)
    }
}
impl FilePeerStore {
    fn lock(&self) -> io::Result<fs::File> {
        fs::create_dir_all(&self.root)?;
        let file = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("peer.lock"))?;
        file.lock()?;
        Ok(file)
    }
    pub fn forget(&self) -> io::Result<()> {
        let _lock = self.lock()?;
        match fs::remove_file(self.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
    fn write_peer(&self, peer: &PeerConfigV2) -> io::Result<()> {
        peer.validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid peer config"))?;
        fs::create_dir_all(&self.root)?;
        let plain = Zeroizing::new(serde_json::to_vec(peer).map_err(io::Error::other)?);
        #[cfg(windows)]
        let out = dpapi::transform(&plain, true)?;
        #[cfg(not(windows))]
        let out = plain;

        use std::io::Write;
        let tmp = self.root.join("peer.new");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, self.path())
    }
}

pub fn default_link_dir() -> io::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
        return Ok(PathBuf::from(dir).join("FrameCurlLink"));
    }
    Err(io::Error::other("LOCALAPPDATA not set"))
}

pub fn write_atomic_text(root: &Path, name: &str, text: &str) {
    let target = root.join(name);
    if fs::read_to_string(&target).unwrap_or_default() == text {
        return;
    }
    let tmp = root.join(format!("{name}.tmp"));
    if fs::write(&tmp, text).is_ok() {
        let _ = fs::rename(&tmp, &target);
    }
}
