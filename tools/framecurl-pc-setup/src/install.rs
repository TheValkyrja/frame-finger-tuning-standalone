use frame_pc_cleanup::{cleanup_legacy_autostart, CleanupOptions};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

const MANIFEST: &str = r#"{"name":"framecurl_link","directory":"","alwaysActivate":true,"resourceOnly":false,"hmd_presence":[],"loadPriority":-10}"#;
const DLL: &str = "bin/win64/driver_framecurl_link.dll";
const DAEMON: &str = "bin/win64/framecurl-link-daemon.exe";
const DESC: &str = "driver.vrdrivermanifest";

#[cfg(feature = "embedded")]
static PAYLOAD: (&[u8], &[u8]) = (
    include_bytes!(env!("FRAME_PC_DRIVER")),
    include_bytes!(env!("FRAME_PC_DAEMON")),
);
#[cfg(not(feature = "embedded"))]
static PAYLOAD: (&[u8], &[u8]) = (&[], &[]);

pub fn ready() -> bool {
    PAYLOAD.0.starts_with(b"MZ") && PAYLOAD.1.starts_with(b"MZ") && PAYLOAD.0 != PAYLOAD.1
}
fn invalid() -> io::Error {
    io::Error::other("unexpected PC installation")
}
fn checked(p: &Path, dir: bool) -> io::Result<bool> {
    match p.symlink_metadata() {
        Ok(m) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes() & 0x400 != 0 {
                    return Err(invalid());
                }
            }
            if m.is_symlink() || if dir { !m.is_dir() } else { !m.is_file() } {
                return Err(invalid());
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn config(base: &Path) -> io::Result<serde_json::Value> {
    Ok(serde_json::from_slice(&fs::read(
        base.join("openvr/openvrpaths.vrpath"),
    )?)?)
}
fn registered(base: &Path, root: &Path) -> io::Result<bool> {
    Ok(config(base)?["external_drivers"]
        .as_array()
        .is_some_and(|a| {
            a.iter().filter_map(|v| v.as_str()).any(|s| {
                s.replace('/', "\\")
                    .trim_end_matches('\\')
                    .eq_ignore_ascii_case(&root.to_string_lossy())
            })
        }))
}
fn stage(
    base: &Path,
    dll: &[u8],
    daemon: &[u8],
    register: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let link = base.join("FrameCurlLink");
    let root = link.join("framecurl_link");
    if !base.is_absolute() {
        return Err(invalid());
    }
    checked(&link, true)?;
    fs::create_dir_all(&link)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(link.join("install.lock"))?;
    lock.try_lock()?;
    if checked(&root, true)? {
        let desc = root.join(DESC);
        if !checked(&desc, false)? || fs::read_to_string(desc)?.trim() != MANIFEST {
            return Err(invalid());
        }
    }
    for sub in ["bin", "bin/win64"] {
        checked(&root.join(sub), true)?;
    }
    let mut rng = [0; 16];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut rng)
        .map_err(|_| invalid())?;
    let temp = link.join(format!("stage-{:032x}", u128::from_le_bytes(rng)));
    fs::create_dir(&temp)?;
    let files = [(DAEMON, daemon), (DLL, dll), (DESC, MANIFEST.as_bytes())];
    let mut journal = Vec::new();
    let result = (|| {
        for (i, (name, data)) in files.iter().enumerate() {
            checked(&root.join(name), false)?;
            let mut f = File::create_new(temp.join(i.to_string()))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        fs::create_dir_all(root.join("bin/win64"))?;
        for (i, (name, _)) in files.iter().enumerate() {
            let dest = root.join(name);
            let backup = temp.join(format!("old-{i}"));
            let had = checked(&dest, false)?;
            if had {
                fs::rename(&dest, &backup)?;
            }
            journal.push((dest.clone(), backup, had));
            fs::rename(temp.join(i.to_string()), &dest)?;
        }
        register(&root)
    })();
    if result.is_err() {
        for (dest, backup, had) in journal.into_iter().rev() {
            if dest.try_exists()? {
                fs::remove_file(&dest)?
            }
            if had {
                fs::rename(backup, dest)?
            }
        }
        if !root.join(DESC).exists() {
            for p in ["bin/win64", "bin", ""] {
                let _ = fs::remove_dir(root.join(p));
            }
        }
    }
    // Only files created by this invocation are removed. Keep recovery data if rollback failed.
    for i in 0..files.len() {
        let _ = fs::remove_file(temp.join(i.to_string()));
        let _ = fs::remove_file(temp.join(format!("old-{i}")));
    }
    let _ = fs::remove_dir(temp);
    result
}
pub fn install(base: PathBuf) -> Result<&'static str, &'static str> {
    if !ready() {
        return Err("请使用包含驱动和边车的 Windows 发布构建。");
    }
    let cfg = config(&base).map_err(|_| "请先运行一次 SteamVR。")?;
    let reg = PathBuf::from(cfg["runtime"][0].as_str().ok_or("未找到 SteamVR。")?)
        .join("bin/win64/vrpathreg.exe");
    if !reg.is_absolute() || !reg.is_file() {
        return Err("未找到 vrpathreg。");
    }
    let mut pending = false;
    stage(&base, PAYLOAD.0, PAYLOAD.1, |root| {
        let was_registered = registered(&base, root)?;
        if !was_registered {
            use std::os::windows::process::CommandExt;
            let result = Command::new(&reg)
                .creation_flags(0x08000000)
                .arg("adddriver")
                .arg(root)
                .output()?;
            if !result.status.success() || !registered(&base, root)? {
                return Err(invalid());
            }
        }
        let report = cleanup_legacy_autostart(CleanupOptions {
            local_app_data: base.clone(),
        });
        if !report.errors.is_empty() {
            if !was_registered {
                let _ = Command::new(&reg).arg("removedriver").arg(root).output();
            }
            return Err(invalid());
        }
        pending = report.pending_restart_cleanup;
        Ok(())
    })
    .map_err(|_| "安装未完成。请退出 SteamVR，检查驱动目录和旧版注册后重试。")?;
    Ok(if pending {
        "已注册。旧程序仍被占用，重启后再次执行安装以完成清理。"
    } else {
        "PC 驱动与边车已安装。请重新启动 SteamVR。"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sidecar_beside_driver_and_failed_registration_rolls_back() {
        let base = std::env::temp_dir().join(format!(
            "frame-setup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let link = base.join("FrameCurlLink");
        let root = link.join("framecurl_link");
        stage(&base, b"driver1", b"sidecar1", |r| {
            assert!(r.join(DLL).is_file() && r.join(DAEMON).is_file());
            Ok(())
        })
        .unwrap();
        fs::write(link.join("peer.bin"), b"keep").unwrap();
        assert!(stage(&base, b"driver2", b"sidecar2", |_| Err(invalid())).is_err());
        assert_eq!(fs::read(root.join(DLL)).unwrap(), b"driver1");
        assert_eq!(fs::read(root.join(DAEMON)).unwrap(), b"sidecar1");
        assert_eq!(fs::read(link.join("peer.bin")).unwrap(), b"keep");
        fs::write(root.join(DESC), b"foreign").unwrap();
        assert!(stage(&base, b"x", b"y", |_| Ok(())).is_err());
        fs::remove_dir_all(base).unwrap();
    }
}
