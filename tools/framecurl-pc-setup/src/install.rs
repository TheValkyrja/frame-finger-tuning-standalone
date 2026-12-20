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

// Check the PE signature, x86-64 machine type, and executable vs DLL role.
// A debug build without embedded artifacts must never report readiness.
fn valid_image(data: &[u8], dll: bool) -> bool {
    if !data.starts_with(b"MZ") || data.len() < 64 {
        return false;
    }
    let offset = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
    let Some(pe) = data.get(offset..).and_then(|tail| tail.get(..26)) else {
        return false;
    };
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    pe.starts_with(b"PE\0\0\x64\x86")
        && pe[24..26] == [0x0b, 0x02]
        && flags & 2 != 0
        && (flags & 0x2000 != 0) == dll
}
pub fn ready() -> bool {
    valid_image(PAYLOAD.0, true) && valid_image(PAYLOAD.1, false)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PcStatus {
    pub steamvr_found: bool,
    pub driver_installed: bool,
    pub driver_registered: bool,
    pub paired: bool,
}

pub fn inspect(base: &Path) -> PcStatus {
    let steamvr_found = config(base)
        .ok()
        .and_then(|c| c["runtime"][0].as_str().map(PathBuf::from))
        .map(|r| r.join("bin/win64/vrpathreg.exe"))
        .is_some_and(|p| p.is_absolute() && p.is_file());
    let link = base.join("FrameCurlLink");
    let root = link.join("framecurl_link");
    let driver_installed = matches!(checked(&root.join(DLL), false), Ok(true))
        && matches!(checked(&root.join(DAEMON), false), Ok(true))
        && matches!(checked(&root.join(DESC), false), Ok(true));
    let driver_registered = matches!(registered(base, &root), Ok(true));
    let paired = matches!(checked(&link.join("peer.bin"), false), Ok(true));
    PcStatus {
        steamvr_found,
        driver_installed,
        driver_registered,
        paired,
    }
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
            if !result.status.success() || !matches!(registered(&base, root), Ok(true)) {
                // Registration may have taken effect before the external command failed.
                let _ = Command::new(&reg)
                    .creation_flags(0x08000000)
                    .arg("removedriver")
                    .arg(root)
                    .output();
                return Err(invalid());
            }
        }
        let report = cleanup_legacy_autostart(CleanupOptions {
            local_app_data: base.clone(),
        });
        if !report.errors.is_empty() {
            if !was_registered {
                use std::os::windows::process::CommandExt;
                let _ = Command::new(&reg)
                    .creation_flags(0x08000000)
                    .arg("removedriver")
                    .arg(root)
                    .output();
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

fn uninstall_stage(base: &Path, unregister: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    let link = base.join("FrameCurlLink");
    let root = link.join("framecurl_link");
    if !base.is_absolute() {
        return Err(invalid());
    }
    if !checked(&link, true)? {
        return Ok(());
    }
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(link.join("install.lock"))?;
    lock.try_lock()?;
    if checked(&root, true)? {
        let desc = root.join(DESC);
        if !checked(&desc, false)? || fs::read_to_string(&desc)?.trim() != MANIFEST {
            return Err(invalid());
        }
        unregister(&root)?;
        for name in [DAEMON, DLL, DESC] {
            let p = root.join(name);
            if checked(&p, false)? {
                fs::remove_file(&p)?;
            }
        }
        for dir in ["bin/win64", "bin", ""] {
            let p = root.join(dir);
            if checked(&p, true)? {
                let _ = fs::remove_dir(&p);
            }
        }
    } else {
        unregister(&root)?;
    }
    Ok(())
}

pub fn uninstall(base: PathBuf) -> Result<&'static str, &'static str> {
    let reg = config(&base)
        .ok()
        .and_then(|c| c["runtime"][0].as_str().map(PathBuf::from))
        .map(|r| r.join("bin/win64/vrpathreg.exe"))
        .filter(|p| p.is_absolute() && p.is_file());
    let mut pending = false;
    uninstall_stage(&base, |root| {
        if let Some(reg) = &reg {
            if matches!(registered(&base, root), Ok(true)) {
                use std::os::windows::process::CommandExt;
                let res = Command::new(reg)
                    .creation_flags(0x08000000)
                    .arg("removedriver")
                    .arg(root)
                    .output()?;
                if !res.status.success() || matches!(registered(&base, root), Ok(true)) {
                    return Err(invalid());
                }
            }
        }
        let report = cleanup_legacy_autostart(CleanupOptions {
            local_app_data: base.clone(),
        });
        if !report.errors.is_empty() {
            return Err(invalid());
        }
        pending = report.pending_restart_cleanup;
        Ok(())
    })
    .map_err(|_| "卸载未完成。请先退出 SteamVR 后重试。")?;
    Ok(if pending {
        "驱动已移除，旧程序仍被占用，重启后生效。配对信息已保留。"
    } else {
        "已移除 PC 驱动与旧自启项，配对信息已保留。"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_truncated_or_swapped_payloads() {
        for bytes in [&b"MZ"[..], &[0xff; 64], &[0; 128]] {
            assert!(!valid_image(bytes, true));
        }
        #[cfg(feature = "embedded")]
        {
            assert!(ready());
            assert!(!valid_image(PAYLOAD.0, false));
            assert!(!valid_image(PAYLOAD.1, true));
        }
    }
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
        assert!(uninstall_stage(&base, |_| Ok(())).is_err());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn uninstall_removes_driver_and_preserves_peer() {
        let base = std::env::temp_dir().join(format!(
            "frame-uninstall-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let link = base.join("FrameCurlLink");
        let root = link.join("framecurl_link");
        stage(&base, b"driver1", b"sidecar1", |_| Ok(())).unwrap();
        fs::write(link.join("peer.bin"), b"keep-peer").unwrap();
        let mut called = false;
        uninstall_stage(&base, |r| {
            assert_eq!(r, root);
            called = true;
            Ok(())
        })
        .unwrap();
        assert!(called);
        assert!(!root.exists());
        assert_eq!(fs::read(link.join("peer.bin")).unwrap(), b"keep-peer");
        fs::remove_dir_all(base).unwrap();
    }
}
