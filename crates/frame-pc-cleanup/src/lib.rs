//! One-shot migration of the legacy SteamVR application, never the new driver.
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
#[cfg(windows)]
mod windows;
const KEY: &str = "frame.finger.tuning.autosync";

pub struct CleanupOptions {
    /// The current user's LOCALAPPDATA, not the driver installation folder.
    pub local_app_data: PathBuf,
}
#[derive(Default, Debug)]
pub struct CleanupReport {
    pub registration_cleaned: bool,
    pub legacy_files_removed: usize,
    pub pending_restart_cleanup: bool,
    pub errors: Vec<io::Error>,
}
fn invalid() -> io::Error {
    io::Error::other("unexpected legacy configuration")
}
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= 8 * 1024 * 1024 => fs::read(path).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(invalid()),
    }
}
fn parse(data: Option<&[u8]>, default: Value) -> io::Result<Value> {
    let v: Value = match data {
        Some(b) => serde_json::from_slice(b.strip_prefix(&[239, 187, 191]).unwrap_or(b))?,
        None => default,
    };
    if !v.is_object() {
        return Err(invalid());
    }
    Ok(v)
}
fn replace(
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    guard: &impl Fn() -> io::Result<bool>,
) -> io::Result<()> {
    if before == after {
        return Ok(());
    }
    let check = || -> io::Result<()> {
        if guard()? || read(path)?.as_deref() != before {
            return Err(io::Error::other("SteamVR 状态已变化，请重试。"));
        }
        Ok(())
    };
    check()?;
    let Some(bytes) = after else {
        return fs::remove_file(path);
    };
    let tmp = path.with_extension(format!("fft-{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)?;
    let res = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        check()?;
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    res
}
fn same_path(a: &str, b: &str) -> bool {
    a.replace('/', "\\")
        .eq_ignore_ascii_case(&b.replace('/', "\\"))
}

fn offline(cfg: &Path, manifest: &Path, running: &impl Fn() -> io::Result<bool>) -> io::Result<()> {
    let file = cfg.join("appconfig.json");
    let auto_dir = cfg.join("vrappconfig");
    if !cfg.is_absolute() || !cfg.is_dir() || cfg.is_symlink() || auto_dir.is_symlink() {
        return Err(invalid());
    }
    let auto = auto_dir.join(format!("{KEY}.vrappconfig"));
    let original = read(&file)?;
    let options = read(&auto)?;
    parse(options.as_deref(), json!({}))?;
    let mut app = parse(original.as_deref(), json!({"manifest_paths":[]}))?;
    let paths = app["manifest_paths"].as_array_mut().ok_or_else(invalid)?;
    if paths.iter().any(|p| !p.is_string()) {
        return Err(invalid());
    }
    let name = manifest.to_str().ok_or_else(invalid)?;
    let count = paths.len();
    paths.retain(|p| !same_path(p.as_str().unwrap_or_default(), name));
    let changed = paths.len() != count;
    let new = if changed {
        Some(serde_json::to_vec_pretty(&app)?)
    } else {
        original.clone()
    };
    let guard = || Ok(running()? || read(&auto)? != options);
    replace(&file, original.as_deref(), new.as_deref(), &guard)?;
    let finish = (|| {
        if guard()? || read(&file)? != new {
            return Err(invalid());
        }
        replace(&auto, options.as_deref(), None, &|| {
            Ok(running()? || read(&file)? != new)
        })
    })();
    if finish.is_err() && changed {
        // Do not overwrite concurrent edits, or write while SteamVR owns its configuration.
        replace(&file, new.as_deref(), original.as_deref(), running)?;
    }
    finish
}
fn retire(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => fs::remove_file(path).map(|_| true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => Err(invalid()),
    }
}
fn cleanup(
    root: &Path,
    report: &mut CleanupReport,
    unregister: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    if !root.is_absolute() || root.is_symlink() {
        return Err(invalid());
    }
    let manifest = root.join("framecurl-auto.vrmanifest");
    let original = read(&manifest)?;
    if let Some(bytes) = &original {
        let doc = parse(Some(bytes), Value::Null)?;
        let apps = doc["applications"].as_array().ok_or_else(invalid)?;
        if apps.len() != 1 || apps[0]["app_key"] != KEY {
            return Err(invalid());
        }
        if let Some(binary) = apps[0].get("binary_path_windows") {
            if !same_path(
                binary.as_str().ok_or_else(invalid)?,
                root.join("FrameCurlAuto.exe")
                    .to_str()
                    .ok_or_else(invalid)?,
            ) {
                return Err(invalid());
            }
        }
    }
    unregister(&manifest)?;
    report.registration_cleaned = true;
    if original.is_none() {
        return Ok(());
    }
    // Keep the ownership proof until every locked file has been retired.
    for name in [
        "auto.enabled",
        "FrameCurlAuto.previous",
        "FrameCurlAuto.exe",
        "framecurl-auto.vrmanifest",
    ] {
        if read(&manifest)? != original {
            return Err(invalid());
        }
        match retire(&root.join(name)) {
            Ok(removed) => report.legacy_files_removed += usize::from(removed),
            Err(e)
                if matches!(name, "FrameCurlAuto.exe" | "FrameCurlAuto.previous")
                    && matches!(e.raw_os_error(), Some(5 | 32 | 33)) =>
            {
                report.pending_restart_cleanup = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub fn cleanup_legacy_autostart(options: CleanupOptions) -> CleanupReport {
    let mut report = CleanupReport::default();
    let base = options.local_app_data;
    let result = cleanup(&base.join("FrameCurlLink"), &mut report, |manifest| {
        let paths = parse(
            read(&base.join("openvr/openvrpaths.vrpath"))?.as_deref(),
            Value::Null,
        )?;
        #[cfg(windows)]
        {
            if windows::running()? {
                let runtime = PathBuf::from(paths["runtime"][0].as_str().ok_or_else(invalid)?);
                windows::unregister(&runtime.join("bin/win64/openvr_api.dll"), manifest)
            } else {
                offline(
                    Path::new(paths["config"][0].as_str().ok_or_else(invalid)?),
                    manifest,
                    &windows::running,
                )
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (paths, manifest);
            Err(io::Error::other("Windows required"))
        }
    });
    if let Err(e) = result {
        report.errors.push(e)
    }
    report
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp(case: &str) -> Temp {
        let p = std::env::temp_dir().join(format!(
            "fft-offline-{}-{case}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        Temp(p)
    }

    #[test]
    fn guarded_migration() {
        let tmp = temp("clean");
        let root = &tmp.0;
        let manifest = root.join("framecurl-auto.vrmanifest");
        let file = root.join("appconfig.json");
        let auto = root.join(format!("vrappconfig/{KEY}.vrappconfig"));
        fs::create_dir(root.join("vrappconfig")).unwrap();
        fs::write(&auto, b"{}").unwrap();
        fs::write(
            &manifest,
            serde_json::to_vec(&json!({"applications":[{"app_key":KEY}]})).unwrap(),
        )
        .unwrap();
        for n in [
            "peer.bin",
            "auto.enabled",
            "FrameCurlAuto.exe",
            "FrameCurlAuto.previous",
            "framecurl_link",
        ] {
            fs::write(root.join(n), b"data").unwrap();
        }
        fs::write(
            &file,
            serde_json::to_vec(&json!({"manifest_paths":["other",manifest,manifest],"custom":12}))
                .unwrap(),
        )
        .unwrap();
        for _ in 0..2 {
            cleanup(root, &mut CleanupReport::default(), |p| {
                offline(root, p, &|| Ok(false))
            })
            .unwrap();
        }
        assert_eq!(
            parse(read(&file).unwrap().as_deref(), Value::Null).unwrap(),
            json!({"manifest_paths":["other"],"custom":12})
        );
        for n in ["peer.bin", "framecurl_link"] {
            assert_eq!(fs::read(root.join(n)).unwrap(), b"data")
        }
        assert!(!auto.exists() && !manifest.exists() && !root.join("FrameCurlAuto.exe").exists());
    }
    #[test]
    fn refuse_corruption_or_races() {
        let tmp = temp("race");
        let file = tmp.0.join("appconfig.json");
        let manifest = tmp.0.join("ours");
        for data in ["bad", "{}", r#"{"manifest_paths":[false]}"#] {
            fs::write(&file, data).unwrap();
            assert!(offline(&tmp.0, &manifest, &|| Ok(false)).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), data);
        }
        let bytes = serde_json::to_vec(&json!({"manifest_paths":[manifest]})).unwrap();
        fs::write(&file, &bytes).unwrap();
        let calls = Cell::new(0);
        assert!(offline(&tmp.0, &manifest, &|| {
            calls.set(calls.get() + 1);
            Ok(calls.get() >= 2)
        })
        .is_err());
        assert_eq!(fs::read(&file).unwrap(), bytes);
        fs::write(
            tmp.0.join("framecurl-auto.vrmanifest"),
            br#"{"applications":[{"app_key":"foreign"}]}"#,
        )
        .unwrap();
        assert!(cleanup(&tmp.0, &mut CleanupReport::default(), |_| panic!()).is_err());
    }
}
