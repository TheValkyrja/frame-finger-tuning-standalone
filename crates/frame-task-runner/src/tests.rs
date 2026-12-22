use super::*;
use flate2::{write::GzEncoder, Compression};
use frame_protocol::manifest::*;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
};
use TaskAction::*;
#[derive(Default)]
struct Mock {
    registered: Cell<bool>,
    old_active: Cell<bool>,
    old_enabled: Cell<bool>,
    stream: Cell<bool>,
    crash: Cell<Option<TaskPhase>>,
    fail: Cell<u8>,
    panel_expected: Cell<Option<bool>>,
    steamvr_restarts: Cell<u32>,
    relay_restarts: Cell<u32>,
    panel_running: Cell<bool>,
    panel_stops: Cell<u32>,
    panel_launches: Cell<u32>,
    dash_unregisters: Cell<u32>,
    manager_open: Cell<bool>,
    manager_relaunches: Cell<u32>,
}
impl SystemOps for Mock {
    fn checkpoint(&self, p: TaskPhase) {
        if self.crash.get() == Some(p) {
            self.crash.set(None);
            panic!("power loss")
        }
    }
    fn systemctl_is_enabled(&self, _: &str) -> Result<bool> {
        Ok(self.old_enabled.get())
    }
    fn systemctl_is_active(&self, u: &str) -> Result<bool> {
        Ok(u != deploy::OLD || self.old_active.get())
    }
    fn systemctl_start(&self, u: &str) -> Result<()> {
        if u == deploy::OLD {
            self.old_active.set(true)
        }
        Ok(())
    }
    fn systemctl_restart(&self, u: &str) -> Result<()> {
        if u == STEAM {
            self.steamvr_restarts.set(self.steamvr_restarts.get() + 1);
        } else if u == UNITS[1] {
            self.relay_restarts.set(self.relay_restarts.get() + 1);
        }
        Ok(())
    }
    fn systemctl_enable(&self, u: &str) -> Result<()> {
        if u == deploy::OLD {
            self.old_enabled.set(true)
        }
        Ok(())
    }
    fn systemctl_disable(&self, u: &str) -> Result<()> {
        if u == deploy::OLD {
            self.old_enabled.set(false);
            self.old_active.set(false)
        }
        Ok(())
    }
    fn systemctl_daemon_reload(&self) -> Result<()> {
        Ok(())
    }
    fn vrpathreg_add_driver(&self, path: &Path) -> Result<()> {
        assert!(path.join("driver.vrdrivermanifest").exists());
        assert!(!self.registered.replace(true));
        Ok(())
    }
    fn vrpathreg_remove_driver(&self, _: &Path) -> Result<()> {
        assert!(self.registered.replace(false));
        Ok(())
    }
    fn vrpathreg_find_driver(&self, name: &str) -> Result<bool> {
        Ok(name == DRIVER && self.registered.get())
    }
    fn dashboard_register(&self, h: &Path, p: &Path) -> Result<()> {
        assert!(h.is_file() && p.is_file());
        Ok(())
    }
    fn dashboard_unregister(&self, _: &Path, _: &Path) -> Result<()> {
        self.dash_unregisters.set(self.dash_unregisters.get() + 1);
        Ok(())
    }
    fn dashboard_enable(&self, _: &Path, _: &Path) -> Result<()> {
        Ok(())
    }
    fn is_steam_link_streaming(&self) -> Result<bool> {
        Ok(self.stream.get())
    }
    fn running_panel_pids(&self) -> Result<Vec<u32>> {
        Ok(if self.panel_running.get() {
            vec![4242]
        } else {
            vec![]
        })
    }
    fn terminate_panel(&self, _: u32) -> Result<()> {
        self.panel_stops.set(self.panel_stops.get() + 1);
        self.panel_running.set(false);
        Ok(())
    }
    fn launch_panel(&self, launcher: &Path) -> Result<()> {
        assert!(launcher.is_file());
        self.panel_launches.set(self.panel_launches.get() + 1);
        self.panel_running.set(true);
        Ok(())
    }
    fn running_manager_sessions(&self) -> Result<Vec<ops::ManagerSession>> {
        Ok(if self.manager_open.get() {
            vec![(7777, vec![("WAYLAND_DISPLAY".into(), "wayland-0".into())])]
        } else {
            vec![]
        })
    }
    fn relaunch_manager(&self, exe: &Path, sessions: &[ops::ManagerSession]) -> Result<()> {
        assert!(exe.is_file() && !sessions.is_empty());
        self.manager_relaunches
            .set(self.manager_relaunches.get() + 1);
        Ok(())
    }
    fn capture_reference_poses(&self, _: &Path, _: &Path) -> Result<()> {
        Err(err("poses"))
    }
    fn validate_desktop_file(&self, p: &Path) -> Result<()> {
        require(!fs::read_to_string(p)?.contains("__EXEC_PATH__"), "desktop")
    }
    fn wait_ready(&self, _: &Path, _: u64, expect_panel: bool) -> Result<()> {
        self.panel_expected.set(Some(expect_panel));
        let n = self.fail.get();
        self.fail.set(n.saturating_sub(1));
        require(n == 0, "verify")
    }
}
// Exercise the default readiness loop with a fixed clock and no real sleeps.
struct Readiness {
    active: bool,
    panel: bool,
    now: u64,
}
impl SystemOps for Readiness {
    fn systemctl_is_active(&self, unit: &str) -> Result<bool> {
        assert_eq!(unit, STEAM);
        Ok(self.active)
    }
    fn running_panel_pids(&self) -> Result<Vec<u32>> {
        Ok(if self.panel { vec![42] } else { vec![] })
    }
    fn now_unix_ms(&self) -> u64 {
        self.now
    }
    fn sleep(&self, _: std::time::Duration) {}
    fn systemctl_start(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    fn systemctl_restart(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    fn systemctl_enable(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    fn systemctl_disable(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    fn systemctl_daemon_reload(&self) -> Result<()> {
        unreachable!()
    }
    fn vrpathreg_add_driver(&self, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn vrpathreg_remove_driver(&self, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn vrpathreg_find_driver(&self, _: &str) -> Result<bool> {
        unreachable!()
    }
    fn dashboard_register(&self, _: &Path, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn dashboard_unregister(&self, _: &Path, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn dashboard_enable(&self, _: &Path, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn is_steam_link_streaming(&self) -> Result<bool> {
        unreachable!()
    }
    fn terminate_panel(&self, _: u32) -> Result<()> {
        unreachable!()
    }
    fn capture_reference_poses(&self, _: &Path, _: &Path) -> Result<()> {
        unreachable!()
    }
    fn validate_desktop_file(&self, _: &Path) -> Result<()> {
        unreachable!()
    }
}

#[test]
fn default_readiness_checks_steam_only_when_disabled_and_both_files_when_enabled() {
    use std::time::{Duration, UNIX_EPOCH};
    let f = Test::new();
    let root = &f.r.root;
    let state = root.join(STATE);
    let stamp = 1_700_000_000_000;
    let since = stamp + 1000;
    let mut ops = Readiness {
        active: false,
        panel: false,
        now: since,
    };
    assert!(ops.wait_ready(root, since, false).is_err());
    ops.active = true;
    ops.wait_ready(root, since, false).unwrap();
    assert!(ops.wait_ready(root, since, true).is_err());
    ops.panel = true;
    assert!(ops.wait_ready(root, since, true).is_err());

    // Only test-directory file metadata is needed for heartbeat freshness.
    fs::create_dir_all(&state).unwrap();
    let set_time = |path: &Path| {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_millis(stamp))
            .unwrap()
    };
    let fixture = state.join("empty-fixture");
    File::create_new(&fixture).unwrap();
    set_time(&fixture);
    fs::rename(fixture, state.join("ui-heartbeat.txt")).unwrap();
    assert!(ops.wait_ready(root, since, true).is_err());
    let status = state.join("curl-status.txt");
    write(&status, b"linked=false refs_ready=true").unwrap();
    set_time(&status);
    assert!(ops.wait_ready(root, since, true).is_err());
    write(&status, b"linked=true refs_ready=true").unwrap();
    set_time(&status);
    ops.wait_ready(root, since, true).unwrap();
    ops.panel = false;
    assert!(ops.wait_ready(root, since, true).is_err());
    ops.panel = true;
    ops.now = since + 1;
    assert!(ops.wait_ready(root, since + 1, true).is_err());
    ops.now = stamp + 3001;
    assert!(ops.wait_ready(root, since, true).is_err());
}

type Entries = Vec<(String, Vec<u8>, u8)>;
struct Test {
    r: Runner<Mock>,
    keys: [Ed25519KeyPair; 2],
}
impl Drop for Test {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.r.home);
    }
}
impl Test {
    fn new() -> Self {
        let keys = [0, 1].map(|_| {
            Ed25519KeyPair::from_pkcs8(
                Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .unwrap()
                    .as_ref(),
            )
            .unwrap()
        });
        let public = |i: usize| Some(keys[i].public_key().as_ref().try_into().unwrap());
        let home = std::env::temp_dir().join(unique().unwrap());
        fs::create_dir(&home).unwrap();
        Self {
            r: Runner::new(
                &home,
                Mock::default(),
                Keys {
                    primary: public(0),
                    secondary: public(1),
                },
            ),
            keys,
        }
    }
    fn entries(&self, v: u8, k: usize) -> Entries {
        let mut files = BTreeMap::new();
        let mut inner = BTreeMap::new();
        for name in DRIVER_FILES {
            let data = match name {
                "launch-frame-release.py" => {
                    format!("FRAME_FINGER_PROJECT = '{PROJECT}'\n").into_bytes()
                }
                _ => vec![v],
            };
            inner.insert(name, hash(&data));
            files.insert(format!("driver/{name}"), data);
        }
        let payload = serde_json::to_vec(&inner).unwrap();
        let rid = canonical_driver_release_id(&payload).unwrap();
        files.insert("driver/payload.json".into(), payload);
        files.insert("driver/install.sh".into(), b"outer only".to_vec());
        if v == 1 {
            files.insert("manager/legacy/old-tool".into(), vec![1]);
        } else {
            files.insert("manager/new-tool".into(), vec![v]);
        }
        for n in ["frame-app", "frame-task-runner", "frame-tuning-relay"] {
            files.insert(format!("manager/{n}"), vec![v]);
        }
        for n in UNITS {
            files.insert(format!("manager/systemd/{n}"), vec![v]);
        }
        for n in DESKTOP {
            files.insert(
                format!("manager/desktop/{n}"),
                b"# Frame Finger\nExec=__EXEC_PATH__".to_vec(),
            );
        }
        let m = BundleManifest {
            schema_ver: 1,
            project: PROJECT.into(),
            release_ver: format!("1.0.{v}"),
            release_seq: v as u64,
            arch: "aarch64".into(),
            driver_release_id: rid,
            total_bytes: files.values().map(|b| b.len() as u64).sum(),
            key_id: TRUSTED_KEY_IDS[k].into(),
            files: files
                .iter()
                .map(|(n, b)| {
                    (
                        n.clone(),
                        BundleFileEntry {
                            sha256: hash(b),
                            size: b.len() as u64,
                            mode: 0o755,
                        },
                    )
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&m).unwrap();
        let sig = self.keys[k].sign(&bytes);
        let mut out = vec![
            (MANIFEST.into(), bytes, b'0'),
            (SIG.into(), sig.as_ref().to_vec(), b'0'),
        ];
        out.extend(files.into_iter().map(|(n, b)| (n, b, b'0')));
        out
    }
    fn pack(&self, entries: Entries) -> PathBuf {
        let path = self.r.home.join("test.tar.gz");
        let mut tar = tar::Builder::new(GzEncoder::new(
            File::create(&path).unwrap(),
            Compression::fast(),
        ));
        for (name, bytes, ty) in entries {
            let mut h = tar::Header::new_ustar();
            h.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            h.set_entry_type(tar::EntryType::new(ty));
            h.set_mode(0o755);
            h.set_size(bytes.len() as u64);
            h.set_cksum();
            tar.append(&h, &bytes[..]).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
        path
    }
    fn install(&self, v: u8, allow: bool) -> Result<()> {
        let path = self.pack(self.entries(v, v as usize % 2));
        let result = self.r.execute(
            Install,
            Options {
                bundle: Some(path.clone()),
                allow_downgrade: allow,
                ..Options::default()
            },
        );
        fs::remove_file(path)?;
        result.map(drop)
    }
    fn run(&self, a: TaskAction) -> Result<()> {
        self.r.execute(a, Options::default()).map(drop)
    }
    fn check(&self, v: u8) {
        let current = self.r.manager.join("current");
        assert_eq!(current.join("legacy/old-tool").is_file(), v == 1);
        assert_eq!(current.join("legacy").exists(), v == 1);
        assert_eq!(current.join("new-tool").is_file(), v != 1);
        let dashboard: Value = read(&self.r.root.join("dashboard.vrmanifest")).unwrap();
        assert_eq!(
            dashboard["applications"][0]["strings"]["zh_cn"]["name"],
            "Frame 指尖调校"
        );
        assert!(!self.r.active().exists());
        assert!(!self
            .r
            .root
            .join("releases")
            .join(self.r.selected().unwrap())
            .join("install.sh")
            .exists());
        assert!(self.r.ops.registered.get());
        for p in [LIB, "manager/current/frame-app"] {
            assert!(fs::read(self.r.root.join(p)).unwrap() == [v]);
        }
        let g = self.r.generations().unwrap().unwrap();
        assert_eq!(
            self.r.checked_generation(&g.current).unwrap().release_seq,
            v as u64
        );
    }
}
#[test]
fn signed_rotation_and_tampering() {
    let f = Test::new();
    let dir = f.r.home.join("stage");
    for k in 0..2 {
        let p = f.pack(f.entries(1, k));
        assert!(unpack(&p, dir.clone(), RELEASE_KEYS).is_err());
        drop(unpack(&p, dir.clone(), f.r.keys).unwrap());
    }
    for i in 0..8 {
        let mut e = f.entries(1, 0);
        match i {
            0 => e[0].1.push(b' '),
            6 => {
                let mut m = BundleManifest::from_json_bytes(&e[0].1).unwrap();
                m.key_id = "unknown".into();
                e[0].1 = serde_json::to_vec(&m).unwrap();
                e[1].1 = f.keys[0].sign(&e[0].1).as_ref().to_vec();
            }
            1 => e[2].1[0] ^= 1,
            2 => {
                e[1].1.pop();
            }
            3 => e[1].1 = f.keys[1].sign(&e[0].1).as_ref().to_vec(),
            4 => e.push(("manager/orphan".into(), vec![0], b'0')),
            5 => e.push(e[2].clone()),
            _ => {
                let mut m = BundleManifest::from_json_bytes(&e[0].1).unwrap();
                m.driver_release_id = "0".repeat(64);
                e[0].1 = serde_json::to_vec(&m).unwrap();
                e[1].1 = f.keys[0].sign(&e[0].1).as_ref().to_vec();
            }
        }
        assert!(unpack(&f.pack(e), dir.clone(), f.r.keys).is_err());
        assert!(!dir.exists());
    }
}
#[test]
fn unsafe_entries() {
    let f = Test::new();
    let dir = f.r.home.join("stage");
    for (name, ty) in [
        ("../evil", b'0'),
        ("/tmp/x", b'0'),
        ("a\\b", b'0'),
        ("link", b'1'),
        ("sym", b'2'),
        ("char", b'3'),
        ("block", b'4'),
        ("fifo", b'6'),
        ("sparse", b'S'),
    ] {
        let mut e = f.entries(1, 0);
        e.push((name.into(), vec![], ty));
        assert!(unpack(&f.pack(e), dir.clone(), f.r.keys).is_err());
        assert!(!dir.exists() && !f.r.home.join("evil").exists());
    }
}
#[test]
fn limits() {
    use std::io::Read;
    let f = Test::new();
    let p = f.r.home.join("size.tar.gz");
    for sizes in [
        vec![MAX_FILE_BYTES + 1],
        vec![MAX_FILE_BYTES, MAX_FILE_BYTES, MAX_FILE_BYTES],
        vec![0; 257],
    ] {
        let mut t = tar::Builder::new(GzEncoder::new(
            File::create(&p).unwrap(),
            Compression::fast(),
        ));
        for (i, n) in sizes.into_iter().enumerate() {
            let mut h = tar::Header::new_ustar();
            h.set_size(n);
            h.set_cksum();
            t.append_data(&mut h, i.to_string(), std::io::repeat(0).take(n))
                .unwrap();
        }
        t.into_inner().unwrap().finish().unwrap();
        let dir = f.r.home.join("stage");
        let result = unpack(&p, dir.clone(), f.r.keys);
        let e = result.err().unwrap();
        assert!(matches!(
            e.to_string().as_str(),
            "size" | "total" | "duplicate"
        ));
        assert!(!dir.exists());
    }
}
#[test]
fn offline_lifecycle() {
    let f = Test::new();
    f.install(1, false).unwrap();
    assert_eq!(
        f.run(Rollback).unwrap_err().to_string(),
        "NoPreviousGeneration"
    );
    let state = f.r.root.join(STATE);
    write(&state.join("language.txt"), b"zh").unwrap();
    f.run(Disable).unwrap();
    assert!(f.r.disabled());
    assert_eq!(f.r.ops.panel_expected.get(), Some(false));
    f.install(2, false).unwrap();
    assert_eq!(f.r.ops.panel_expected.get(), Some(false));
    f.r.ops.fail.set(1);
    assert!(f.run(Enable).is_err());
    assert!(f.r.disabled() && !f.r.active().exists());
    assert_eq!(f.r.ops.panel_expected.get(), Some(false));
    f.run(Enable).unwrap();
    assert!(!f.r.disabled());
    assert_eq!(f.r.ops.panel_expected.get(), Some(true));
    remove(&f.r.root.join(LIB)).unwrap();
    f.run(Repair).unwrap();
    f.check(2);
    f.run(Uninstall).unwrap();
    assert_eq!(f.r.ops.panel_expected.get(), Some(false));
    assert!(!f.r.ops.registered.get());
    assert!(state.join("language.txt").exists());
    assert!(!f.r.manager.join("current").exists());
}
#[test]
fn generations_and_downgrade() {
    let f = Test::new();
    f.install(1, false).unwrap();
    f.install(2, false).unwrap();
    assert_eq!(f.install(1, false).unwrap_err().to_string(), "downgrade");
    f.check(2);
    f.run(Rollback).unwrap();
    f.check(1);
    f.install(3, false).unwrap();
    f.install(2, true).unwrap();
    f.check(2);
    assert_eq!(
        fs::read_dir(f.r.manager.join("generations"))
            .unwrap()
            .count(),
        2
    );
}
#[test]
fn crash_boundaries() {
    use TaskPhase::*;
    for phase in [BackedUp, Switched, RestartingSteamvr, Verifying] {
        let f = Test::new();
        f.install(1, false).unwrap();
        let language = f.r.root.join(STATE).join("language.txt");
        write(&language, b"zh").unwrap();
        f.r.ops.crash.set(Some(phase));
        assert!(catch_unwind(AssertUnwindSafe(|| f.install(2, false))).is_err());
        let t: TaskRecord = read(&f.r.active()).unwrap();
        assert_eq!(t.phase, phase);
        f.run(Resume).unwrap();
        f.check(if matches!(phase, BackedUp | Switched) {
            1
        } else {
            2
        });
        assert!(fs::read(language).unwrap() == b"zh");
        assert!(f.r.status(Some(&t.task_id)).is_ok());
    }
}
#[test]
fn failed_restore_keeps_backup() {
    let f = Test::new();
    f.install(1, false).unwrap();
    f.r.ops.fail.set(1);
    assert!(f.install(2, false).is_err());
    f.check(1);
    f.r.ops.fail.set(2);
    assert!(f.install(2, false).is_err());
    let t: TaskRecord = read(&f.r.active()).unwrap();
    assert_eq!(t.status, TaskStatus::RestoreFailed);
    assert!(f.r.backup(&t).is_dir());
}
#[test]
fn stream_and_lock() {
    let f = Test::new();
    f.r.ops.stream.set(true);
    assert_eq!(f.install(1, false).unwrap_err().to_string(), "stream");
    assert!(!f.r.root.exists());
    f.r.ops.stream.set(false);
    f.install(1, false).unwrap();
    let l = File::open(f.r.manager.join("task-runner.lock")).unwrap();
    l.try_lock().unwrap();
    assert_eq!(f.run(Disable).unwrap_err().to_string(), "busy");
}
#[test]
fn corrupted_offline_generation_is_not_executed() {
    let f = Test::new();
    f.install(1, false).unwrap();
    let id = f.r.generations().unwrap().unwrap().current;
    write(
        &f.r.gen(&id).join("driver/frame-release-dashboard"),
        b"changed",
    )
    .unwrap();
    assert_eq!(f.run(Repair).unwrap_err().to_string(), "digest");
    assert!(f.r.ops.registered.get());
    assert!(!f.r.active().exists());
}

#[cfg(unix)]
#[test]
fn symlink_in_home_is_rejected_before_mutation() {
    let f = Test::new();
    let outside = f.r.home.join("other");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, f.r.home.join(".local")).unwrap();
    assert!(f.install(1, false).is_err());
    assert!(fs::read_dir(outside).unwrap().next().is_none());
}

#[test]
fn migration() {
    for legacy in [true, false] {
        let f = Test::new();
        let r = &f.r;
        let state = r.root.join(STATE);
        let id = if legacy {
            "02e98d829a6e7cfe066b7c6cd3d67dcf5466456dc08f04b3d46aaf0041d05f35".into()
        } else {
            "a".repeat(64)
        };
        save(&r.root.join("selection.json"), &json!({"current":id})).unwrap();
        if !legacy {
            write(&r.root.join("releases").join(id).join("launch-frame-release.py"),b"FRAME_FINGER_PROJECT = 'WhitefoxQAQ/frame-finger-tuning'\nFRAME_FINGER_VERSION = '0.6.0'").unwrap();
        }
        let mut profile = String::from("FRAME_FINGER_PROFILE_1 1\n");
        for i in 0..8 {
            profile += &format!("{} {} 1 manual 0.5\n", i / 4, i % 4);
        }
        for n in CALIBRATION_FILES {
            let val: &[u8] = match *n {
                "preferences.txt" => profile.as_bytes(),
                "spread-mode.txt" | "spread-deadzone.txt" => b"1",
                _ => b"25",
            };
            write(&state.join(n), val).unwrap();
        }
        save(&state.join("pc-disabled.json"), &json!({"mode":13})).unwrap();
        f.install(2, false).unwrap();
        for n in CALIBRATION_FILES {
            let expected: &[u8] = match *n {
                "preferences.txt" => profile.as_bytes(),
                "spread-mode.txt" | "spread-deadzone.txt" => b"1",
                _ => b"25",
            };
            assert_eq!(fs::read(state.join(n)).unwrap(), expected);
        }
        assert_eq!(r.ops.panel_expected.get(), Some(false));
        assert!(r.disabled() && fs::read(state.join("curl-mode.txt")).unwrap() == b"0\n");
        assert!(state.join("reference-pending").exists());
    }
}
#[test]
fn unknown_settings_and_poses() {
    let f = Test::new();
    let p = f.r.root.join(STATE).join("preferences.txt");
    write(&p, b"corrupt").unwrap();
    f.install(1, false).unwrap();
    assert!(!p.exists());
    assert!(f.r.manager.join("quarantine").exists());
    let mut b = vec![0; 3968];
    for i in 0..124 {
        let j = 32 * i + if i == 39 || i == 101 { 20 } else { 16 };
        b[j..j + 4].copy_from_slice(&1f32.to_le_bytes());
    }
    assert!(settings::valid_reference(&b));
    b[16..20].copy_from_slice(&f32::NAN.to_le_bytes());
    assert!(!settings::valid_reference(&b));
}
#[test]
fn launcher_sees_disable_and_disabled_upgrade() {
    let f = Test::new();
    f.install(1, false).unwrap();
    let state = f.r.root.join(STATE);
    let marker = state.join("pc-disabled.json");
    let old = state.join("disabled.json");
    let mode = state.join("curl-mode.txt");
    write(&mode, b"9\n").unwrap();
    f.run(Disable).unwrap();
    assert!(marker.is_file());
    fs::rename(&marker, &old).unwrap();
    f.install(2, false).unwrap();
    assert!(marker.is_file() && !old.exists());
    assert_eq!(fs::read_to_string(&mode).unwrap(), "0\n");
    f.run(Enable).unwrap();
    assert!(!marker.exists());
    assert_eq!(fs::read_to_string(mode).unwrap(), "9\n");
}
#[test]
fn legacy_unit_migration_and_rollback() {
    let f = Test::new();
    let unit = f.r.home.join(".config/systemd/user").join(deploy::OLD);
    write(&unit, b"# foreign\n").unwrap();
    assert!(f.install(1, false).is_err());
    write(&unit,b"# FrameCurlAuto v1\n[Service]\nExecStart=/usr/bin/python3 -B %h/.local/share/framecurl-auto/auto-host.py\n").unwrap();
    let o = &f.r.ops;
    o.old_enabled.set(true);
    o.old_active.set(true);
    o.fail.set(1);
    assert!(f.install(1, false).is_err());
    assert!(o.old_enabled.get() && o.old_active.get());
    f.install(1, false).unwrap();
    assert!(!o.old_enabled.get() && !o.old_active.get());
    assert!(unit.exists());
}
#[test]
fn release_keys_are_provisioned_and_distinct() {
    let p = RELEASE_KEYS
        .primary
        .expect("primary release key provisioned");
    let s = RELEASE_KEYS
        .secondary
        .expect("secondary release key provisioned");
    assert_ne!(p, [0u8; 32]);
    assert_ne!(s, [0u8; 32]);
    assert_ne!(p, s);
}
#[test]
fn signed_online_update_binds_start_version_and_sequence() {
    let f = Test::new();
    f.install(1, false).unwrap();
    let status = f.r.status(None).unwrap();
    assert_eq!(status["release_ver"], "1.0.1");
    assert_eq!(status["release_seq"], 1);
    let start = f.r.generations().unwrap().unwrap().current;
    let run = |v: u8, k: usize, ver: &str, from: &str| {
        let path = f.pack(f.entries(v, k));
        f.r.execute(
            Install,
            Options {
                bundle: Some(path),
                expected_ver: Some(ver.into()),
                from_generation: Some(from.into()),
                strict_seq: true,
                ..Options::default()
            },
        )
    };
    assert!(run(1, 0, "1.0.1", &start).is_err());
    assert!(run(2, 0, "1.0.3", &start).is_err());
    assert!(run(2, 0, "1.0.2", &"0".repeat(64)).is_err());
    f.check(1);
    run(2, 0, "1.0.2", &start).unwrap();
    f.r.ops.crash.set(Some(TaskPhase::BackedUp));
    let t = run(2, 0, "1.0.2", &start).unwrap().unwrap();
    assert_eq!(t.phase, TaskPhase::Committed);
    f.r.ops.crash.set(None);
    assert!(run(3, 1, "1.0.3", &start).is_err());
    f.check(2);
    f.run(Repair).unwrap();
    f.run(Rollback).unwrap();
    f.check(1);
}
#[test]
fn manager_only_upgrade_skips_steamvr_restart_while_restarting_relay() {
    let f = Test::new();
    // 1. Initial install restarts SteamVR once and restarts relay once.
    f.install(1, false).unwrap();
    assert_eq!(f.r.ops.steamvr_restarts.get(), 1);
    assert_eq!(f.r.ops.relay_restarts.get(), 1);

    // 2. Build a v2 bundle whose driver/ payload is byte-identical to v1 while manager/ changes.
    let mut files = BTreeMap::new();
    let mut inner = BTreeMap::new();
    for name in DRIVER_FILES {
        let data = match name {
            "launch-frame-release.py" => {
                format!("FRAME_FINGER_PROJECT = '{PROJECT}'\n").into_bytes()
            }
            _ => vec![1],
        };
        inner.insert(name, hash(&data));
        files.insert(format!("driver/{name}"), data);
    }
    let payload = serde_json::to_vec(&inner).unwrap();
    let rid = canonical_driver_release_id(&payload).unwrap();
    files.insert("driver/payload.json".into(), payload);
    files.insert("driver/install.sh".into(), b"outer only".to_vec());
    for n in ["frame-app", "frame-task-runner", "frame-tuning-relay"] {
        files.insert(format!("manager/{n}"), vec![2]);
    }
    for n in UNITS {
        files.insert(format!("manager/systemd/{n}"), vec![2]);
    }
    for n in DESKTOP {
        files.insert(
            format!("manager/desktop/{n}"),
            b"# Frame Finger\nExec=__EXEC_PATH__".to_vec(),
        );
    }
    let m = BundleManifest {
        schema_ver: 1,
        project: PROJECT.into(),
        release_ver: "1.0.2".into(),
        release_seq: 2,
        arch: "aarch64".into(),
        driver_release_id: rid,
        total_bytes: files.values().map(|b| b.len() as u64).sum(),
        key_id: TRUSTED_KEY_IDS[0].into(),
        files: files
            .iter()
            .map(|(n, b)| {
                (
                    n.clone(),
                    BundleFileEntry {
                        sha256: hash(b),
                        size: b.len() as u64,
                        mode: 0o755,
                    },
                )
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&m).unwrap();
    let sig = f.keys[0].sign(&bytes);
    let mut entries = vec![
        (MANIFEST.into(), bytes, b'0'),
        (SIG.into(), sig.as_ref().to_vec(), b'0'),
    ];
    entries.extend(files.into_iter().map(|(n, b)| (n, b, b'0')));
    let path = f.pack(entries);
    f.r.ops.panel_running.set(true);
    f.r.ops.manager_open.set(true);
    let unreg_before = f.r.ops.dash_unregisters.get();
    f.r.execute(
        Install,
        Options {
            bundle: Some(path),
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(f.r.ops.steamvr_restarts.get(), 1);
    assert_eq!(f.r.ops.relay_restarts.get(), 2);
    // Hot manager-only upgrade leaves the live VR panel and dashboard untouched.
    assert!(f.r.ops.panel_running.get());
    assert_eq!(f.r.ops.panel_stops.get(), 0);
    assert_eq!(f.r.ops.dash_unregisters.get(), unreg_before);
    assert_eq!(f.r.ops.panel_launches.get(), 0);
    assert_eq!(f.r.ops.manager_relaunches.get(), 1);

    // 3. Driver-changing upgrade with --no-restart restores panel only if it was running.
    f.r.ops.manager_open.set(false);
    f.r.ops.panel_running.set(true);
    let v3 = f.pack(f.entries(3, 0));
    f.r.execute(
        Install,
        Options {
            bundle: Some(v3),
            no_restart: true,
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(f.r.ops.steamvr_restarts.get(), 1);
    assert_eq!(f.r.ops.panel_stops.get(), 1);
    assert_eq!(f.r.ops.panel_launches.get(), 1);
    assert!(f.r.ops.panel_running.get());
    assert_eq!(f.r.ops.manager_relaunches.get(), 1);

    // 4. Driver-changing upgrade with --no-restart while panel was closed does NOT launch panel.
    f.r.ops.panel_running.set(false);
    let v4 = f.pack(f.entries(4, 0));
    f.r.execute(
        Install,
        Options {
            bundle: Some(v4),
            no_restart: true,
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(f.r.ops.panel_launches.get(), 1);
    assert!(!f.r.ops.panel_running.get());

    // 5. A regular driver-changing upgrade (v5) restarts SteamVR again.
    f.install(5, false).unwrap();
    assert_eq!(f.r.ops.steamvr_restarts.get(), 2);
}
