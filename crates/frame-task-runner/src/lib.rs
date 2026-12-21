//! Standalone, user-scoped Steam Frame installation transactions.
mod bundle;
mod deploy;
mod fsops;
#[cfg(target_os = "linux")]
pub mod linux;
mod ops;
mod settings;
use bundle::*;
pub use bundle::{signed, unpack, verify, Keys, Stage, RELEASE_KEYS};
use frame_protocol::{manifest::BundleManifest, task::*};
use fsops::*;
pub use ops::SystemOps;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Result,
    path::{Path, PathBuf},
};
const ROOT: &str = ".local/share/frame-finger-release";
const STATE: &str = "state/settings-ui";
const LIB: &str = "frame_finger_correction/bin/linuxarm64/driver_frame_finger_correction.so";
const DRIVER: &str = "frame_finger_correction";
const STEAM: &str = "steamvr.service";
fn err(code: &str) -> std::io::Error {
    std::io::Error::other(code.to_owned())
}
fn require(test: bool, code: &str) -> Result<()> {
    if test {
        Ok(())
    } else {
        Err(err(code))
    }
}
#[derive(Default)]
pub struct Options {
    pub expected_ver: Option<String>,
    pub from_generation: Option<String>,
    pub expected_bundle: Option<String>,
    pub strict_seq: bool,
    pub bundle: Option<PathBuf>,
    pub allow_downgrade: bool,
    pub no_restart: bool,
    pub allow_stream_interrupt: bool,
}
pub struct Runner<S> {
    home: PathBuf,
    root: PathBuf,
    manager: PathBuf,
    ops: S,
    keys: Keys,
}
impl<S: SystemOps> Runner<S> {
    pub fn new(home: &Path, ops: S, keys: Keys) -> Self {
        let root = home.join(ROOT);
        Self {
            home: home.to_owned(),
            manager: root.join("manager"),
            root,
            ops,
            keys,
        }
    }
    fn active(&self) -> PathBuf {
        self.manager.join("tasks/active.json")
    }
    fn history(&self, id: &str) -> PathBuf {
        self.manager.join("tasks").join(format!("{id}.json"))
    }
    fn backup(&self, t: &TaskRecord) -> PathBuf {
        self.manager.join("backups").join(&t.task_id)
    }
    fn gen(&self, id: &str) -> PathBuf {
        self.manager.join("generations").join(id)
    }
    fn generations(&self) -> Result<Option<GenerationState>> {
        let p = self.manager.join("generation-state.json");
        if !p.try_exists()? {
            return Ok(None);
        }
        let state: GenerationState = read(&p)?;
        require(
            valid(&state.current, 64) && state.previous.as_ref().is_none_or(|id| valid(id, 64)),
            "state",
        )?;
        Ok(Some(state))
    }
    fn selected(&self) -> Option<String> {
        let data = read::<Value>(&self.root.join("selection.json")).ok()?;
        data["current"]
            .as_str()
            .filter(|s| valid(s, 64))
            .map(str::to_owned)
    }
    fn check_paths(&self) -> Result<()> {
        for p in self.paths().into_iter().chain([
            self.active(),
            self.manager.join("task-runner.lock"),
            self.manager.join("generations"),
            self.manager.join("backups"),
            self.manager.join("quarantine"),
            self.root.join("releases"),
            self.root.join(STATE).join("session.lock"),
        ]) {
            safe(&p)?;
        }
        Ok(())
    }
    pub fn status(&self, id: Option<&str>) -> Result<Value> {
        self.check_paths()?;
        let mut tasks = Vec::new();
        if let Some(id) = id {
            require(valid(id, 32), "task_id")?;
            tasks.push(read::<TaskRecord>(&self.history(id))?);
        } else if let Ok(entries) = fs::read_dir(self.manager.join("tasks")) {
            for file in entries {
                let p = file?.path();
                if p.extension().is_some_and(|e| e == "json")
                    && p.file_stem()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| valid(s, 32))
                {
                    tasks.push(read(&p)?);
                }
            }
            tasks.sort_by_key(|t| std::cmp::Reverse(t.created_unix_ms));
        }
        let state = self.root.join(STATE);
        let active: Option<TaskRecord> = if self.active().try_exists()? {
            Some(read(&self.active())?)
        } else {
            None
        };
        let generations = self.generations()?;
        // Authenticate the selected manifest without hashing all binaries on each poll.
        let release = generations
            .as_ref()
            .map(|g| -> Result<_> {
                let dir = self.gen(&g.current);
                let bytes = limited(
                    &dir.join(MANIFEST),
                    frame_protocol::manifest::MAX_FILE_BYTES,
                )?;
                require(hash(&bytes) == g.current, "generation")?;
                signed(&bytes, &limited(&dir.join(SIG), 64)?, self.keys)
            })
            .transpose()?;
        Ok(
            json!({"release_ver":release.as_ref().map(|m|&m.release_ver),"release_seq":release.as_ref().map(|m|m.release_seq),"installed":self.selected().is_some(),"generation":generations,"can_rollback":generations.as_ref().is_some_and(|g|g.previous.is_some()),"active":active,"tasks":tasks,
 "disabled":self.disabled(),"mode":fs::read_to_string(state.join("curl-mode.txt")).ok().and_then(|s|s.trim().parse::<u8>().ok()),
 "refs_pending":state.join("reference-pending").exists(),"driver_present":self.root.join(LIB).is_file(),
 "registered":self.ops.vrpathreg_find_driver(DRIVER)?,"steamvr_active":self.ops.systemctl_is_active(STEAM)?,
 "panel_running":!self.ops.running_panel_pids()?.is_empty(),"streaming":self.ops.is_steam_link_streaming()?}),
        )
    }
    fn phase(&self, t: &mut TaskRecord, phase: TaskPhase) -> Result<()> {
        let now = self.ops.now_unix_ms();
        t.steps.push(TaskStep {
            name: serde_json::to_value(phase)?
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            code: if t.error_code.is_some() { 1 } else { 0 },
            elapsed_ms: now.saturating_sub(t.updated_unix_ms),
            reason: t.error_code.clone().unwrap_or_default(),
        });
        t.updated_unix_ms = now;
        t.phase = phase;
        save(&self.active(), t)?;
        save(&self.history(&t.task_id), t)?;
        self.ops.checkpoint(phase);
        Ok(())
    }
    fn finish(&self, t: &TaskRecord) -> Result<()> {
        save(&self.history(&t.task_id), t)?;
        remove(&self.active())?;
        let _ = remove(&self.backup(t));
        let _ = remove(&self.manager.join(format!(".stage-{}", t.task_id)));
        if t.action == TaskAction::Uninstall && t.status == TaskStatus::Succeeded {
            remove(&self.manager.join("current"))?;
        }
        self.prune()
    }
    fn prune(&self) -> Result<()> {
        let state = self.generations()?;
        let base = self.manager.join("generations");
        if base.is_dir() {
            for e in fs::read_dir(base)? {
                let e = e?;
                let id = e.file_name();
                let id = id.to_string_lossy();
                if valid(&id, 64)
                    && !state
                        .as_ref()
                        .is_some_and(|s| s.current == id || s.previous.as_deref() == Some(&id))
                {
                    // Retire only an authenticated, no-longer-selected driver payload.
                    if let Ok(m) = self.checked_generation(&id) {
                        if self.selected().as_deref() != Some(&m.driver_release_id) {
                            let release = self.root.join("releases").join(&m.driver_release_id);
                            for n in DRIVER_FILES.into_iter().chain(["payload.json"]) {
                                let p = release.join(n);
                                safe(&p)?;
                                if p.is_file()
                                    && m.files
                                        .get(&format!("driver/{n}"))
                                        .is_some_and(|f| digest(&p).is_ok_and(|h| h == f.sha256))
                                {
                                    remove(&p)?;
                                }
                            }
                            let _ = fs::remove_dir(release);
                        }
                    }
                    remove(&e.path())?;
                }
            }
        }
        Ok(())
    }
    fn checked_generation(&self, id: &str) -> Result<BundleManifest> {
        require(valid(id, 64), "generation")?;
        let dir = self.gen(id);
        safe(&dir)?;
        let (actual, m) = verify(&dir, self.keys)?;
        require(id == actual, "generation")?;
        Ok(m)
    }
    fn prepare(
        &self,
        t: &mut TaskRecord,
        opt: &Options,
        old: Option<&GenerationState>,
    ) -> Result<BundleManifest> {
        if matches!(t.action, TaskAction::Install | TaskAction::Upgrade) {
            let (stage, id, m) = unpack(
                opt.bundle.as_deref().ok_or_else(|| err("bundle"))?,
                self.manager.join(format!(".stage-{}", t.task_id)),
                self.keys,
            )?;
            if opt.strict_seq {
                require(opt.expected_ver.as_ref() == Some(&m.release_ver), "version")?;
                require(
                    opt.expected_bundle.as_ref().is_none_or(|b| b == &id),
                    "bundle_changed",
                )?;
                let prev = old.ok_or_else(|| err("generation"))?;
                if id != prev.current {
                    require(
                        opt.from_generation.as_ref() == Some(&prev.current),
                        "generation",
                    )?;
                    let current = self.checked_generation(&prev.current)?;
                    require(m.release_seq > current.release_seq, "downgrade")?;
                }
            } else if let Some(prev) = old {
                let current = self.checked_generation(&prev.current)?;
                require(
                    opt.allow_downgrade || m.release_seq >= current.release_seq,
                    "downgrade",
                )?;
            }
            let dst = self.gen(&id);
            fs::create_dir_all(parent(&dst)?)?;
            if dst.try_exists()? {
                self.checked_generation(&id)?;
            } else {
                fs::rename(&stage.0, &dst)?;
                sync(parent(&dst)?)?;
            }
            t.source_bundle_id = id;
            Ok(m)
        } else {
            let old = old.ok_or_else(|| err("absent"))?;
            t.source_bundle_id = if t.action == TaskAction::Rollback {
                old.previous
                    .clone()
                    .ok_or_else(|| err("NoPreviousGeneration"))?
            } else {
                old.current.clone()
            };
            self.checked_generation(&t.source_bundle_id)
        }
    }
    fn driver_unchanged(&self, t: &TaskRecord, m: &BundleManifest) -> Result<bool> {
        if t.action != TaskAction::Upgrade {
            return Ok(false);
        }
        if self.selected().as_deref() != Some(m.driver_release_id.as_str()) {
            return Ok(false);
        }
        if !self.ops.vrpathreg_find_driver(DRIVER)? {
            return Ok(false);
        }
        let live = self.root.join(LIB);
        if !live.is_file() {
            return Ok(false);
        }
        Ok(digest(&live)? == digest(&self.gen(&t.source_bundle_id).join("driver").join(SO))?)
    }
    pub fn execute(&self, action: TaskAction, opt: Options) -> Result<Option<TaskRecord>> {
        if opt.strict_seq
            || opt.expected_ver.is_some()
            || opt.from_generation.is_some()
            || opt.expected_bundle.is_some()
        {
            require(
                action == TaskAction::Install
                    && opt.strict_seq
                    && !opt.allow_downgrade
                    && !opt.no_restart
                    && opt.expected_ver.is_some()
                    && opt.from_generation.as_ref().is_some_and(|g| valid(g, 64)),
                "usage",
            )?;
        }
        self.check_paths()?;
        if action == TaskAction::Resume && !self.active().try_exists()? {
            return Ok(None);
        }
        require(
            opt.allow_stream_interrupt || !self.ops.is_steam_link_streaming()?,
            "stream",
        )?;
        fs::create_dir_all(self.manager.join("tasks"))?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.manager.join("task-runner.lock"))?;
        lock.try_lock().map_err(|_| err("busy"))?;
        let recovered = self.resume()?;
        if action == TaskAction::Resume {
            return Ok(recovered);
        }
        let old = self.generations()?;
        let action = if action == TaskAction::Install && old.is_some() {
            TaskAction::Upgrade
        } else {
            action
        };
        let now = self.ops.now_unix_ms();
        let id = unique()?;
        let mut t = TaskRecord {
            schema_ver: 1,
            task_id: id.clone(),
            action,
            phase: TaskPhase::Init,
            status: TaskStatus::Running,
            created_unix_ms: now,
            updated_unix_ms: now,
            source_bundle_id: String::new(),
            previous_bundle_id: old.as_ref().map(|g| g.current.clone()),
            backup_dir: format!("manager/backups/{id}"),
            preserve_disabled: self.disabled(),
            allow_stream_interrupt: opt.allow_stream_interrupt,
            error_code: None,
            steps: vec![],
        };
        self.phase(&mut t, TaskPhase::Init)?;
        let result = (|| -> Result<()> {
            let m = self.prepare(&mut t, &opt, old.as_ref())?;
            if opt.strict_seq
                && old
                    .as_ref()
                    .is_some_and(|g| g.current == t.source_bundle_id)
            {
                return self.commit(&mut t);
            }
            self.phase(&mut t, TaskPhase::Verified)?;
            require(
                t.allow_stream_interrupt || !self.ops.is_steam_link_streaming()?,
                "stream",
            )?;
            let driver_same = self.driver_unchanged(&t, &m)?;
            let skip_restart = opt.no_restart || driver_same;
            let keep_panel_live = driver_same && skip_restart;
            let panel_was_running = !self.ops.running_panel_pids()?.is_empty();
            let manager_sessions = if t.action == TaskAction::Upgrade {
                self.ops.running_manager_sessions()?
            } else {
                Vec::new()
            };
            self.snapshot(&t, &m, skip_restart, keep_panel_live)?;
            self.phase(&mut t, TaskPhase::BackedUp)?;
            self.switch(&t, &m, keep_panel_live)?;
            self.phase(&mut t, TaskPhase::Switched)?;
            self.phase(&mut t, TaskPhase::RestartingSteamvr)?;
            if !skip_restart {
                self.ops.systemctl_restart(STEAM)?;
            }
            self.phase(&mut t, TaskPhase::Verifying)?;
            self.verify_live(&t, &m, !skip_restart)?;
            self.commit(&mut t)?;
            if skip_restart
                && !keep_panel_live
                && panel_was_running
                && !self.disabled()
                && self.ops.running_panel_pids()?.is_empty()
            {
                let _ = self.ops.launch_panel(&self.root.join("dashboard-launch"));
            }
            if t.action == TaskAction::Upgrade && !manager_sessions.is_empty() {
                let _ = self
                    .ops
                    .relaunch_manager(&self.manager.join("current/frame-app"), &manager_sessions);
            }
            Ok(())
        })();
        if let Err(e) = result {
            if t.phase != TaskPhase::Committed {
                t.error_code = Some(if e.kind() == std::io::ErrorKind::Other {
                    e.to_string()
                } else {
                    "io".into()
                });
                self.abort(&mut t)?;
            }
            return Err(e);
        }
        Ok(Some(t))
    }
    fn commit(&self, t: &mut TaskRecord) -> Result<()> {
        t.status = TaskStatus::Succeeded;
        self.phase(t, TaskPhase::Committed)?;
        self.finish(t)
    }
    fn abort(&self, t: &mut TaskRecord) -> Result<()> {
        if matches!(t.phase, TaskPhase::Init | TaskPhase::Verified) {
            t.status = TaskStatus::Failed;
            return self.finish(t);
        }
        self.phase(t, TaskPhase::RollingBack)?;
        if self.restore(t).is_err() {
            t.status = TaskStatus::RestoreFailed;
            self.phase(t, TaskPhase::RestoreFailed)?;
            return Err(err("restore_failed"));
        }
        t.status = TaskStatus::RolledBack;
        self.phase(t, TaskPhase::RolledBack)?;
        self.finish(t)
    }
    fn resume(&self) -> Result<Option<TaskRecord>> {
        if !self.active().try_exists()? {
            return Ok(None);
        }
        let mut t: TaskRecord = read(&self.active())?;
        require(valid(&t.task_id, 32) && t.schema_ver == 1, "task")?;
        match t.phase {
            TaskPhase::Committed | TaskPhase::RolledBack => self.finish(&t)?,
            TaskPhase::RestoreFailed => return Err(err("restore_failed")),
            TaskPhase::Verifying | TaskPhase::RestartingSteamvr => {
                let result = (|| -> Result<()> {
                    let m = self.checked_generation(&t.source_bundle_id)?;
                    let restart = !self.backup(&t).join("no-restart").exists();
                    if t.phase == TaskPhase::RestartingSteamvr {
                        if restart {
                            self.ops.systemctl_restart(STEAM)?;
                        }
                        self.phase(&mut t, TaskPhase::Verifying)?;
                    }
                    self.verify_live(&t, &m, restart)
                })();
                if result.is_ok() {
                    self.commit(&mut t)?
                } else {
                    t.error_code = Some("verification".into());
                    self.abort(&mut t)?
                }
            }
            _ => self.abort(&mut t)?,
        }
        Ok(Some(t))
    }
}

#[cfg(test)]
mod tests;
