use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub type ManagerSession = (u32, Vec<(String, String)>);
pub trait SystemOps {
    fn systemctl_is_active(&self, unit: &str) -> Result<bool>;
    fn systemctl_is_enabled(&self, _unit: &str) -> Result<bool> {
        Err(err("service"))
    }
    fn systemctl_start(&self, unit: &str) -> Result<()>;
    fn systemctl_restart(&self, unit: &str) -> Result<()>;
    fn systemctl_enable(&self, unit: &str) -> Result<()>;
    fn systemctl_disable(&self, unit: &str) -> Result<()>;
    fn systemctl_daemon_reload(&self) -> Result<()>;
    fn vrpathreg_add_driver(&self, path: &Path) -> Result<()>;
    fn vrpathreg_remove_driver(&self, path: &Path) -> Result<()>;
    fn vrpathreg_find_driver(&self, name: &str) -> Result<bool>;
    fn dashboard_register(&self, helper: &Path, manifest: &Path) -> Result<()>;
    fn dashboard_unregister(&self, helper: &Path, manifest: &Path) -> Result<()>;
    fn dashboard_enable(&self, helper: &Path, manifest: &Path) -> Result<()>;
    fn is_steam_link_streaming(&self) -> Result<bool>;
    fn running_panel_pids(&self) -> Result<Vec<u32>>;
    fn terminate_panel(&self, pid: u32) -> Result<()>;
    fn launch_panel(&self, _launcher: &Path) -> Result<()> {
        Ok(())
    }
    fn running_manager_sessions(&self) -> Result<Vec<ManagerSession>> {
        Ok(Vec::new())
    }
    fn relaunch_manager(&self, _exe: &Path, _sessions: &[ManagerSession]) -> Result<()> {
        Ok(())
    }
    fn capture_reference_poses(&self, script: &Path, out: &Path) -> Result<()>;
    fn validate_desktop_file(&self, path: &Path) -> Result<()>;
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d)
    }
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }
    fn checkpoint(&self, _phase: TaskPhase) {}
    fn wait_ready(&self, root: &Path, since: u64, expect_panel: bool) -> Result<()> {
        let state = root.join(STATE);
        let fresh = |name: &str, age: u64| {
            let p = state.join(name);
            safe(&p).is_ok()
                && p.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .is_some_and(|t| {
                        let ms = t.as_millis() as u64;
                        // A whole-second filesystem timestamp may round down.
                        ms >= since.saturating_sub(1000)
                            && (ms..=ms.saturating_add(age)).contains(&self.now_unix_ms())
                    })
        };
        for _ in 0..40 {
            if self.systemctl_is_active(STEAM)? {
                if !expect_panel {
                    return Ok(());
                }
                if !self.running_panel_pids()?.is_empty()
                    && fresh("ui-heartbeat.txt", 3000)
                    && fresh("curl-status.txt", 40000)
                {
                    let status = fs::read_to_string(state.join("curl-status.txt"))?;
                    let has = |s: &str| status.split_whitespace().any(|x| x == s);
                    if has("linked=true")
                        && (has("refs_ready=true")
                            || state.join("reference-pending").exists()
                            || (!has("refs_ready=false")
                                && limited(&state.join("reference.bin"), 3968)
                                    .is_ok_and(|b| settings::valid_reference(&b))))
                    {
                        return Ok(());
                    }
                }
            }
            self.sleep(Duration::from_secs(1));
        }
        Err(err("verification"))
    }
}
