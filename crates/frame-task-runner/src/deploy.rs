use super::*;
const DASH: &str = "dashboard.vrmanifest";
const LAUNCH: &str = "dashboard-launch";
const GEN: &str = "manager/generation-state.json";
const DESCRIPTOR: &str = "frame_finger_correction/driver.vrdrivermanifest";
const OLD_DESKTOP: &str = "frame-finger-correction.desktop";
pub(super) const OLD: &str = "framecurl-auto.service";
const HELPER: &str = "driver/frame-release-dashboard";
impl<S: SystemOps> Runner<S> {
    fn desktop(&self, n: &str) -> PathBuf {
        self.home.join(".local/share/applications").join(n)
    }
    fn unit(&self, n: &str) -> PathBuf {
        self.home.join(".config/systemd/user").join(n)
    }
    pub(super) fn paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![];
        for n in [
            LIB,
            DESCRIPTOR,
            "selection.json",
            DASH,
            LAUNCH,
            GEN,
            "manager/current",
        ] {
            paths.push(self.root.join(n));
        }
        for n in CALIBRATION_FILES
            .iter()
            .chain(VALIDATED_SETTINGS)
            .copied()
            .chain([
                "reference-pending",
                "disabled.json",
                "pc-disabled.json",
                "calibration-owner.json",
            ])
        {
            paths.push(self.root.join(STATE).join(n));
        }
        for n in DESKTOP.into_iter().chain([OLD_DESKTOP]) {
            paths.push(self.desktop(n));
        }
        for n in UNITS {
            paths.push(self.unit(n));
        }
        paths
    }
    fn old_unit(&self) -> Result<Option<String>> {
        let p = self.unit(OLD);
        safe(&p)?;
        if !p.try_exists()? {
            return Ok(None);
        }
        let bytes = limited(&p, 16384)?;
        let body = std::str::from_utf8(&bytes).map_err(|_| err("legacy_conflict"))?;
        let mut commands = body
            .lines()
            .filter(|s| s.trim_start().starts_with("ExecStart="));
        require(
            body.lines().next() == Some("# FrameCurlAuto v1")
                && commands.next()
                    == Some(
                        "ExecStart=/usr/bin/python3 -B %h/.local/share/framecurl-auto/auto-host.py",
                    )
                && commands.next().is_none(),
            "legacy_conflict",
        )?;
        Ok(Some(hash(&bytes)))
    }
    fn old_transition(&self, b: &Path, restore: bool) -> Result<()> {
        let marker = b.join("old-relay.json");
        if !marker.try_exists()? {
            return Ok(());
        }
        let (id, enabled, active): (String, bool, bool) = read(&marker)?;
        require(self.old_unit()?.as_ref() == Some(&id), "legacy_conflict")?;
        if restore {
            if enabled {
                self.ops.systemctl_enable(OLD)?
            }
            if active {
                self.ops.systemctl_start(OLD)?
            }
        } else if enabled || active {
            self.ops.systemctl_disable(OLD)?;
            require(
                !self.ops.systemctl_is_active(OLD)? && !self.ops.systemctl_is_enabled(OLD)?,
                "legacy_busy",
            )?;
        }
        Ok(())
    }
    fn stop_panel(&self) -> Result<()> {
        for pid in self.ops.running_panel_pids()? {
            self.ops.terminate_panel(pid)?;
        }
        for _ in 0..55 {
            if self.ops.running_panel_pids()?.is_empty() {
                return Ok(());
            }
            self.ops.sleep(std::time::Duration::from_millis(100));
        }
        Err(err("busy"))
    }
    fn release(&self, m: &BundleManifest) -> PathBuf {
        self.root.join("releases").join(&m.driver_release_id)
    }
    pub(super) fn snapshot(
        &self,
        t: &TaskRecord,
        m: &BundleManifest,
        no_restart: bool,
        keep_panel_live: bool,
    ) -> Result<()> {
        let b = self.backup(t);
        fs::create_dir_all(&b)?;
        let descriptor = self.root.join(DESCRIPTOR);
        if descriptor.is_file() {
            require(read::<Value>(&descriptor)?["name"] == DRIVER, "conflict")?;
        }
        for name in DESKTOP.into_iter().chain([OLD_DESKTOP]) {
            let p = self.desktop(name);
            if p.try_exists()? {
                require(
                    fs::read_to_string(p)?.contains("# Frame Finger"),
                    "desktop_conflict",
                )?;
            }
        }
        let registered = self.ops.vrpathreg_find_driver(DRIVER)?;
        require(
            !self.ops.vrpathreg_find_driver("frame_scalar_audit")?
                && (!registered || self.root.join(DRIVER).exists()),
            "conflict",
        )?;
        if registered {
            write(&b.join("registered"), b"1")?
        }
        if no_restart {
            write(&b.join("no-restart"), b"1")?
        }
        if let Some(id) = self.old_unit()? {
            save(
                &b.join("old-relay.json"),
                &(
                    id,
                    self.ops.systemctl_is_enabled(OLD)?,
                    self.ops.systemctl_is_active(OLD)?,
                ),
            )?;
        }
        if !keep_panel_live {
            self.stop_panel()?;
        }
        for p in self.paths().into_iter().chain([self.release(m)]) {
            safe(&p)?;
            if p.try_exists()? {
                copy(
                    &p,
                    &b.join(p.strip_prefix(&self.home).map_err(|_| err("path"))?),
                )?;
            }
        }
        save(&b.join("release.json"), &m.driver_release_id)?;
        sync(&b)
    }
    fn unregister(&self, helper: &Path) -> Result<()> {
        let dash = self.root.join(DASH);
        if dash.is_file() {
            self.ops.dashboard_unregister(helper, &dash)?;
        }
        if self.ops.vrpathreg_find_driver(DRIVER)? {
            self.ops.vrpathreg_remove_driver(&self.root.join(DRIVER))?;
        }
        Ok(())
    }
    fn reload_units(&self) -> Result<()> {
        self.ops.systemctl_daemon_reload()?;
        for n in UNITS {
            if self.unit(n).exists() {
                self.ops.systemctl_enable(n)?;
            }
        }
        if self.unit(UNITS[1]).exists() {
            self.ops.systemctl_restart(UNITS[1])?;
        }
        Ok(())
    }
    fn register(&self, helper: &Path, registered: bool) -> Result<()> {
        let dash = self.root.join(DASH);
        if registered {
            self.ops.vrpathreg_add_driver(&self.root.join(DRIVER))?;
        }
        if dash.exists() {
            self.ops.dashboard_register(helper, &dash)?;
            self.ops.dashboard_enable(helper, &dash)?;
        }
        self.reload_units()
    }
    pub(super) fn restore(&self, t: &TaskRecord) -> Result<()> {
        let b = self.backup(t);
        safe(&b)?;
        let rid: String = read(&b.join("release.json"))?;
        require(
            self.checked_generation(&t.source_bundle_id)?
                .driver_release_id
                == rid,
            "backup",
        )?;
        require(valid(&rid, 64), "backup")?;
        let helper = self.gen(&t.source_bundle_id).join(HELPER);
        self.stop_panel()?;
        self.unregister(&helper)?;
        for n in UNITS {
            if self.unit(n).exists()
                && !b
                    .join(
                        self.unit(n)
                            .strip_prefix(&self.home)
                            .map_err(|_| err("path"))?,
                    )
                    .exists()
            {
                self.ops.systemctl_disable(n)?;
            }
        }
        for p in self
            .paths()
            .into_iter()
            .chain([self.root.join("releases").join(rid)])
        {
            let saved = b.join(p.strip_prefix(&self.home).map_err(|_| err("path"))?);
            if saved.try_exists()? {
                if p == self.manager.join("current") {
                    self.replace_current(t, &saved, None)?;
                } else {
                    copy(&saved, &p)?;
                }
            } else {
                remove(&p)?;
            }
        }
        let registered = b.join("registered").exists();
        self.register(&helper, registered)?;
        let since = self.ops.now_unix_ms();
        self.ops.systemctl_restart(STEAM)?;
        self.old_transition(&b, true)?;
        require(
            self.ops.vrpathreg_find_driver(DRIVER)? == registered,
            "restore",
        )?;
        self.ops
            .wait_ready(&self.root, since, registered && !self.disabled())
    }
    // Build an exact tree outside current, including on restore. On Linux the
    // service entry point must remain reachable across a crash during upgrade.
    fn replace_current(
        &self,
        t: &TaskRecord,
        source: &Path,
        manifest: Option<&Path>,
    ) -> Result<()> {
        let staged = self.backup(t).join("next-current");
        let current = self.manager.join("current");
        remove(&staged)?;
        copy(source, &staged)?;
        if let Some(m) = manifest {
            copy(m, &staged.join(MANIFEST))?;
        }
        safe(&current)?;
        if current.try_exists()? {
            require(current.is_dir(), "current")?;
            #[cfg(target_os = "linux")]
            linux::exchange(&staged, &current)?;
            #[cfg(not(target_os = "linux"))]
            {
                // Non-Linux hosts exercise the journal with mock system calls.
                let old = self.backup(t).join("old-current");
                remove(&old)?;
                fs::rename(&current, &old)?;
                fs::rename(&staged, &current)?;
            }
        } else {
            fs::rename(&staged, &current)?;
        }
        sync(&self.manager)?;
        sync(&self.backup(t))
    }
    pub(super) fn switch(
        &self,
        t: &TaskRecord,
        m: &BundleManifest,
        keep_panel_live: bool,
    ) -> Result<()> {
        let src = self.gen(&t.source_bundle_id);
        let helper = src.join(HELPER);
        self.old_transition(&self.backup(t), false)?;
        if !self.ops.systemctl_is_active(STEAM)? {
            self.ops.systemctl_start(STEAM)?;
        }
        if matches!(t.action, TaskAction::Enable | TaskAction::Disable) {
            self.set_disabled(t.action == TaskAction::Disable)?;
            if t.action == TaskAction::Enable {
                self.ops.dashboard_enable(&helper, &self.root.join(DASH))?;
            }
            return Ok(());
        }
        if !keep_panel_live {
            self.unregister(&helper)?;
        }
        if t.action == TaskAction::Uninstall {
            self.receipt()?;
            for n in UNITS {
                if self.unit(n).exists() {
                    self.ops.systemctl_disable(n)?;
                    remove(&self.unit(n))?;
                }
            }
            self.ops.systemctl_daemon_reload()?;
            for n in DESKTOP.into_iter().chain([OLD_DESKTOP]) {
                remove(&self.desktop(n))?;
            }
            for n in [LIB, DESCRIPTOR, "selection.json", DASH, LAUNCH, GEN] {
                remove(&self.root.join(n))?;
            }
            // Signed payload cleanup happens only after the journal commits.
            // Leave unrelated user files in releases/ alone.
            return Ok(());
        }
        let old = self.generations()?;
        let previous = old.and_then(|g| {
            if g.current == t.source_bundle_id {
                g.previous
            } else {
                Some(g.current)
            }
        });
        let driver = src.join("driver");
        self.migrate(t, &driver)?;
        if t.action == TaskAction::Rollback {
            self.downgrade_profile(&driver)?;
        }
        if !keep_panel_live {
            let release = self.release(m);
            // Only the legacy payload belongs in releases/<rid>. The signed outer
            // package also contains installer scripts and artwork.
            for name in DRIVER_FILES.into_iter().chain(["payload.json"]) {
                copy(&driver.join(name), &release.join(name))?;
            }
            copy(&driver.join(SO), &self.root.join(LIB))?;
            save(
                &self.root.join(DESCRIPTOR),
                &json!({"name":DRIVER,"alwaysActivate":true,"resourceOnly":false}),
            )?;
            let selected = self.selected();
            save(
                &self.root.join("selection.json"),
                &json!({"current":m.driver_release_id,"previous":selected}),
            )?;
        }
        let current = self.manager.join("current");
        self.replace_current(t, &src.join("manager"), Some(&src.join(MANIFEST)))?;
        let launch = self.root.join(LAUNCH);
        if !keep_panel_live {
            write(&launch,format!("#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\nexec python3 -B releases/{}/launch-frame-release.py\n",m.driver_release_id).as_bytes())?;
            mode(&launch, 0o755)?;
            save(
                &self.root.join(DASH),
                &json!({"source":"builtin","applications":[{"app_key":"frame.finger.correction.release","launch_type":"binary","binary_path_linux_arm":launch,"is_dashboard_overlay":true,"strings":{"en_us":{"name":"Frame Finger Tuning"},"zh_cn":{"name":"Frame 指尖调校"}}}]}),
            )?;
        }
        for n in UNITS {
            copy(&current.join("systemd").join(n), &self.unit(n))?;
        }
        for (name, exe) in [
            (DESKTOP[0], current.join("frame-app")),
            (DESKTOP[1], launch),
        ] {
            let template = fs::read_to_string(current.join("desktop").join(name))?;
            let path = self.desktop(name);
            let exec = exe.to_str().ok_or_else(|| err("path"))?;
            #[cfg(windows)]
            let exec = exec.replace('\\', "/");
            require(!exec.contains(['\n', '\r', '"', '`', '$', '\\']), "path")?;
            write(
                &path,
                template
                    .replace("__EXEC_PATH__", &exec.replace('%', "%%"))
                    .as_bytes(),
            )?;
            self.ops.validate_desktop_file(&path)?;
        }
        remove(&self.desktop(OLD_DESKTOP))?;
        if keep_panel_live {
            self.reload_units()?;
        } else {
            self.register(&helper, true)?;
        }
        save(
            &self.root.join(GEN),
            &GenerationState {
                current: t.source_bundle_id.clone(),
                first_install: previous.is_none(),
                previous,
            },
        )
    }
    fn downgrade_profile(&self, driver: &Path) -> Result<()> {
        let prefs = self.root.join(STATE).join("preferences.txt");
        if !prefs.exists()
            || fs::read(driver.join("frame-finger-settings-beta"))?
                .windows(b"FRAME_FINGER_PROFILE_4".len())
                .any(|w| w == b"FRAME_FINGER_PROFILE_4")
        {
            return Ok(());
        }
        let s = fs::read_to_string(&prefs)?;
        if !s.starts_with("FRAME_FINGER_PROFILE_4 ") {
            return Ok(());
        }
        let mut fields = s.split_ascii_whitespace().skip(1);
        let enabled = fields.next().ok_or_else(|| err("profile"))?;
        let reset = fields.next().ok_or_else(|| err("profile"))?;
        let mut out = if reset == "0" {
            format!("FRAME_FINGER_PROFILE_2 {enabled}\n")
        } else {
            format!("FRAME_FINGER_PROFILE_3 {enabled} {reset}\n")
        };
        for i in 0..8 {
            let mut row = fields.by_ref().take(6).collect::<Vec<_>>();
            require(row.len() == 6, "profile")?;
            if i % 4 < 2 {
                row.pop();
            }
            out.push_str(&row.join(" "));
            out.push('\n');
        }
        write(&prefs, out.as_bytes())
    }
    pub(super) fn verify_live(
        &self,
        t: &TaskRecord,
        m: &BundleManifest,
        restart: bool,
    ) -> Result<()> {
        let removed = t.action == TaskAction::Uninstall;
        require(
            self.ops.vrpathreg_find_driver(DRIVER)? != removed,
            "registry",
        )?;
        if removed {
            require(
                !self.root.join(LIB).exists() && self.generations()?.is_none(),
                "uninstall",
            )?;
        } else {
            require(
                self.selected().as_ref() == Some(&m.driver_release_id)
                    && self
                        .generations()?
                        .is_some_and(|s| s.current == t.source_bundle_id),
                "selection",
            )?;
            require(
                digest(&self.root.join(LIB))?
                    == digest(&self.gen(&t.source_bundle_id).join("driver").join(SO))?,
                "driver",
            )?;
            for (n, e) in &m.files {
                let path = if let Some(rel) = n.strip_prefix("driver/") {
                    if rel != "payload.json" && !DRIVER_FILES.contains(&rel) {
                        continue;
                    }
                    self.release(m).join(rel)
                } else {
                    self.manager
                        .join("current")
                        .join(n.trim_start_matches("manager/"))
                };
                safe(&path)?;
                require(digest(&path)? == e.sha256, "installed")?;
            }
        }
        if restart {
            let expect_panel = !removed && !self.disabled();
            self.ops
                .wait_ready(&self.root, t.created_unix_ms, expect_panel)?;
        }
        Ok(())
    }
}
