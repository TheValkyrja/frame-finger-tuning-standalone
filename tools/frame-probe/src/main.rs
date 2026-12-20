//! Phase 0 minimal ARM64 probe window for Steam Frame hardware verification.
//!
//! Verifies in a real Steam Frame "+" floating 2D window (zero sudo):
//! 1. Non-root UID / PID;
//! 2. Display backend (Wayland / X11 / EGL / XDG_RUNTIME_DIR);
//! 3. User D-Bus & systemd --user reachability (`steamvr.service` read-only status);
//! 4. CJK (Chinese) font rendering;
//! 5. Pointer / raycast click interaction;
//! 6. Survival across a `steamvr.service` restart (monotonic uptime + transition log).

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, RichText, Vec2};
use std::{
    env, fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

#[cfg(unix)]
extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
}

fn current_uids() -> (u32, u32) {
    #[cfg(unix)]
    unsafe {
        (getuid(), geteuid())
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

fn env_or_unset(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| "<unset>".into())
}

fn probe_systemd_steamvr() -> (String, String) {
    let output = Command::new("systemctl")
        .args(["--user", "is-active", "steamvr.service"])
        .output();
    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let code = out
                .status
                .code()
                .map_or_else(|| "signal".into(), |c| c.to_string());
            let detail = if !stdout.is_empty() {
                stdout
            } else if !stderr.is_empty() {
                stderr
            } else {
                "<empty>".into()
            };
            (format!("rc={code}"), detail)
        }
        Err(err) => ("spawn-err".into(), err.to_string()),
    }
}

fn load_cjk_font(ctx: &egui::Context) -> String {
    const CANDIDATES: &[&str] = &[
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/wenquanyi/wqy-zenhei/wqy-zenhei.ttc",
        "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
        "/usr/share/fonts/TTF/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
    ];
    let mut fonts = FontDefinitions::default();
    for path in CANDIDATES {
        if let Ok(bytes) = fs::read(path) {
            fonts
                .font_data
                .insert("cjk".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".into());
            ctx.set_fonts(fonts);
            return (*path).to_owned();
        }
    }
    "<no system CJK font found>".into()
}

struct ProbeApp {
    started: Instant,
    last_poll: Instant,
    pid: u32,
    uid: u32,
    euid: u32,
    font_path: String,
    dbus_bus_exists: bool,
    steamvr_rc: String,
    steamvr_state: String,
    transitions: Vec<String>,
    clicks: u32,
    copied_notice: Option<Instant>,
}

impl ProbeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let font_path = load_cjk_font(&cc.egui_ctx);
        let (uid, euid) = current_uids();
        let bus_path = format!("/run/user/{uid}/bus");
        let dbus_bus_exists = Path::new(&bus_path).exists();
        let (steamvr_rc, steamvr_state) = probe_systemd_steamvr();
        let now = Instant::now();
        Self {
            started: now,
            last_poll: now,
            pid: std::process::id(),
            uid,
            euid,
            font_path,
            dbus_bus_exists,
            transitions: vec![format!("+0s steamvr.service -> {steamvr_state} ({steamvr_rc})")],
            steamvr_rc,
            steamvr_state,
            clicks: 0,
            copied_notice: None,
        }
    }

    fn summary_text(&self) -> String {
        format!(
            "frame-probe pid={} uid={} euid={} uptime={}s\n\
             WAYLAND_DISPLAY={} DISPLAY={} XDG_SESSION_TYPE={} XDG_RUNTIME_DIR={}\n\
             DBUS_SESSION_BUS_ADDRESS={} /run/user/{}/bus={}\n\
             steamvr.service={} ({}) clicks={}\n\
             cjk_font={}\n\
             transitions={}",
            self.pid,
            self.uid,
            self.euid,
            self.started.elapsed().as_secs(),
            env_or_unset("WAYLAND_DISPLAY"),
            env_or_unset("DISPLAY"),
            env_or_unset("XDG_SESSION_TYPE"),
            env_or_unset("XDG_RUNTIME_DIR"),
            env_or_unset("DBUS_SESSION_BUS_ADDRESS"),
            self.uid,
            self.dbus_bus_exists,
            self.steamvr_state,
            self.steamvr_rc,
            self.clicks,
            self.font_path,
            self.transitions.join(" | "),
        )
    }
}

impl eframe::App for ProbeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.last_poll = Instant::now();
            let (rc, state) = probe_systemd_steamvr();
            if state != self.steamvr_state || rc != self.steamvr_rc {
                let secs = self.started.elapsed().as_secs();
                self.transitions
                    .push(format!("+{secs}s steamvr.service -> {state} ({rc})"));
                if self.transitions.len() > 8 {
                    self.transitions.remove(0);
                }
                self.steamvr_rc = rc;
                self.steamvr_state = state;
            }
        }
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);
            ui.heading(
                RichText::new("Frame 指尖调校 · Phase 0 真机独立窗口探针")
                    .size(24.0)
                    .color(Color32::from_rgb(98, 228, 191)),
            );
            ui.label(
                RichText::new("如果你能清晰看到这行中文并点击下方大按钮，说明 2D 悬浮窗与中文字体链路正常。")
                    .size(16.0),
            );
            ui.separator();

            egui::Grid::new("probe_grid").striped(true).show(ui, |ui| {
                ui.label("进程 / 权限");
                ui.monospace(format!(
                    "pid={}  uid={}  euid={}  uptime={} s",
                    self.pid,
                    self.uid,
                    self.euid,
                    self.started.elapsed().as_secs()
                ));
                ui.end_row();

                ui.label("图形后端环境");
                ui.monospace(format!(
                    "WAYLAND_DISPLAY={}  DISPLAY={}  XDG_SESSION_TYPE={}",
                    env_or_unset("WAYLAND_DISPLAY"),
                    env_or_unset("DISPLAY"),
                    env_or_unset("XDG_SESSION_TYPE"),
                ));
                ui.end_row();

                ui.label("用户总线 (D-Bus)");
                ui.monospace(format!(
                    "DBUS={}  /run/user/{}/bus={}",
                    env_or_unset("DBUS_SESSION_BUS_ADDRESS"),
                    self.uid,
                    self.dbus_bus_exists
                ));
                ui.end_row();

                ui.label("systemd --user");
                ui.monospace(format!(
                    "steamvr.service: {} ({})",
                    self.steamvr_state, self.steamvr_rc
                ));
                ui.end_row();

                ui.label("CJK 字体");
                ui.monospace(&self.font_path);
                ui.end_row();
            });

            ui.separator();
            ui.horizontal(|ui| {
                let click_btn = egui::Button::new(
                    RichText::new(format!("射线点击测试（已点击 {} 次）", self.clicks)).size(18.0),
                )
                .min_size(Vec2::new(280.0, 48.0));
                if ui.add(click_btn).clicked() {
                    self.clicks += 1;
                }

                let copy_btn = egui::Button::new(RichText::new("复制探针诊断摘要").size(16.0))
                    .min_size(Vec2::new(180.0, 48.0));
                if ui.add(copy_btn).clicked() {
                    ctx.copy_text(self.summary_text());
                    self.copied_notice = Some(Instant::now());
                }
            });

            if self
                .copied_notice
                .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
            {
                ui.label(
                    RichText::new("已复制到剪贴板。").color(Color32::from_rgb(98, 228, 191)),
                );
            }

            ui.separator();
            ui.label(RichText::new("SteamVR 状态变化记录（用于验证重启存活）：").strong());
            for line in &self.transitions {
                ui.monospace(line);
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Frame 指尖调校 · 独立探针")
            .with_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Frame 指尖调校 · 独立探针",
        options,
        Box::new(|cc| Ok(Box::new(ProbeApp::new(cc)))),
    )
}
