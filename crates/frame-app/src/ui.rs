//! Single-screen 2D management center UI (UI-A) for Steam Frame (`eframe` / `egui`).
use crate::{
    backend::{AppSnapshot, Backend, RunnerAction, UpdateCheckResult},
    state::{
        aged_view, derive_local_health, rollback_availability, should_show_pc_card, LocalHealth,
        RollbackAvailability, TelemetryView,
    },
};
use eframe::egui::{
    self, vec2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText,
    Stroke, Vec2,
};
use frame_protocol::ipc::RelayIpcRequest;
use std::{
    fs,
    path::PathBuf,
    sync::{
        mpsc::{self, Receiver},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const BG: Color32 = Color32::from_rgb(14, 21, 29);
const PANEL: Color32 = Color32::from_rgb(24, 35, 47);
const EDGE: Color32 = Color32::from_rgb(46, 63, 79);
const TEXT: Color32 = Color32::from_rgb(235, 243, 249);
const MUTED: Color32 = Color32::from_rgb(156, 177, 196);
const GREEN: Color32 = Color32::from_rgb(98, 228, 191);
const AMBER: Color32 = Color32::from_rgb(255, 201, 119);
const RED: Color32 = Color32::from_rgb(255, 150, 145);
const DANGER_BG: Color32 = Color32::from_rgb(75, 35, 41);

enum UiEvent {
    Polled(Box<AppSnapshot>),
    ActionDone(Result<String, String>),
    SelfUpdated(Result<String, String>),
    UpdateChecked(UpdateCheckResult),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfirmAction {
    Rollback,
    Uninstall,
    RevokePeer(String),
}

#[derive(Debug, Clone)]
struct PendingUpdate {
    version: String,
    candidate_id: String,
}

pub fn apply_theme_and_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    const LINUX_FONTS: &[&str] = &[
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/wenquanyi/wqy-zenhei/wqy-zenhei.ttc",
        "/usr/share/fonts/droid/DroidSansFallbackFull.ttf",
    ];
    let mut candidates: Vec<PathBuf> = LINUX_FONTS.iter().map(PathBuf::from).collect();
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let win_fonts = PathBuf::from(sys_root).join("Fonts");
        for name in ["msyh.ttc", "msyh.ttf", "simhei.ttf", "YuGothM.ttc"] {
            candidates.push(win_fonts.join(name));
        }
    }
    for path in candidates {
        if let Ok(bytes) = fs::read(&path) {
            fonts
                .font_data
                .insert("cjk".into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".into());
            break;
        }
    }
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = BG;
    v.faint_bg_color = PANEL;
    v.extreme_bg_color = BG;
    v.selection.bg_fill = Color32::from_rgb(20, 102, 95);
    v.selection.stroke = Stroke::new(1.5_f32, GREEN);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = CornerRadius::same(8);
        w.expansion = 0.0;
    }
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(105, 147, 163));
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, GREEN);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = vec2(10.0, 10.0);
        s.text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(15.0));
    });
}

fn card(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .corner_radius(12.0)
        .inner_margin(14)
        .show(ui, |u| {
            u.set_min_width(u.available_width());
            body(u);
        });
}

fn action_btn(
    ui: &mut egui::Ui,
    label: &str,
    min_w: f32,
    primary: bool,
    danger: bool,
    enabled: bool,
) -> bool {
    let text_color = if !enabled {
        MUTED
    } else if primary {
        BG
    } else if danger {
        RED
    } else {
        TEXT
    };
    let fill = if !enabled {
        Color32::from_rgb(33, 45, 57)
    } else if primary {
        GREEN
    } else if danger {
        DANGER_BG
    } else {
        EDGE
    };
    let btn = egui::Button::new(RichText::new(label).size(15.0).color(text_color))
        .fill(fill)
        .corner_radius(8.0)
        .min_size(Vec2::new(min_w, 40.0));
    ui.add_enabled(enabled, btn).clicked()
}

fn health_color(health: LocalHealth) -> Color32 {
    match health {
        LocalHealth::Active => GREEN,
        LocalHealth::AttachedIdle | LocalHealth::RefsPending => AMBER,
        LocalHealth::NativeFallback => MUTED,
        LocalHealth::NotLoaded => RED,
    }
}

pub struct ManagerApp {
    backend: Arc<dyn Backend>,
    snapshot: Option<Arc<AppSnapshot>>,
    poll_rx: Option<Receiver<UiEvent>>,
    action_rx: Option<Receiver<UiEvent>>,
    next_poll: Instant,
    notice: Option<(String, Color32, Instant)>,
    pending_update: Option<PendingUpdate>,
    more_open: bool,
    bundle_input: String,
    allow_stream_interrupt: bool,
    confirm: Option<ConfirmAction>,
    exit_armed_until: Option<Instant>,
}

impl ManagerApp {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            backend,
            snapshot: None,
            poll_rx: None,
            action_rx: None,
            next_poll: Instant::now(),
            notice: None,
            pending_update: None,
            more_open: false,
            bundle_input: String::new(),
            allow_stream_interrupt: false,
            confirm: None,
            exit_armed_until: None,
        }
    }

    fn set_notice(&mut self, msg: impl Into<String>, color: Color32) {
        self.notice = Some((msg.into(), color, Instant::now() + Duration::from_secs(8)));
    }

    fn trigger_poll(&mut self) {
        if self.poll_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let backend = self.backend.clone();
        self.poll_rx = Some(rx);
        thread::spawn(move || {
            let snap = backend.poll_snapshot();
            let _ = tx.send(UiEvent::Polled(Box::new(snap)));
        });
    }

    fn start_runner_action(&mut self, action: RunnerAction) {
        if self.action_rx.is_some() {
            return;
        }
        let title = action.label();
        self.set_notice(format!("正在执行：{title}…"), AMBER);
        let (tx, rx) = mpsc::channel();
        let backend = self.backend.clone();
        self.action_rx = Some(rx);
        thread::spawn(move || {
            let res = backend.run_task(action);
            let _ = tx.send(UiEvent::ActionDone(res));
        });
    }

    fn start_relay_action(&mut self, req: RelayIpcRequest, ok_msg: &'static str) {
        if self.action_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let backend = self.backend.clone();
        self.action_rx = Some(rx);
        thread::spawn(move || {
            let res = backend.relay_request(req).map(|_| ok_msg.to_owned());
            let _ = tx.send(UiEvent::ActionDone(res));
        });
    }

    fn start_check_update(&mut self) {
        if self.action_rx.is_some() {
            return;
        }
        self.pending_update=None;
        self.set_notice("正在检查更新…", AMBER);
        let (tx, rx) = mpsc::channel();
        let backend = self.backend.clone();
        self.action_rx = Some(rx);
        thread::spawn(move || {
            let res = backend.check_update();
            let _ = tx.send(UiEvent::UpdateChecked(res));
        });
    }

    fn start_remote_update(&mut self, upd: PendingUpdate) {
        if self.action_rx.is_some() {
            return;
        }
        self.pending_update=None;
        self.set_notice(format!("正在下载并验签升级 v{}…", upd.version), AMBER);
        let (tx, rx) = mpsc::channel();
        let backend = self.backend.clone();
        let allow_interrupt = self.allow_stream_interrupt;
        self.action_rx = Some(rx);
        thread::spawn(move || {
            let res = backend.install_update(&upd.candidate_id, allow_interrupt);
            let _ = tx.send(UiEvent::SelfUpdated(res));
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        if let Some(rx) = self.poll_rx.as_ref() {
            match rx.try_recv() {
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.poll_rx = None;
                    self.snapshot = None;
                }
                Ok(UiEvent::Polled(snap)) => {
                    self.snapshot = Some(Arc::from(*snap));
                    self.poll_rx = None;
                }
                _ => {}
            }
        }
        if let Some(rx) = self.action_rx.as_ref() {
            match rx.try_recv() {
                Ok(UiEvent::ActionDone(res)) => {
                    match res {
                        Ok(msg) => {
                            self.pending_update = None;
                            self.set_notice(msg, GREEN);
                        }
                        Err(err) => self.set_notice(err, RED),
                    }
                    self.action_rx = None;
                    self.confirm = None;
                    self.next_poll = Instant::now();
                }
                Ok(UiEvent::SelfUpdated(res)) => {
                    self.action_rx = None;
                    self.confirm = None;
                    self.next_poll = Instant::now();
                    match res {
                        Ok(msg) => {
                            self.pending_update = None;
                            if self.backend.relaunch_self().is_ok() {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            } else {
                                self.set_notice(msg, GREEN);
                            }
                        }
                        Err(err) => self.set_notice(err, RED),
                    }
                }
                Ok(UiEvent::UpdateChecked(outcome)) => {
                    match outcome {
                        UpdateCheckResult::UpToDate { current } => {
                            self.pending_update = None;
                            self.set_notice(format!("已是最新版本（v{current}）。"), GREEN);
                        }
                        UpdateCheckResult::Available {
                            version,
                            candidate_id,
                        } => {
                            self.set_notice(format!("发现新版本 v{version}。"), GREEN);
                            self.pending_update = Some(PendingUpdate {
                                version,
                                candidate_id,
                            });
                        }
                        UpdateCheckResult::Unavailable(msg) => {
                            self.set_notice(msg, MUTED);
                        }
                    }
                    self.action_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.set_notice("后台任务异常中断。", RED);
                    self.action_rx = None;
                    self.confirm = None;
                    self.next_poll = Instant::now();
                }
                _ => {}
            }
        }
        if Instant::now() >= self.next_poll {
            self.next_poll = Instant::now() + Duration::from_secs(1);
            self.trigger_poll();
        }
    }

    fn render_body(&mut self, ui: &mut egui::Ui, busy: bool) {
        let Some(snap) = self.snapshot.clone() else {
            card(ui, |u| {
                u.label(RichText::new("正在读取状态…").size(16.0).color(MUTED));
            });
            return;
        };

        // 1. Interrupted maintenance task recovery banner (only if present).
        if let Some(active) = &snap.runner.active {
            card(ui, |u| {
                u.horizontal_wrapped(|h| {
                    h.label(
                        RichText::new(format!(
                            "检测到上次未完成的维护任务（{} · {:?}）",
                            &active.task_id[..active.task_id.len().min(8)],
                            active.phase
                        ))
                        .color(AMBER)
                        .strong(),
                    );
                    if action_btn(h, "继续恢复", 120.0, true, false, !busy) {
                        self.start_runner_action(RunnerAction::Resume);
                    }
                });
            });
        }

        // 2. Compact PCVR / local connection status card.
        let paired_or_live = should_show_pc_card(&snap.peers, snap.relay.as_ref());
        let paused = snap.relay.as_ref().is_some_and(|r| r.paused);
        card(ui, |u| {
            if !snap.runner_reachable {
                u.label(
                    RichText::new("未检测到本机 frame-task-runner，请在「更多维护」中修复或重装。")
                        .color(AMBER),
                );
                return;
            }
            if paired_or_live {
                let relay = snap.relay.as_ref();
                let streaming = relay.is_some_and(|r| r.streaming);
                let (badge, color) = if !snap.relay_reachable {
                    ("后台中继未运行", RED)
                } else if paused {
                    ("PC 同步已暂停", AMBER)
                } else if streaming {
                    ("PC 串流同步中", GREEN)
                } else {
                    ("已配对 · 等待 Steam Link", MUTED)
                };
                u.horizontal_wrapped(|h| {
                    h.label(RichText::new(format!("● {badge}")).size(17.0).strong().color(color));
                    if let Some(name) = relay.and_then(|r| r.pc_name.as_deref()) {
                        h.label(RichText::new(format!("（{name}）")).color(TEXT));
                    }
                });

                if let Some(r) = relay {
                    match aged_view(r, snap.sampled.elapsed()) {
                        TelemetryView::NoStream => {}
                        TelemetryView::Stale { age_ms } => {
                            let age_text = age_ms.map_or_else(
                                || "> 1.5 s".into(),
                                |ms| format!("{:.1} s", ms as f32 / 1000.0),
                            );
                            u.label(
                                RichText::new(format!("遥测超时（{age_text}），等待新样本。"))
                                    .size(13.0)
                                    .color(AMBER),
                            );
                        }
                        TelemetryView::Live {
                            input_hz,
                            output_hz,
                            left_submit_hz,
                            right_submit_hz,
                            direct_relay,
                            ..
                        } => {
                            u.monospace(format!(
                                "输入 {input_hz} · 输出 {output_hz} · 左/右实提交 {left_submit_hz} / {right_submit_hz} · direct={}",
                                u8::from(direct_relay)
                            ));
                        }
                    }
                }
            } else {
                u.label(
                    RichText::new("● 纯一体机模式（未配对电脑）")
                        .size(16.0)
                        .color(TEXT),
                );
                u.label(
                    RichText::new("如需同步手骨到 PCVR，在电脑端运行安装器即可自动配对。")
                        .size(13.0)
                        .color(MUTED),
                );
            }
        });

        // 3. Available update banner (only if a newer release was discovered).
        if let Some(upd) = self.pending_update.clone() {
            card(ui, |u| {
                u.horizontal_wrapped(|h| {
                    h.label(
                        RichText::new(format!("发现新版本 v{}", upd.version))
                            .color(GREEN)
                            .strong(),
                    );
                    if action_btn(h, "下载并验签升级", 160.0, true, false, !busy) {
                        self.start_remote_update(upd);
                    }
                });
            });
        }

        // 4. Primary actions row: VR calibration + Pause/Resume (when paired) + Check update.
        ui.horizontal_wrapped(|h| {
            if action_btn(
                h,
                "打开 VR 十指校准",
                170.0,
                true,
                false,
                snap.runner.installed,
            ) {
                match self.backend.launch_vr_calibration() {
                    Ok(()) => self.set_notice("已请求打开 VR 十指校准面板。", GREEN),
                    Err(err) => self.set_notice(err, RED),
                }
            }
            if paired_or_live {
                if paused {
                    if action_btn(
                        h,
                        "恢复 PC 同步",
                        140.0,
                        false,
                        false,
                        !busy && snap.relay_reachable,
                    ) {
                        self.start_relay_action(
                            RelayIpcRequest::SetPaused { paused: false },
                            "已恢复 PC 手骨同步。",
                        );
                    }
                } else if action_btn(
                    h,
                    "暂停 PC 同步",
                    140.0,
                    false,
                    false,
                    !busy && snap.relay_reachable,
                ) {
                    self.start_relay_action(
                        RelayIpcRequest::SetPaused { paused: true },
                        "已暂停 PC 同步并清空电脑端旧手骨。",
                    );
                }
            }
            if action_btn(h, "检查更新", 120.0, false, false, !busy) {
                self.start_check_update();
            }
        });

        // 5. Paired PC compact unpair row (hidden when unpaired).
        if !snap.peers.is_empty() {
            card(ui, |u| {
                for peer in &snap.peers {
                    u.horizontal(|h| {
                        h.label(RichText::new("已配对电脑：").color(MUTED));
                        h.label(RichText::new(&peer.pc_name).strong());
                        h.with_layout(egui::Layout::right_to_left(egui::Align::Center), |r| {
                            let confirm_key = ConfirmAction::RevokePeer(peer.peer_id.clone());
                            let armed = self.confirm.as_ref() == Some(&confirm_key);
                            let label = if armed { "确认取消配对" } else { "取消配对" };
                            if action_btn(
                                r,
                                label,
                                120.0,
                                false,
                                armed,
                                !busy && snap.relay_reachable,
                            ) {
                                if armed {
                                    self.start_relay_action(
                                        RelayIpcRequest::RevokePeer {
                                            peer_id: peer.peer_id.clone(),
                                        },
                                        "已取消配对并断开连接。",
                                    );
                                } else {
                                    self.confirm = Some(confirm_key);
                                }
                            }
                        });
                    });
                }
            });
        }

        // 6. Collapsible low-frequency maintenance drawer.
        ui.separator();
        let toggle_label = if self.more_open {
            "▾ 收起更多维护"
        } else {
            "▸ 更多维护（禁用 / 回退 / 卸载 / 本地包安装）"
        };
        if ui
            .add(egui::Button::new(RichText::new(toggle_label).size(13.0).color(MUTED)).frame(false))
            .clicked()
        {
            self.more_open = !self.more_open;
        }

        if self.more_open {
            card(ui, |u| {
                u.checkbox(&mut self.allow_stream_interrupt, "允许中断当前 Steam Link 串流");
                u.horizontal_wrapped(|h| {
                    if snap.runner.installed {
                        if snap.runner.disabled {
                            if action_btn(h, "启用本地调校", 130.0, false, false, !busy) {
                                self.start_runner_action(RunnerAction::Enable {
                                    allow_stream_interrupt: self.allow_stream_interrupt,
                                });
                            }
                        } else if action_btn(h, "禁用本地调校", 130.0, false, false, !busy) {
                            self.start_runner_action(RunnerAction::Disable {
                                allow_stream_interrupt: self.allow_stream_interrupt,
                            });
                        }
                        if action_btn(h, "修复安装", 110.0, false, false, !busy) {
                            self.start_runner_action(RunnerAction::Repair {
                                allow_stream_interrupt: self.allow_stream_interrupt,
                            });
                        }
                    }

                    match rollback_availability(&snap.runner) {
                        RollbackAvailability::CanRollback { previous_short } => {
                            let armed = self.confirm == Some(ConfirmAction::Rollback);
                            let text = if armed {
                                format!("确认回退 {previous_short}")
                            } else {
                                "回退上一版".into()
                            };
                            if action_btn(h, &text, 130.0, false, armed, !busy) {
                                if armed {
                                    self.start_runner_action(RunnerAction::Rollback {
                                        allow_stream_interrupt: self.allow_stream_interrupt,
                                    });
                                } else {
                                    self.confirm = Some(ConfirmAction::Rollback);
                                }
                            }
                        }
                        RollbackAvailability::FirstInstallOnly => {
                            let _ = action_btn(h, "首装无旧代可回退", 150.0, false, false, false);
                        }
                        RollbackAvailability::NotInstalled => {}
                    }

                    if snap.runner.installed {
                        let armed = self.confirm == Some(ConfirmAction::Uninstall);
                        let text = if armed { "确认卸载（保留校准）" } else { "卸载插件" };
                        if action_btn(h, text, 140.0, false, armed, !busy) {
                            if armed {
                                self.start_runner_action(RunnerAction::Uninstall {
                                    allow_stream_interrupt: self.allow_stream_interrupt,
                                });
                            } else {
                                self.confirm = Some(ConfirmAction::Uninstall);
                            }
                        }
                    }
                });

                u.separator();
                u.horizontal(|h| {
                    h.label(RichText::new("本地签名包：").size(13.0).color(MUTED));
                    h.add(
                        egui::TextEdit::singleline(&mut self.bundle_input)
                            .hint_text("/home/steamos/Downloads/FrameFingerTuning-ARM64.tar.gz")
                            .desired_width(290.0),
                    );
                    let can_install = !busy && !self.bundle_input.trim().is_empty();
                    if action_btn(h, "验签安装", 100.0, false, false, can_install) {
                        self.start_runner_action(RunnerAction::Install {
                            bundle: PathBuf::from(self.bundle_input.trim()),
                            allow_stream_interrupt: self.allow_stream_interrupt,
                            allow_downgrade: false,
                        });
                    }
                });
            });
        }
    }
}

impl eframe::App for ManagerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
        let busy = self.action_rx.is_some();
        if self
            .exit_armed_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.exit_armed_until = None;
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|h| {
                h.label(
                    RichText::new("Frame 指尖调校")
                        .size(22.0)
                        .strong()
                        .color(GREEN),
                );
                h.with_layout(egui::Layout::right_to_left(egui::Align::Center), |r| {
                    if self.exit_armed_until.is_some() {
                        if action_btn(r, "退出应用", 96.0, false, true, !busy) {
                            self.exit_armed_until = None;
                            let _ = self.backend.stop_all_runtime();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        if action_btn(r, "后台运行", 96.0, true, false, !busy) {
                            self.exit_armed_until = None;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    } else if action_btn(r, "退出", 72.0, false, false, !busy) {
                        self.exit_armed_until = Some(Instant::now() + Duration::from_secs(6));
                        self.set_notice(
                            "点「后台运行」仅关闭本界面并保持追踪；点「退出应用」将停止映射并退出。",
                            AMBER,
                        );
                    }
                    if let Some(snap) = &self.snapshot {
                        let health = derive_local_health(&snap.runner, snap.curl.as_ref());
                        r.label(
                            RichText::new(format!("● {}", health.title()))
                                .size(15.0)
                                .strong()
                                .color(health_color(health)),
                        );
                    }
                });
            });

            if let Some((msg, color, _)) = self
                .notice
                .as_ref()
                .filter(|(_, _, until)| Instant::now() < *until)
            {
                ui.label(RichText::new(msg).color(*color).size(14.0));
            }

            ui.separator();
            egui::ScrollArea::vertical().show(ui, |s| {
                self.render_body(s, busy);
            });
        });
    }
}
