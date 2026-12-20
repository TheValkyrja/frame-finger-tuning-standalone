#![windows_subsystem = "windows"]
mod adb_bundle;
mod install;
mod orchestrate;

use eframe::egui::{
    self, vec2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText,
    Stroke, Vec2,
};
use frame_adb_bridge::{self as adb, ProcessAdbExecutor};
use framecurl_link_daemon::store::{FilePeerStore, PeerStore};
use ring::rand::SecureRandom;
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, Sender},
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

type Outcome = Result<String, String>;

/// Discovered Steam Frame endpoint (physical USB only).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DetectedHeadset {
    Usb { serial: String },
}

impl DetectedHeadset {
    fn key(&self) -> &str {
        match self {
            Self::Usb { serial } => serial,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Usb { serial } => format!("USB · {serial}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepState {
    Idle,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirm {
    Uninstall,
    Unpair,
}

#[derive(Clone, Default)]
struct Form {
    adb_override: String,
    selected_key: String,
    archive: String,
    pc_name: String,
    replace_pair: bool,
    deploy_only: bool,
    wireless: bool,
    manual_ip: String,
}

enum Action {
    OneClickAll,
    Retry,
    Discover,
    PcOnly,
    Uninstall,
    Unpair,
}

struct PollSnapshot {
    pc: install::PcStatus,
    headsets: Vec<DetectedHeadset>,
}

enum Event {
    Step(usize, StepState, String),
    Discovered(Vec<String>),
    AskRestart(mpsc::SyncSender<bool>),
    Done(Outcome),
}

fn local_app_data() -> Result<PathBuf, String> {
    let base = PathBuf::from(env::var_os("LOCALAPPDATA").ok_or("找不到用户数据目录。")?);
    if !base.is_absolute() {
        return Err("用户目录无效。".into());
    }
    Ok(base)
}

fn poll_environment(adb_override: &str) -> PollSnapshot {
    let Ok(base) = local_app_data() else {
        return PollSnapshot {
            pc: install::PcStatus::default(),
            headsets: Vec::new(),
        };
    };
    let pc = install::inspect(&base);
    let mut headsets = Vec::new();
    if let Ok(adb_path) = adb_bundle::resolve_adb(&base, adb_override) {
        let exe = ProcessAdbExecutor::new(adb_path);
        if let Ok(inv) = adb::enumerate_devices(&exe) {
            for dev in inv.eligible {
                headsets.push(DetectedHeadset::Usb { serial: dev.serial });
            }
        }
    }
    PollSnapshot { pc, headsets }
}

fn run_action(action: Action, f: Form, tx: &Sender<Event>) -> Outcome {
    match action {
        Action::OneClickAll => orchestrate::run(&f, tx, false),
        Action::Retry => orchestrate::run(&f, tx, true),
        Action::Discover => {
            let choices: Vec<_> = frame_devkit_bridge::discover().into_iter().map(|ip| ip.to_string()).collect();
            let n = choices.len();
            let _ = tx.send(Event::Discovered(choices));
            Ok(match n {
                0 => "未发现开发主机服务，可手动填写头显局域网 IP。".into(),
                1 => "发现 1 台候选设备，请核对头显 IP 后继续。".into(),
                _ => format!("发现 {n} 台候选设备，请核对并选择头显 IP。"),
            })
        }
        Action::PcOnly => {
            let base = local_app_data()?;
            install::install(base).map(str::to_owned).map_err(str::to_owned)
        }
        Action::Uninstall => {
            let base = local_app_data()?;
            install::uninstall(base).map(str::to_owned).map_err(str::to_owned)
        }
        Action::Unpair => {
            let base = local_app_data()?;
            let _guard = orchestrate::lock(&base.join("FrameCurlLink"))?;
            let store = FilePeerStore::new(base.join("FrameCurlLink"));
            store.forget().map_err(|_| "解除配对失败，请重试。".to_owned())?;
            Ok("已解除本机配对，驱动已保留。".into())
        }
    }
}

fn apply_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(root) = env::var_os("SystemRoot") {
        let win_fonts = PathBuf::from(root).join("Fonts");
        for name in ["msyh.ttc", "msyh.ttf", "simhei.ttf"] {
            if let Ok(data) = fs::read(win_fonts.join(name)) {
                fonts
                    .font_data
                    .insert("cjk".into(), FontData::from_owned(data).into());
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .insert(0, "cjk".into());
                break;
            }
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
            .insert(egui::TextStyle::Body, FontId::proportional(14.5));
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

fn btn(
    ui: &mut egui::Ui,
    label: &str,
    min_w: f32,
    height: f32,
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
    let widget = egui::Button::new(RichText::new(label).size(14.5).color(text_color))
        .fill(fill)
        .corner_radius(8.0)
        .min_size(Vec2::new(min_w, height));
    ui.add_enabled(enabled, widget).clicked()
}

struct App {
    form: Form,
    pc: install::PcStatus,
    headsets: Vec<DetectedHeadset>,
    candidates: Vec<String>,
    poll_rx: Option<Receiver<PollSnapshot>>,
    next_poll: Instant,
    action_rx: Option<Receiver<Event>>,
    pending_restart: Option<mpsc::SyncSender<bool>>,
    steps: Option<[StepState; 3]>,
    confirm: Option<Confirm>,
    more_open: bool,
    notice: Option<(String, Color32)>,
}

impl App {
    fn new() -> Self {
        let mut form = Form {
            pc_name: env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into()),
            ..Form::default()
        };
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                let bundle = dir.join("FrameFingerTuning-ARM64.tar.gz");
                if bundle.is_file() {
                    form.archive = bundle.to_string_lossy().into_owned();
                }
            }
        }
        Self {
            form,
            pc: install::PcStatus::default(),
            headsets: Vec::new(),
            candidates: Vec::new(),
            poll_rx: None,
            next_poll: Instant::now(),
            action_rx: None,
            pending_restart: None,
            steps: None,
            confirm: None,
            more_open: false,
            notice: None,
        }
    }

    fn trigger_poll(&mut self) {
        if self.poll_rx.is_some() || self.action_rx.is_some() {
            return;
        }
        let adb_override = self.form.adb_override.clone();
        let (tx, rx) = mpsc::channel();
        self.poll_rx = Some(rx);
        thread::spawn(move || {
            let _ = tx.send(poll_environment(&adb_override));
        });
    }

    fn start(&mut self, action: Action) {
        if self.action_rx.is_some() {
            return;
        }
        let is_one_click = matches!(action, Action::OneClickAll | Action::Retry);
        let form = self.form.clone();
        self.confirm = None;
        self.steps = is_one_click.then_some([StepState::Idle; 3]);
        self.notice = Some(("正在处理…".into(), AMBER));
        let (tx, rx) = mpsc::channel();
        self.action_rx = Some(rx);
        thread::spawn(move || {
            let result = run_action(action, form, &tx);
            let _ = tx.send(Event::Done(result));
        });
    }

    fn drain(&mut self) {
        if let Some(rx) = &self.poll_rx {
            match rx.try_recv() {
                Ok(snap) => {
                    self.pc = snap.pc;
                    self.headsets = snap.headsets;
                    if self.headsets.len() == 1 {
                        self.form.selected_key = self.headsets[0].key().to_owned();
                    } else if !self
                        .headsets
                        .iter()
                        .any(|h| h.key() == self.form.selected_key)
                    {
                        self.form.selected_key.clear();
                    }
                    self.poll_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.poll_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.action_rx {
            loop {
                match rx.try_recv() {
                    Ok(Event::Step(idx, st, msg)) => {
                        if let Some(steps) = &mut self.steps {
                            if idx < steps.len() {
                                steps[idx] = st;
                            }
                        }
                        let color = match st {
                            StepState::Failed => RED,
                            StepState::Done => GREEN,
                            _ => AMBER,
                        };
                        self.notice = Some((msg, color));
                    }
                    Ok(Event::Discovered(choices)) => {
                        if choices.len() == 1 && self.form.manual_ip.trim().is_empty() {
                            self.form.manual_ip = choices[0].clone();
                        }
                        self.candidates = choices;
                    }
                    Ok(Event::AskRestart(reply)) => {
                        self.pending_restart = Some(reply);
                        self.notice = Some(("需要重启头显 SteamVR，请在弹窗中确认。".into(), AMBER));
                    }
                    Ok(Event::Done(res)) => {
                        self.pending_restart = None;
                        match res {
                            Ok(msg) => {
                                if self.steps.is_some() {
                                    self.form.replace_pair = false;
                                }
                                self.notice = Some((msg, GREEN));
                            }
                            Err(err) => {
                                self.notice = Some((err, RED));
                            }
                        }
                        self.action_rx = None;
                        self.next_poll = Instant::now();
                        break;
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.pending_restart = None;
                        self.notice = Some(("操作异常中断。".into(), RED));
                        self.action_rx = None;
                        self.next_poll = Instant::now();
                        break;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
        }
        if self.action_rx.is_none() && Instant::now() >= self.next_poll {
            self.next_poll = Instant::now() + Duration::from_secs(2);
            self.trigger_poll();
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.drain();
        ctx.request_repaint_after(Duration::from_millis(200));
        let busy = self.action_rx.is_some();

        if busy && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.notice = Some(("请等待当前操作和临时授权清理结束。".into(), AMBER));
        }
        egui::CentralPanel::default().show(ctx, |ui| {
          egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|h| {
                h.label(
                    RichText::new("Frame 指尖调校 · PC 安装与配对")
                        .size(20.0)
                        .strong()
                        .color(GREEN),
                );
            });
            ui.label(
                RichText::new("安装或更新前请先退出 SteamVR，原有校准与配对将保留。")
                    .size(13.0)
                    .color(MUTED),
            );
            ui.separator();

            // PC-B Dual Status Cards: Left = PC, Right = Steam Frame (auto-polling).
            ui.columns(2, |cols| {
                card(&mut cols[0], |u| {
                    u.label(RichText::new("本机 Windows PC").size(13.0).color(MUTED));
                    let (pc_text, pc_color) = if self.pc.driver_installed && self.pc.driver_registered
                    {
                        ("● 驱动与边车已就绪", GREEN)
                    } else if !self.pc.steamvr_found {
                        ("○ 请先运行一次 SteamVR", AMBER)
                    } else {
                        ("○ 待安装 / 更新", TEXT)
                    };
                    u.label(RichText::new(pc_text).size(15.0).strong().color(pc_color));
                    let pair_text = if self.pc.paired {
                        "配对记录：已保存 (peer.bin)"
                    } else {
                        "配对记录：未配对"
                    };
                    u.label(RichText::new(pair_text).size(13.0).color(MUTED));
                });

                card(&mut cols[1], |u| {
                    u.add_enabled_ui(!busy, |u| {
                        u.horizontal(|h| {
                            h.label(RichText::new("头显").size(13.0).color(MUTED));
                            h.selectable_value(&mut self.form.wireless, false, "USB");
                            h.selectable_value(&mut self.form.wireless, true, "无线 Devkit");
                        });
                    });
                    if self.form.wireless {
                        u.add_enabled_ui(!busy, |u| {
                            u.horizontal(|h| {
                                h.add(egui::TextEdit::singleline(&mut self.form.manual_ip)
                                    .desired_width(128.0).hint_text("头显 IPv4"));
                                if h.button("发现").clicked() { self.start(Action::Discover); }
                            });
                            if !self.candidates.is_empty() {
                                egui::ComboBox::from_id_salt("devkit_ips")
                                    .selected_text("选择发现的头显").show_ui(u, |c| {
                                        for ip in &self.candidates {
                                            c.selectable_value(&mut self.form.manual_ip, ip.clone(), ip);
                                        }
                                    });
                            }
                            let bundle_ok = !self.form.archive.trim().is_empty()
                                && Path::new(self.form.archive.trim()).is_file();
                            let bundle_hint = if bundle_ok {
                                "头显包已就绪 · 仅限可信局域网，首次连接记录主机指纹"
                            } else {
                                "未找到同目录头显包 · 仅限可信局域网"
                            };
                            u.label(RichText::new(bundle_hint).size(12.0).color(if bundle_ok { MUTED } else { AMBER }));
                        });
                    } else if self.headsets.is_empty() {
                        u.label(RichText::new("○ 未检测到头显").size(15.0).strong().color(AMBER));
                        u.label(
                            RichText::new("请通过 USB 线连接头显（自动检测）")
                                .size(13.0)
                                .color(MUTED),
                        );
                    } else if self.headsets.len() == 1 {
                        u.label(
                            RichText::new(format!("● {}", self.headsets[0].label()))
                                .size(15.0)
                                .strong()
                                .color(GREEN),
                        );
                        let bundle_ok = !self.form.archive.trim().is_empty()
                            && Path::new(self.form.archive.trim()).is_file();
                        let sub = if bundle_ok {
                            "已自动选中 · 头显包已就绪"
                        } else {
                            "已自动选中 · 未找到同目录头显包"
                        };
                        u.label(RichText::new(sub).size(13.0).color(MUTED));
                    } else {
                        u.label(
                            RichText::new("● 发现多台设备，请选择")
                                .size(15.0)
                                .strong()
                                .color(AMBER),
                        );
                        egui::ComboBox::from_id_salt("headset_select")
                            .selected_text(if self.form.selected_key.is_empty() {
                                "选择目标头显"
                            } else {
                                &self.form.selected_key
                            })
                            .show_ui(u, |c| {
                                for h in &self.headsets {
                                    c.selectable_value(
                                        &mut self.form.selected_key,
                                        h.key().to_owned(),
                                        h.label(),
                                    );
                                }
                            });
                    }
                });
            });

            if let Some((msg, color)) = &self.notice {
                ui.label(RichText::new(msg).color(*color).size(13.5));
            }

            if let Some(steps) = self.steps {
                card(ui, |u| {
                    let labels = ["PC 驱动与边车", "头显端部署", "自动配对"];
                    u.horizontal_wrapped(|h| {
                        for (i, label) in labels.iter().enumerate() {
                            let (icon, color) = match steps[i] {
                                StepState::Done => ("✓", GREEN),
                                StepState::Running => ("●", AMBER),
                                StepState::Failed => ("✗", RED),
                                StepState::Idle => ("○", MUTED),
                            };
                            h.label(RichText::new(format!("{icon} {label}")).color(color).size(13.5));
                            if i + 1 < labels.len() {
                                h.label(RichText::new("→").color(MUTED));
                            }
                        }
                    });
                });
            }

            // Primary Action Row: 1-click full deploy & pair + PC-only install/update.
            let can_one_click = !busy && if self.form.wireless {
                frame_devkit_bridge::address(&self.form.manual_ip).is_ok()
            } else { !self.form.selected_key.is_empty() };
            ui.add_enabled_ui(!busy, |u| {
                u.horizontal(|h| {
                    if h.checkbox(&mut self.form.deploy_only, "仅更新部署").changed() { self.form.replace_pair = false; }
                    if h.checkbox(&mut self.form.replace_pair, "覆盖配对").changed() { self.form.deploy_only = false; }
                });
            });
            ui.horizontal(|h| {
                let primary_label = if busy {
                    "正在执行…"
                } else if self.form.deploy_only {
                    "更新双端并保留配对"
                } else if self.pc.driver_installed && self.pc.paired && !self.form.replace_pair {
                    "一键更新双端"
                } else {
                    "一键部署双端并配对"
                };
                if btn(h, primary_label, 240.0, 44.0, true, false, can_one_click) {
                    self.start(Action::OneClickAll);
                }
                if btn(h, "仅安装 / 更新 PC", 160.0, 44.0, false, false, !busy) {
                    self.start(Action::PcOnly);
                }
                if btn(h, "重试配对", 96.0, 44.0, false, false, can_one_click && !self.form.deploy_only) {
                    self.start(Action::Retry);
                }
            });

            // Collapsible bottom drawer for low-frequency maintenance and overrides.
            ui.separator();
            let toggle = if self.more_open {
                "▾ 收起更多维护"
            } else {
                "▸ 更多维护（解除配对 / 卸载 PC 驱动 / 路径设置）"
            };
            if ui
                .add(egui::Button::new(RichText::new(toggle).size(13.0).color(MUTED)).frame(false))
                .clicked()
            {
                self.more_open = !self.more_open;
            }

            if self.more_open {
                card(ui, |u| {
                    u.horizontal_wrapped(|h| {
                        let unpair_armed = self.confirm == Some(Confirm::Unpair);
                        let unpair_label = if unpair_armed {
                            "确认解除本机配对"
                        } else {
                            "解除本机配对"
                        };
                        if btn(h, unpair_label, 140.0, 36.0, false, unpair_armed, !busy) {
                            if unpair_armed {
                                self.start(Action::Unpair);
                            } else {
                                self.confirm = Some(Confirm::Unpair);
                                self.notice =
                                    Some(("再次点击以清除本机配对记录（不影响头显校准）。".into(), AMBER));
                            }
                        }

                        let uninstall_armed = self.confirm == Some(Confirm::Uninstall);
                        let uninstall_label = if uninstall_armed {
                            "确认卸载（保留配对）"
                        } else {
                            "卸载 PC 驱动"
                        };
                        if btn(
                            h,
                            uninstall_label,
                            150.0,
                            36.0,
                            false,
                            uninstall_armed,
                            !busy,
                        ) {
                            if uninstall_armed {
                                self.start(Action::Uninstall);
                            } else {
                                self.confirm = Some(Confirm::Uninstall);
                                self.notice = Some((
                                    "请先退出 SteamVR，再次点击以卸载 PC 驱动（保留配对）。".into(),
                                    AMBER,
                                ));
                            }
                        }
                    });

                    u.separator();
                    u.horizontal(|h| {
                        h.label(RichText::new("电脑名称：").size(13.0).color(MUTED));
                        h.add(egui::TextEdit::singleline(&mut self.form.pc_name).desired_width(180.0));
                    });
                    u.horizontal(|h| {
                        h.label(RichText::new("头显包路径：").size(13.0).color(MUTED));
                        h.add(
                            egui::TextEdit::singleline(&mut self.form.archive)
                                .hint_text("同目录 FrameFingerTuning-ARM64.tar.gz")
                                .desired_width(360.0),
                        );
                    });
                    u.horizontal(|h| {
                        h.label(RichText::new("自定义 adb：").size(13.0).color(MUTED));
                        if h.add(
                            egui::TextEdit::singleline(&mut self.form.adb_override)
                                .hint_text("留空使用内置官方 ADB")
                                .desired_width(360.0),
                        )
                        .changed()
                        {
                            self.next_poll = Instant::now();
                        }
                    });
                });
            }
          });
        });

        if self.pending_restart.is_some() {
            let mut decision = None;
            egui::Window::new("需要重启头显 SteamVR")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0))
                .default_width(440.0)
                .max_width(440.0)
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(PANEL)
                        .stroke(Stroke::new(1.5_f32, AMBER))
                        .corner_radius(12.0)
                        .inner_margin(16),
                )
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("本次部署包含头显驱动变更或首次安装，需要重启头显端 SteamVR 才能立即生效。")
                            .size(14.5)
                            .strong()
                            .color(TEXT),
                    );
                    ui.label(
                        RichText::new("重启 SteamVR 时头显画面会短暂黑屏并重新加载（不会重启头显系统）。\n如果点「取消」，本次更新仍会写入，驱动将在你下次自然重启 SteamVR 或头显后自动生效。")
                            .size(13.0)
                            .color(MUTED),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|h| {
                        if btn(h, "确认并重启 SteamVR", 195.0, 38.0, true, false, true) {
                            decision = Some(true);
                        }
                        if btn(h, "取消（下次重启生效）", 195.0, 38.0, false, false, true) {
                            decision = Some(false);
                        }
                    });
                });
            if let Some(allow_restart) = decision {
                if let Some(reply) = self.pending_restart.take() {
                    let _ = reply.send(allow_restart);
                }
            }
        }
    }
}

fn main() -> eframe::Result<()> {
    if env::args_os().nth(1).is_some_and(|s| s == "--check") {
        std::process::exit(if install::ready() && adb_bundle::verify_embedded_adb() {
            0
        } else {
            1
        })
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([600.0, 500.0])
            .with_min_inner_size([560.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Frame 指尖调校 · PC 安装与配对",
        options,
        Box::new(|cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(App::new()))
        }),
    )
}
