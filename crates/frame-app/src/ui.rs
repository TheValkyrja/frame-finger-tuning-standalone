//! Local-first 2D management center UI for Steam Frame (`eframe` / `egui`).
use crate::{
    backend::{AppSnapshot, Backend, RunnerAction},
    state::{
        aged_view, derive_local_health, format_sas_grouped, paired_via_label,
        rollback_availability, should_show_pc_card, LocalHealth, RollbackAvailability,
        TelemetryView,
    },
};
use eframe::egui::{
    self, vec2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText,
    Stroke, Vec2,
};
use frame_protocol::ipc::{RelayIpcRequest, RelayIpcResponse};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    PcPairing,
    Maintenance,
}

enum UiEvent {
    Polled(Box<AppSnapshot>),
    ActionDone {
        result: Result<String, String>,
        pairing_port: Option<u16>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfirmAction {
    Rollback,
    Uninstall,
    RevokePeer(String),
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
            .insert(egui::TextStyle::Body, FontId::proportional(16.0));
    });
}

fn card(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .corner_radius(14.0)
        .inner_margin(16)
        .show(ui, |u| {
            u.set_min_width(u.available_width());
            body(u);
        });
}

fn action_btn(ui: &mut egui::Ui, label: &str, min_w: f32, primary: bool, enabled: bool) -> bool {
    let text_color = if !enabled {
        MUTED
    } else if primary {
        BG
    } else {
        TEXT
    };
    let fill = if !enabled {
        Color32::from_rgb(33, 45, 57)
    } else if primary {
        GREEN
    } else {
        EDGE
    };
    let btn = egui::Button::new(RichText::new(label).size(16.0).color(text_color))
        .fill(fill)
        .corner_radius(8.0)
        .min_size(Vec2::new(min_w, 44.0));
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
    tab: Tab,
    snapshot: Option<Arc<AppSnapshot>>,
    poll_rx: Option<Receiver<UiEvent>>,
    action_rx: Option<Receiver<UiEvent>>,
    next_poll: Instant,
    notice: Option<(String, Color32, Instant)>,
    allow_replace: bool,
    pairing_port: Option<u16>,
    bundle_input: String,
    allow_stream_interrupt: bool,
    allow_downgrade: bool,
    confirm: Option<ConfirmAction>,
}

impl ManagerApp {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            backend,
            tab: Tab::Home,
            snapshot: None,
            poll_rx: None,
            action_rx: None,
            next_poll: Instant::now(),
            notice: None,
            allow_replace: false,
            pairing_port: None,
            bundle_input: String::new(),
            allow_stream_interrupt: false,
            allow_downgrade: false,
            confirm: None,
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
            let _ = tx.send(UiEvent::ActionDone {
                result: res,
                pairing_port: None,
            });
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
            let mut port_out = None;
            let res = backend.relay_request(req).map(|resp| match resp {
                RelayIpcResponse::PairingOpened { port } => {
                    port_out = Some(port);
                    format!("无线配对窗口已开启（端口 {port}），请在电脑端发起连接。")
                }
                _ => ok_msg.to_owned(),
            });
            let _ = tx.send(UiEvent::ActionDone {
                result: res,
                pairing_port: port_out,
            });
        });
    }

    fn drain_events(&mut self) {
        if let Some(rx) = self.poll_rx.as_ref() {
            match rx.try_recv() {
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.poll_rx = None;
                    self.snapshot = None;
                }
                Ok(UiEvent::Polled(snap)) => {
                    if snap.relay.as_ref().is_none_or(|r| !r.pairing_open) {
                        self.pairing_port = None;
                    }
                    self.snapshot = Some(Arc::from(*snap));
                    self.poll_rx = None;
                }
                _ => {}
            }
        }
        if let Some(rx) = self.action_rx.as_ref() {
            if let Ok(UiEvent::ActionDone {
                result,
                pairing_port,
            }) = rx.try_recv()
            {
                match result {
                    Ok(msg) => {
                        if pairing_port.is_some() {
                            self.pairing_port = pairing_port;
                        }
                        self.set_notice(msg, GREEN);
                    }
                    Err(err) => self.set_notice(err, RED),
                }
                self.action_rx = None;
                self.confirm = None;
                self.poll_rx = None;
                self.next_poll = Instant::now();
            }
        }
        if Instant::now() >= self.next_poll {
            self.next_poll = Instant::now() + Duration::from_secs(1);
            self.trigger_poll();
        }
    }

    fn render_home(&mut self, ui: &mut egui::Ui, busy: bool) {
        let Some(snap) = self.snapshot.clone() else {
            card(ui, |u| {
                u.label(RichText::new("正在读取头显状态…").size(18.0).color(MUTED));
            });
            return;
        };

        if let Some(active) = &snap.runner.active {
            card(ui, |u| {
                u.horizontal(|h| {
                    h.label(
                        RichText::new(format!(
                            "检测到上次未完成的维护任务（{} · 阶段 {:?}）",
                            &active.task_id[..active.task_id.len().min(8)],
                            active.phase
                        ))
                        .color(AMBER)
                        .strong(),
                    );
                    if action_btn(h, "继续恢复任务", 150.0, true, !busy) {
                        self.start_runner_action(RunnerAction::Resume);
                    }
                });
            });
        }

        let health = derive_local_health(&snap.runner, snap.curl.as_ref());
        card(ui, |u| {
            u.horizontal(|h| {
                h.label(RichText::new("本机追踪状态").size(15.0).color(MUTED));
                h.add_space(12.0);
                h.label(
                    RichText::new(health.title())
                        .size(22.0)
                        .strong()
                        .color(health_color(health)),
                );
            });
            u.label(RichText::new(health.summary()).size(15.0).color(TEXT));
            if !snap.runner_reachable {
                u.label(
                    RichText::new(
                        "未检测到本机 frame-task-runner，请先完成独立安装或检查组件路径。",
                    )
                    .size(14.0)
                    .color(AMBER),
                );
            }

            if let Some(c) = &snap.curl {
                let smooth = c
                    .smoothing
                    .map_or_else(|| "默认".into(), |v| format!("{v}%"));
                let input_mode = if c.native4 {
                    "四指原生 + 拇指电容"
                } else {
                    "五指电容"
                };
                u.label(
                    RichText::new(format!(
                        "输入源：{input_mode}  ·  平滑：{smooth}  ·  模式值：{}",
                        c.mode
                    ))
                    .size(14.0)
                    .color(MUTED),
                );
            }

            u.add_space(6.0);
            u.horizontal_wrapped(|h| {
                if action_btn(h, "打开 VR 校准面板", 190.0, true, snap.runner.installed) {
                    if let Err(err) = self.backend.launch_vr_calibration() {
                        self.set_notice(err, RED);
                    } else {
                        self.set_notice("已请求打开 VR 十指校准面板。", GREEN);
                    }
                }
                if snap.runner.installed {
                    if snap.runner.disabled {
                        if action_btn(h, "启用本地调校", 160.0, false, !busy) {
                            self.start_runner_action(RunnerAction::Enable {
                                allow_stream_interrupt: self.allow_stream_interrupt,
                            });
                        }
                    } else if action_btn(h, "禁用本地调校", 160.0, false, !busy) {
                        self.start_runner_action(RunnerAction::Disable {
                            allow_stream_interrupt: self.allow_stream_interrupt,
                        });
                    }
                }
            });
        });

        // Local-first rule: hide PC card until paired or actively pairing/streaming.
        if should_show_pc_card(&snap.peers, snap.relay.as_ref()) {
            card(ui, |u| {
                let relay = snap.relay.as_ref();
                let streaming = relay.is_some_and(|r| r.streaming);
                let paused = relay.is_some_and(|r| r.paused);
                u.horizontal(|h| {
                    h.label(RichText::new("PCVR 手骨同步").size(15.0).color(MUTED));
                    h.add_space(12.0);
                    let (badge, color) = if !snap.relay_reachable {
                        ("后台中继未运行", RED)
                    } else if paused {
                        ("已暂停 PC 同步（保留配对）", AMBER)
                    } else if streaming {
                        ("串流同步中", GREEN)
                    } else {
                        ("已配对 · 等待 Steam Link", MUTED)
                    };
                    h.label(RichText::new(badge).size(19.0).strong().color(color));
                });

                if let Some(r) = relay {
                    if let Some(name) = &r.pc_name {
                        u.label(RichText::new(format!("当前连接电脑：{name}")).color(TEXT));
                    }
                    match aged_view(r, snap.sampled.elapsed()) {
                        TelemetryView::NoStream => {}
                        TelemetryView::Stale { age_ms } => {
                            let age_text = age_ms.map_or_else(
                                || "> 1.5 s".into(),
                                |ms| format!("{:.1} s", ms as f32 / 1000.0),
                            );
                            u.label(
                                RichText::new(format!(
                                    "遥测超时（{age_text}）· PC 状态未知，暂不显示陈旧频率。"
                                ))
                                .color(AMBER),
                            );
                        }
                        TelemetryView::Live {
                            driver_label,
                            input_hz,
                            output_hz,
                            left_submit_hz,
                            right_submit_hz,
                            received_mask,
                            synced_mask,
                            missed_window,
                            direct_relay,
                            pc_addon_ver,
                            steamvr_ver,
                        } => {
                            u.label(RichText::new(driver_label).color(TEXT));
                            egui::Grid::new("telemetry_grid").num_columns(2).show(u, |g| {
                                g.label(RichText::new("头显输入频率").color(MUTED));
                                g.monospace(input_hz);
                                g.end_row();

                                g.label(RichText::new("PC 插值输出（插值目标 100 Hz）").color(MUTED));
                                g.monospace(output_hz);
                                g.end_row();

                                g.label(RichText::new("左手实际提交频率").color(MUTED));
                                g.monospace(left_submit_hz);
                                g.end_row();

                                g.label(RichText::new("右手实际提交频率").color(MUTED));
                                g.monospace(right_submit_hz);
                                g.end_row();

                                g.label(RichText::new("接收 / 同步掩码 · 漏拍").color(MUTED));
                                g.monospace(format!(
                                    "rx={received_mask} synced={synced_mask} missed={missed_window} direct={}",
                                    u8::from(direct_relay)
                                ));
                                g.end_row();

                                g.label(RichText::new("PC 加载项 / SteamVR").color(MUTED));
                                g.monospace(format!("v{pc_addon_ver} / {steamvr_ver}"));
                                g.end_row();
                            });
                        }
                    }
                }

                u.add_space(6.0);
                u.horizontal_wrapped(|h| {
                    if paused {
                        if action_btn(
                            h,
                            "恢复 PC 同步",
                            150.0,
                            true,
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
                        150.0,
                        false,
                        !busy && snap.relay_reachable,
                    ) {
                        self.start_relay_action(
                            RelayIpcRequest::SetPaused { paused: true },
                            "已暂停 PC 同步并清空电脑端旧手骨。",
                        );
                    }
                    if action_btn(h, "管理已配对电脑", 160.0, false, true) {
                        self.tab = Tab::PcPairing;
                    }
                });
            });
        } else {
            card(ui, |u| {
                u.horizontal(|h| {
                    h.label(
                        RichText::new(
                            "纯一体机模式就绪。如需同步手骨到 PCVR，可随时添加配对电脑。",
                        )
                        .size(14.0)
                        .color(MUTED),
                    );
                    if action_btn(h, "连接电脑（无线配对）", 190.0, false, true) {
                        self.tab = Tab::PcPairing;
                    }
                });
            });
        }
    }

    fn render_pc_pairing(&mut self, ui: &mut egui::Ui, busy: bool) {
        let Some(snap) = self.snapshot.clone() else {
            return;
        };

        card(ui, |u| {
            u.label(
                RichText::new("无线配对（无需 SSH · 独立于 Steam Link）")
                    .size(18.0)
                    .strong(),
            );
            u.label(
                RichText::new("开启限时配对窗口后，在电脑端发起连接并核对双方显示的 6 位安全码。")
                    .size(14.0)
                    .color(MUTED),
            );
            u.checkbox(&mut self.allow_replace, "允许覆盖同一台电脑的已有配对");

            let open = snap.relay.as_ref().is_some_and(|r| r.pairing_open);
            let remaining = snap.relay.as_ref().map_or(0, |r| r.remaining_secs);
            if open {
                if let Some(port) = self.pairing_port {
                    u.label(
                        RichText::new(format!("当前配对监听端口：{port}"))
                            .size(14.0)
                            .color(GREEN),
                    );
                }
            }

            u.horizontal(|h| {
                if open {
                    if action_btn(
                        h,
                        &format!("关闭配对窗口（剩余 {remaining} s）"),
                        240.0,
                        false,
                        !busy && snap.relay_reachable,
                    ) {
                        self.start_relay_action(RelayIpcRequest::ClosePairing, "配对窗口已关闭。");
                    }
                } else if action_btn(
                    h,
                    "开启无线配对窗口（120 秒）",
                    240.0,
                    true,
                    !busy && snap.relay_reachable,
                ) {
                    self.start_relay_action(
                        RelayIpcRequest::OpenPairing {
                            ttl_secs: 120,
                            allow_replace: self.allow_replace,
                        },
                        "无线配对窗口已开启。",
                    );
                }
            });

            if let Some(pending) = snap.relay.as_ref().and_then(|r| r.pending.as_ref()) {
                u.separator();
                u.label(
                    RichText::new(format!("收到电脑配对请求：{}", pending.pc_name))
                        .size(17.0)
                        .color(AMBER)
                        .strong(),
                );
                u.label(
                    RichText::new(format_sas_grouped(&pending.sas))
                        .size(36.0)
                        .monospace()
                        .strong()
                        .color(GREEN),
                );
                u.label(
                    RichText::new("请确认电脑端显示完全相同的 6 位核对码后再点击确认。")
                        .size(14.0)
                        .color(MUTED),
                );
                u.horizontal(|h| {
                    if action_btn(h, "核对一致 · 确认配对", 200.0, true, !busy) {
                        self.start_relay_action(
                            RelayIpcRequest::ConfirmPairing {
                                session_id: pending.session_id.clone(),
                                accept: true,
                            },
                            "已确认配对，等待双方完成落盘。",
                        );
                    }
                    if action_btn(h, "拒绝", 120.0, false, !busy) {
                        self.start_relay_action(
                            RelayIpcRequest::ConfirmPairing {
                                session_id: pending.session_id.clone(),
                                accept: false,
                            },
                            "已拒绝此次配对请求。",
                        );
                    }
                });
            }
        });

        card(ui, |u| {
            u.label(RichText::new("已配对电脑").size(17.0).strong());
            if snap.peers.is_empty() {
                u.label(RichText::new("当前没有已配对的电脑。").color(MUTED));
            } else {
                for peer in &snap.peers {
                    u.horizontal(|h| {
                        h.label(RichText::new(&peer.pc_name).strong());
                        h.label(
                            RichText::new(format!(
                                "({}) · {}",
                                paired_via_label(peer.paired_via),
                                &peer.peer_id[..peer.peer_id.len().min(8)]
                            ))
                            .color(MUTED),
                        );
                        let confirm_key = ConfirmAction::RevokePeer(peer.peer_id.clone());
                        let armed = self.confirm.as_ref() == Some(&confirm_key);
                        let label = if armed {
                            "确认吊销并断连"
                        } else {
                            "吊销"
                        };
                        if action_btn(h, label, 140.0, armed, !busy && snap.relay_reachable) {
                            if armed {
                                self.start_relay_action(
                                    RelayIpcRequest::RevokePeer {
                                        peer_id: peer.peer_id.clone(),
                                    },
                                    "已吊销配对并立即断开该电脑连接。",
                                );
                            } else {
                                self.confirm = Some(confirm_key);
                            }
                        }
                    });
                }
            }
        });
    }

    fn render_maintenance(&mut self, ui: &mut egui::Ui, busy: bool) {
        let Some(snap) = self.snapshot.clone() else {
            return;
        };

        card(ui, |u| {
            u.label(
                RichText::new("离线安装 / 升级（验签分层包）")
                    .size(17.0)
                    .strong(),
            );
            u.horizontal(|h| {
                h.label("安装包路径：");
                h.add(
                    egui::TextEdit::singleline(&mut self.bundle_input)
                        .hint_text("/home/steamos/Downloads/FrameFingerTuning-ARM64.tar.gz")
                        .desired_width(380.0),
                );
            });
            u.horizontal(|h| {
                h.checkbox(
                    &mut self.allow_stream_interrupt,
                    "允许中断当前 Steam Link 串流",
                );
                h.checkbox(&mut self.allow_downgrade, "允许降级到更低版本");
            });
            let can_install = !busy && !self.bundle_input.trim().is_empty();
            if action_btn(u, "验证签名并安装 / 升级", 220.0, true, can_install) {
                self.start_runner_action(RunnerAction::Install {
                    bundle: PathBuf::from(self.bundle_input.trim()),
                    allow_stream_interrupt: self.allow_stream_interrupt,
                    allow_downgrade: self.allow_downgrade,
                });
            }
        });

        card(ui, |u| {
            u.label(
                RichText::new("离线维护、双轨回退与卸载")
                    .size(17.0)
                    .strong(),
            );
            u.label(
                RichText::new(
                    "删除下载包后仍可离线启用、禁用、修复、回退上一稳定版或卸载（保留十指校准）。",
                )
                .size(14.0)
                .color(MUTED),
            );
            u.horizontal_wrapped(|h| {
                if action_btn(
                    h,
                    "修复本地安装",
                    150.0,
                    false,
                    !busy && snap.runner.installed,
                ) {
                    self.start_runner_action(RunnerAction::Repair {
                        allow_stream_interrupt: self.allow_stream_interrupt,
                    });
                }

                match rollback_availability(&snap.runner) {
                    RollbackAvailability::CanRollback { previous_short } => {
                        let armed = self.confirm == Some(ConfirmAction::Rollback);
                        let text = if armed {
                            format!("确认回退至 {previous_short}")
                        } else {
                            "回退上一稳定版".into()
                        };
                        if action_btn(h, &text, 190.0, armed, !busy) {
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
                        let _ = action_btn(h, "首装无旧代可回退", 180.0, false, false);
                    }
                    RollbackAvailability::NotInstalled => {}
                }

                if snap.runner.installed {
                    let armed = self.confirm == Some(ConfirmAction::Uninstall);
                    let text = if armed {
                        "确认卸载（保留校准）"
                    } else {
                        "卸载插件"
                    };
                    if action_btn(h, text, 180.0, armed, !busy) {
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
        });

        if !snap.runner.tasks.is_empty() {
            card(ui, |u| {
                u.label(RichText::new("最近维护任务记录").size(16.0).strong());
                for t in snap.runner.tasks.iter().take(5) {
                    let short = &t.task_id[..t.task_id.len().min(8)];
                    let err = t
                        .error_code
                        .as_deref()
                        .map_or_else(String::new, |c| format!(" · err={c}"));
                    u.monospace(format!(
                        "{short}  {:?}  phase={:?}  status={:?}{err}",
                        t.action, t.phase, t.status
                    ));
                }
            });
        }
    }
}

impl eframe::App for ManagerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        ctx.request_repaint_after(Duration::from_millis(250));
        let busy = self.action_rx.is_some();

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|h| {
                h.label(
                    RichText::new("Frame 指尖调校 · 管理中心")
                        .size(24.0)
                        .strong()
                        .color(GREEN),
                );
                h.with_layout(egui::Layout::right_to_left(egui::Align::Center), |r| {
                    if action_btn(r, "维护与回退", 120.0, self.tab == Tab::Maintenance, true) {
                        self.tab = Tab::Maintenance;
                    }
                    if action_btn(r, "电脑配对", 110.0, self.tab == Tab::PcPairing, true) {
                        self.tab = Tab::PcPairing;
                    }
                    if action_btn(r, "总览", 90.0, self.tab == Tab::Home, true) {
                        self.tab = Tab::Home;
                    }
                });
            });

            if let Some((msg, color, _)) = self
                .notice
                .as_ref()
                .filter(|(_, _, until)| Instant::now() < *until)
            {
                ui.label(RichText::new(msg).color(*color).size(15.0));
            }

            ui.separator();
            egui::ScrollArea::vertical().show(ui, |s| match self.tab {
                Tab::Home => self.render_home(s, busy),
                Tab::PcPairing => self.render_pc_pairing(s, busy),
                Tab::Maintenance => self.render_maintenance(s, busy),
            });

            ui.separator();
            ui.label(
                RichText::new(
                    "提示：关闭本管理中心仅关闭此 2D 窗口，不会停止本机手骨修正或后台 PCVR 同步。",
                )
                .size(13.0)
                .color(MUTED),
            );
        });
    }
}
