#![windows_subsystem = "windows"]
mod adb_bundle;
mod install;
use eframe::egui;
use frame_adb_bridge::{self as adb, ProcessAdbExecutor};
use frame_pairing_proto::{ClientPairingCallbacks, PairResult};
use frame_protocol::peer::{is_valid_private_ipv4, PeerConfigV2};
use framecurl_link_daemon::store::{FilePeerStore, PeerStore};
use ring::rand::SecureRandom;
use std::{
    env, fs,
    net::{SocketAddrV4, TcpStream},
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;
type Outcome = Result<&'static str, &'static str>;
enum Event {
    Code(String, Sender<bool>),
    Devices(Vec<String>),
    Done(Outcome),
}
struct Pair<'a> {
    store: &'a FilePeerStore,
    tx: &'a Sender<Event>,
}
impl ClientPairingCallbacks for Pair<'_> {
    fn confirm_sas(&self, _: &str, sas: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        self.tx.send(Event::Code(sas.to_owned(), tx)).is_ok()
            && rx.recv_timeout(Duration::from_secs(55)).unwrap_or(false)
    }
    fn persist_peer(&self, config: PeerConfigV2) -> PairResult<()> {
        self.store.save(&Zeroizing::new(config)).map_err(|_| "save")
    }
}
#[derive(Clone, Default)]
struct Form {
    addr: String,
    adb: String,
    serial: String,
    archive: String,
    name: String,
    replace: bool,
}
enum Action {
    Install,
    Uninstall,
    Unpair,
    Scan,
    Deploy,
    Usb,
    Wireless,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Confirm {
    Uninstall,
    Unpair,
}
fn run(action: Action, f: Form, tx: &Sender<Event>) -> Outcome {
    let base = PathBuf::from(env::var_os("LOCALAPPDATA").ok_or("找不到用户数据目录。")?);
    if !base.is_absolute() {
        return Err("用户目录错误。");
    }
    if matches!(action, Action::Install) {
        return install::install(base);
    }
    if matches!(action, Action::Uninstall) {
        return install::uninstall(base);
    }
    let store = FilePeerStore::new(base.join("FrameCurlLink"));
    if matches!(action, Action::Unpair) {
        store.forget().map_err(|_| "解除配对失败，请重试。")?;
        return Ok("已解除本机配对，驱动已保留。");
    }
    let adb = if matches!(action, Action::Wireless) {
        None
    } else {
        let path = adb_bundle::resolve_adb(&base, &f.adb)?;
        Some(ProcessAdbExecutor::new(path))
    };
    if let Some(exe) = &adb {
        if matches!(action, Action::Scan) {
            let inv = adb::enumerate_devices(exe).map_err(|_| "无法枚举 USB 设备。")?;
            let devices: Vec<_> = inv.eligible.into_iter().map(|d| d.serial).collect();
            let empty = devices.is_empty();
            let _ = tx.send(Event::Devices(devices));
            return Ok(if empty {
                "没有已授权设备。"
            } else {
                "请选择已授权的 USB 设备。"
            });
        }
        if f.serial.is_empty() {
            return Err("请先选择设备。");
        }
        if matches!(action, Action::Deploy) {
            let keys = frame_task_runner::RELEASE_KEYS;
            if keys.primary.is_none() && keys.secondary.is_none() {
                return Err("该构建尚未配置发布公钥，无法部署头显安装包。");
            }
            adb::deploy_bundle(
                exe,
                &f.serial,
                std::path::Path::new(f.archive.trim()),
                keys,
                Default::default(),
                &mut |_| {},
            )
            .map_err(|_| "部署未确认成功，请检查签名、USB 连接和头显任务记录。")?;
            return Ok("头显安装已提交。");
        }
    }
    let dir = base.join("FrameCurlLink");
    fs::create_dir_all(&dir).map_err(|_| "目录不可用")?;
    let _pair_guard = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("setup-pair.lock"))
        .map_err(|_| "配对目录不可用。")?;
    _pair_guard
        .try_lock()
        .map_err(|_| "另一个安装器正在配对。")?;
    let existing = store
        .load()
        .map_err(|_| "无法读取现有配对，已保留原文件。")?;
    if existing.is_some() && !f.replace {
        return Err("已有配对，替换前请勾选确认。");
    }
    let mut id = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| "随机源不可用。")?;
    let id = format!("{:032x}", u128::from_be_bytes(id));
    let name = f.name.trim();
    if !(1..=64).contains(&name.len()) || name.chars().any(char::is_control) {
        return Err("请输入有效的电脑名称。");
    }
    if let Some(exe) = adb {
        let peer = adb::direct_pair_usb(&exe, &f.serial, name, Some(&id))
            .map_err(|_| "USB 直配失败，请核对设备授权和中继版本。")?;
        store
            .save(&peer)
            .map_err(|_| "本地保存失败，请在头显撤销本次配对。")?;
    } else {
        let addr = f
            .addr
            .trim()
            .parse::<SocketAddrV4>()
            .map_err(|_| "请填写头显私网 IPv4 和配对端口。")?;
        if !is_valid_private_ipv4(*addr.ip()) || addr.port() < 1024 {
            return Err("请使用私网地址和头显显示的临时端口。");
        }
        let stream = TcpStream::connect_timeout(&addr.into(), Duration::from_secs(5))
            .map_err(|_| "无法连接，请检查头显配对窗口。")?;
        frame_pairing_proto::pair(stream, &id, name, &Pair { store: &store, tx })
            .map_err(|_| "无线配对未获双方确认，请核对两端记录后重试。")?;
    }
    Ok("配对已保存。启动 Steam Link 后检查头显同步状态。")
}
#[derive(Default)]
struct App {
    form: Form,
    devices: Vec<String>,
    rx: Option<Receiver<Event>>,
    code: Option<(String, Sender<bool>)>,
    confirm: Option<Confirm>,
    notice: String,
}
impl App {
    fn start(&mut self, a: Action) {
        if self.rx.is_some() {
            return;
        }
        let f = self.form.clone();
        self.form.replace = false;
        self.confirm = None;
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.notice = "处理中…".into();
        thread::spawn(move || {
            let result = run(a, f, &tx);
            let _ = tx.send(Event::Done(result));
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.rx {
            ctx.request_repaint_after(Duration::from_millis(100));
            match rx.try_recv() {
                Ok(Event::Devices(list)) => {
                    self.devices = list;
                    self.form.serial.clear();
                }
                Ok(Event::Code(s, t)) => self.code = Some((s, t)),
                Ok(Event::Done(r)) => {
                    self.notice = r.unwrap_or_else(|e| e).into();
                    self.rx = None;
                    self.code = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.notice = "操作中断。".into();
                    self.rx = None;
                    self.code = None;
                }
                _ => (),
            }
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.spacing_mut().item_spacing = egui::vec2(10., 10.);
            ui.spacing_mut().text_edit_width = 375.;
            ui.heading("Frame 指尖调校  /  PC 设置");
            ui.label("安装或更新前请退出 SteamVR。原有校准与配对将保留。");
            ui.separator();
            ui.colored_label(egui::Color32::LIGHT_BLUE, &self.notice);
            if let Some((code, tx)) = &self.code {
                ui.heading(format!("核对头显安全码   {code}"));
                ui.label("仅在两端显示相同数字时确认。");
                if ui.button("一致，继续配对").clicked() {
                    let _ = tx.send(true);
                    self.code = None;
                } else if ui.button("拒绝").clicked() {
                    let _ = tx.send(false);
                    self.code = None;
                }
                return;
            }
            ui.add_enabled_ui(self.rx.is_none(), |ui| {
                ui.horizontal(|ui| {
                    if ui.button("安装或更新 PC 驱动与边车").clicked() {
                        self.start(Action::Install)
                    }
                    let unpair_armed = self.confirm == Some(Confirm::Unpair);
                    let unpair_label = if unpair_armed {
                        "确认解除本机配对"
                    } else {
                        "解除本机配对"
                    };
                    if ui.button(unpair_label).clicked() {
                        if unpair_armed {
                            self.start(Action::Unpair);
                        } else {
                            self.confirm = Some(Confirm::Unpair);
                            self.notice = "再次点击以清除本机配对（不影响头显校准）。".into();
                        }
                    }
                    let uninstall_armed = self.confirm == Some(Confirm::Uninstall);
                    let uninstall_label = if uninstall_armed {
                        "确认卸载驱动（保留配对）"
                    } else {
                        "卸载 PC 驱动"
                    };
                    if ui.button(uninstall_label).clicked() {
                        if uninstall_armed {
                            self.start(Action::Uninstall);
                        } else {
                            self.confirm = Some(Confirm::Uninstall);
                            self.notice = "请先退出 SteamVR，再次点击以卸载 PC 驱动。".into();
                        }
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("电脑名称");
                    ui.text_edit_singleline(&mut self.form.name);
                });
                ui.checkbox(&mut self.form.replace, "允许本次配对替换 PC 上的已有记录");
                ui.heading("无线配对");
                ui.label("先在头显管理中心开启配对窗口。无需启动 Steam Link。");
                ui.horizontal(|ui| {
                    ui.label("IPv4:端口");
                    ui.text_edit_singleline(&mut self.form.addr);
                });
                if ui.button("连接并核对安全码").clicked() {
                    self.start(Action::Wireless)
                }
                ui.separator();
                ui.heading("USB 直配与部署");
                if adb_bundle::has_embedded_adb() {
                    ui.label("ADB：已内置 Google 官方版本（插上 USB 线即可直接刷新使用，无需额外下载）。");
                }
                ui.horizontal(|ui| {
                    ui.label(if adb_bundle::has_embedded_adb() {
                        "自定义 adb（可选）"
                    } else {
                        "adb.exe"
                    });
                    if ui.text_edit_singleline(&mut self.form.adb).changed() {
                        self.form.serial.clear();
                        self.devices.clear();
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("刷新设备").clicked() {
                        self.start(Action::Scan)
                    }
                    egui::ComboBox::from_id_salt("usb")
                        .selected_text(if self.form.serial.is_empty() {
                            "选择 USB 设备"
                        } else {
                            &self.form.serial
                        })
                        .show_ui(ui, |ui| {
                            for s in &self.devices {
                                ui.selectable_value(&mut self.form.serial, s.clone(), s);
                            }
                        });
                    if ui.button("USB 直配").clicked() {
                        self.start(Action::Usb)
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("头显包");
                    ui.text_edit_singleline(&mut self.form.archive);
                });
                if ui.button("验签并部署到选中头显").clicked() {
                    self.start(Action::Deploy)
                }
            });
        });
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
            .with_inner_size([600., 640.])
            .with_min_inner_size([560., 600.]),
        ..Default::default()
    };
    eframe::run_native(
        "Frame 指尖调校 · PC 设置",
        options,
        Box::new(|cc| {
            let mut fonts = egui::FontDefinitions::default();
            if let Some(root) = env::var_os("SystemRoot") {
                if let Ok(data) = fs::read(PathBuf::from(root).join("Fonts/msyh.ttc")) {
                    fonts
                        .font_data
                        .insert("cjk".into(), egui::FontData::from_owned(data).into());
                    fonts
                        .families
                        .entry(egui::FontFamily::Proportional)
                        .or_default()
                        .insert(0, "cjk".into());
                }
            }
            cc.egui_ctx.set_fonts(fonts);
            let mut app = App::default();
            app.form.name = env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
            if let Ok(exe) = env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let bundle = dir.join("FrameFingerTuning-ARM64.tar.gz");
                    if bundle.is_file() {
                        app.form.archive = bundle.to_string_lossy().into_owned();
                    }
                }
            }
            Ok(Box::new(app))
        }),
    )
}
