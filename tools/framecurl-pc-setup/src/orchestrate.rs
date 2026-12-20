//! One preflight and recovery path for both physical USB and Devkit.
use super::*;
use frame_protocol::peer::valid_peer_id;
use sha2::{Digest, Sha256};
use std::io::Write;

pub(super) fn lock(dir: &Path) -> Result<fs::File, String> {
    fs::create_dir_all(dir).map_err(|_| "配对目录不可用。")?;
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("setup-pair.lock"))
        .map_err(|_| "配对目录不可用。")?;
    file.try_lock().map_err(|_| "另一个安装器正在操作配对。")?;
    Ok(file)
}

// Only a random operation nonce and a context digest survive a lost reply.
// Neither a credential nor the user's name or IP is stored in a ticket.
struct Ticket {
    path: PathBuf,
    binding: String,
}
impl Ticket {
    fn new(
        dir: &Path,
        machine: &str,
        bundle: &str,
        name: &str,
        wireless: bool,
        old: Option<&str>,
    ) -> Self {
        let context = serde_json::json!([machine, bundle, name, wireless, old]);
        let binding = format!("{:x}", Sha256::digest(context.to_string()));
        Self {
            path: dir.join(format!("retry-{binding}.json")),
            binding,
        }
    }
    fn read(&self) -> Option<String> {
        let meta = fs::symlink_metadata(&self.path).ok()?;
        if !meta.is_file() || meta.len() > 256 {
            return None;
        }
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&self.path).ok()?).ok()?;
        let id = value["peer_id"].as_str()?;
        (value["context"] == self.binding && valid_peer_id(id)).then(|| id.to_owned())
    }
    fn save(&self, id: &str) -> std::io::Result<()> {
        let tmp = self.path.with_extension(format!("{id}.tmp"));
        let mut out = fs::File::create_new(&tmp)?;
        let result = (|| {
            write!(
                out,
                "{}",
                serde_json::json!({"context":self.binding,"peer_id":id})
            )?;
            out.sync_all()?;
            drop(out);
            fs::rename(&tmp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

#[derive(Debug, PartialEq)]
enum Plan {
    DeployOnly,
    Keep,
    Pair,
    Resume(String),
}
fn plan(
    f: &Form,
    old: Option<&str>,
    target: &adb::Target,
    bundle: &str,
    ticket: &Ticket,
    retry: bool,
) -> Result<Plan, String> {
    if f.deploy_only {
        return if retry || f.replace_pair {
            Err("请先取消「仅更新部署」。".into())
        } else {
            Ok(Plan::DeployOnly)
        };
    }
    if old.is_some() && !f.replace_pair {
        if !target.owns_peer {
            return Err("现有配对与目标头显不匹配。请明确选择「仅更新部署」或「覆盖配对」。".into());
        }
        if retry {
            return Err("该头显已配对，无需重试。".into());
        }
        return Ok(Plan::Keep);
    }
    if target.installed.as_deref() == Some(bundle) {
        if let Some(id) = ticket.read().filter(|id| Some(id.as_str()) != old) {
            return Ok(Plan::Resume(id));
        }
    }
    if retry {
        return Err(
            "找不到匹配的已提交部署，请核对设备、连接方式、安装包、电脑名称及覆盖选项。".into(),
        );
    }
    Ok(Plan::Pair)
}

fn needs_steamvr_restart(target: &adb::Target, driver_release_id: &str) -> bool {
    !(target.driver_present
        && target.driver_registered
        && target.driver_release_id.as_deref() == Some(driver_release_id))
}

fn map_deploy_error(err: &adb::AdbError) -> &'static str {
    match err {
        adb::AdbError::TaskRunnerRejected(code) if code == "stream" => {
            "头显当前正在 Steam Link 串流中，已暂停更新以避免打断串流。请先退出串流后再重试。"
        }
        adb::AdbError::TaskRunnerRejected(code) if code == "busy" => {
            "头显端正在执行另一项安装或维护任务，请稍后重试。"
        }
        adb::AdbError::TaskRunnerRejected(code) if code == "downgrade" => {
            "目标安装包版本低于头显当前版本，已阻止降级。"
        }
        _ => "PC 已安装，头显部署未确认，请检查连接及头显任务记录。",
    }
}

fn persist(save: impl FnOnce() -> bool, revoke: impl FnOnce() -> bool) -> Outcome {
    if save() {
        return Ok("双端已部署并完成配对。启动 SteamVR / Steam Link 即可使用。".into());
    }
    if revoke() {
        Err("PC 保存配对失败，已撤销头显本次配对。可单独重试配对。".into())
    } else {
        Err("PC 保存配对失败，头显配对撤销未确认。请重试配对或在头显核实并撤销。".into())
    }
}

pub(super) fn run(f: &Form, tx: &Sender<Event>, retry: bool) -> Outcome {
    let base = local_app_data()?;
    let dir = base.join("FrameCurlLink");
    let name = f.pc_name.trim();
    if !(1..=64).contains(&name.len()) || name.chars().any(char::is_control) {
        return Err("电脑名称须为 1–64 字节且不含控制字符。".into());
    }
    let keys = frame_task_runner::RELEASE_KEYS;
    if keys.primary.is_none() && keys.secondary.is_none() {
        return Err("此构建未配置发布公钥，无法验证头显安装包。".into());
    }
    let step = |i, state, msg: &str| {
        let _ = tx.send(Event::Step(i, state, msg.into()));
    };
    step(0, StepState::Running, "正在核验本机配对、签名包与目标设备…");
    let bundle = adb::VerifiedBundle::open(Path::new(f.archive.trim()), keys)
        .map_err(|_| "头显签名包缺失或验签失败，请核对安装包路径及版本。")?;
    let _guard = lock(&dir)?;
    let store = FilePeerStore::new(&dir);
    let existing = store
        .load()
        .map_err(|_| "无法读取现有配对，已保留原文件。")?;
    let old = existing.as_ref().map(|p| p.id.as_str());
    let perform = |exec: &dyn adb::Remote| -> Outcome {
        let target = adb::inspect(exec, existing.as_deref()).map_err(|e| match e {
            adb::AdbError::InvalidInput("host_key_changed") => {
                "SSH 主机指纹无法核实，请通过 USB 确认设备。"
            }
            _ => "无法确认 Steam Frame 身份及用户服务，已停止部署。",
        })?;
        let ticket = Ticket::new(&dir, &target.machine, bundle.id(), name, f.wireless, old);
        let action = plan(f, old, &target, bundle.id(), &ticket, retry)?;
        let mut deferred_restart = false;
        let id = if let Plan::Resume(id) = action {
            step(0, StepState::Done, "跳过 PC 安装。");
            step(1, StepState::Done, "已核实之前提交的安装，跳过头显部署。");
            id
        } else {
            if target.streaming {
                return Err(
                    "头显当前正在 Steam Link 串流中，已暂停更新以避免打断串流。请先退出串流后再重试。"
                        .into(),
                );
            }
            let no_restart = if needs_steamvr_restart(&target, bundle.driver_release_id()) {
                step(1, StepState::Running, "等待确认是否重启头显 SteamVR…");
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                let _ = tx.send(Event::AskRestart(reply_tx));
                let restart_now = reply_rx.recv().unwrap_or(false);
                deferred_restart = !restart_now;
                !restart_now
            } else {
                true
            };
            step(0, StepState::Running, "正在安装或更新 PC 驱动与边车…");
            let msg =
                install::install(base.clone()).inspect_err(|e| step(0, StepState::Failed, e))?;
            step(0, StepState::Done, msg);
            step(
                1,
                StepState::Running,
                if no_restart {
                    "正在部署已验签的头显安装包（免重启 SteamVR）…"
                } else {
                    "正在部署已验签的头显安装包并重启头显 SteamVR…"
                },
            );
            bundle
                .deploy(
                    exec,
                    adb::DeployOptions {
                        no_restart,
                        ..Default::default()
                    },
                    &mut |_| {},
                )
                .map_err(|e| {
                    let msg = map_deploy_error(&e);
                    step(1, StepState::Failed, msg);
                    msg
                })?;
            step(
                1,
                StepState::Done,
                if deferred_restart {
                    "头显端已写入（未重启 SteamVR，下次重启生效）。"
                } else {
                    "头显端部署已提交。"
                },
            );
            let deferred_suffix = if deferred_restart {
                "（已跳过重启头显 SteamVR，新驱动将在下次重启 SteamVR 或头显后生效。）"
            } else {
                ""
            };
            match action {
                Plan::DeployOnly => {
                    return Ok(format!("双端已更新，未更改配对。{deferred_suffix}"));
                }
                Plan::Keep => {
                    if !adb::inspect(exec, existing.as_deref())
                        .is_ok_and(|t| t.machine == target.machine && t.owns_peer)
                    {
                        return Err("双端已更新，但无法再确认原配对，请检查头显。".into());
                    }
                    step(2, StepState::Done, "保留原配对。");
                    return Ok(format!("双端已更新，已核实并保留原配对。{deferred_suffix}"));
                }
                _ => {}
            }
            let mut random = [0; 16];
            ring::rand::SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| "随机源不可用。")?;
            let id = format!("{:032x}", u128::from_be_bytes(random));
            if Some(id.as_str()) == old {
                return Err("配对标识冲突。".into());
            }
            ticket
                .save(&id)
                .map_err(|_| "已安装，无法写入重试记录，尚未配对。")?;
            id
        };
        step(2, StepState::Running, "正在配对头显…");
        let result = adb::pair_local(exec, &id, name)
            .map_err(|_| {
                "双端已部署，配对结果未确认。请保持设备和连接方式不变，点击「重试配对」。"
                    .to_owned()
            })
            .and_then(|peer| {
                persist(
                    || store.save(&peer).is_ok(),
                    || adb::revoke_local(exec, &id).is_ok(),
                )
            })
            .map(|msg| {
                if deferred_restart {
                    format!("{msg}（已跳过重启头显 SteamVR，新驱动将在下次重启 SteamVR 或头显后生效。）")
                } else {
                    msg
                }
            });
        if result.is_ok() {
            let _ = fs::remove_file(ticket.path);
            step(2, StepState::Done, "已完成配对。")
        } else {
            step(2, StepState::Failed, "未完成配对。")
        }
        result
    };
    if f.wireless {
        let ip = frame_devkit_bridge::address(&f.manual_ip).map_err(|e| e.message())?;
        step(0, StepState::Running, "正在检查开发主机服务并准备临时授权…");
        frame_devkit_bridge::with_session(
            ip,
            &dir,
            name,
            |tag| {
                step(
                    0,
                    StepState::Running,
                    &format!("请在头显核对并允许开发主机 {tag}（30 秒内）。"),
                )
            },
            perform,
        )
    } else {
        let exe = ProcessAdbExecutor::new(adb_bundle::resolve_adb(&base, &f.adb_override)?);
        let usb =
            adb::Usb::bind(&exe, &f.selected_key).map_err(|_| "请重新选择已授权的 USB 头显。")?;
        perform(&usb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target() -> adb::Target {
        adb::Target {
            machine: "frame".into(),
            installed: Some("bundle".into()),
            owns_peer: false,
            driver_release_id: Some("a".repeat(64)),
            driver_present: true,
            driver_registered: true,
            streaming: false,
        }
    }
    #[test]
    fn steamvr_restart_decision_and_error_mapping() {
        let rid = "a".repeat(64);
        let mut t = target();
        assert!(!needs_steamvr_restart(&t, &rid));
        assert!(needs_steamvr_restart(&t, &"b".repeat(64)));
        t.driver_registered = false;
        assert!(needs_steamvr_restart(&t, &rid));
        t.driver_registered = true;
        t.driver_present = false;
        assert!(needs_steamvr_restart(&t, &rid));

        assert!(map_deploy_error(&adb::AdbError::TaskRunnerRejected("stream".into()))
            .contains("串流"));
        assert!(map_deploy_error(&adb::AdbError::TaskRunnerRejected("busy".into()))
            .contains("另一项"));
        assert!(map_deploy_error(&adb::AdbError::TaskRunnerRejected("downgrade".into()))
            .contains("降级"));
    }
    #[test]
    fn other_device_requires_explicit_choice_before_install() {
        let mut f = Form::default();
        let t = Ticket::new(
            Path::new("."),
            "frame",
            "bundle",
            "name",
            false,
            Some("old"),
        );
        let choose = |f: &Form| plan(f, Some("old"), &target(), "bundle", &t, false);
        assert!(choose(&f).is_err());
        f.deploy_only = true;
        assert_eq!(choose(&f), Ok(Plan::DeployOnly));
        f.deploy_only = false;
        f.replace_pair = true;
        assert_eq!(choose(&f), Ok(Plan::Pair));
        let mut own = target();
        own.owns_peer = true;
        assert_eq!(
            plan(&Form::default(), Some("old"), &own, "bundle", &t, false),
            Ok(Plan::Keep)
        );
    }
    #[test]
    fn lost_reply_resumes_same_id_without_reinstall() {
        let dir = env::temp_dir().join(format!("retry-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let f = Form::default();
        let ticket = Ticket::new(&dir, "frame", "bundle", "name", false, None);
        let id = "a".repeat(32);
        assert!(plan(&f, None, &target(), "bundle", &ticket, true).is_err());
        ticket.save(&id).unwrap();
        for retry in [false, true, true] {
            assert_eq!(
                plan(&f, None, &target(), "bundle", &ticket, retry),
                Ok(Plan::Resume(id.clone()))
            )
        }
        assert!(plan(&f, None, &target(), "changed", &ticket, true).is_err());
        for other in [
            Ticket::new(&dir, "other", "bundle", "name", false, None),
            Ticket::new(&dir, "frame", "bundle", "name", true, None),
        ] {
            assert!(plan(&f, None, &target(), "bundle", &other, true).is_err());
        }
        fs::remove_file(ticket.path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn dpapi_failure_compensates_only_on_failure() {
        assert!(persist(|| true, || panic!()).is_ok());
        let mut count = 0;
        assert!(persist(
            || false,
            || {
                count += 1;
                true
            }
        )
        .unwrap_err()
        .contains("已撤销"));
        assert_eq!(count, 1);
        assert!(persist(|| false, || false)
            .unwrap_err()
            .contains("撤销未确认"));
    }
}
