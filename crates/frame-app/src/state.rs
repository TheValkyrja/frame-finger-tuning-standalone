//! Pure state model for the Steam Frame standalone 2D management center.
//! Keeps all 5-state local health, honest telemetry, and rollback rules testable without a GPU.
use frame_protocol::{
    ipc::RelayStatusSnapshot,
    peer::{HeadsetPeerEntry, PairedVia},
    stream::{unpack_version, DriverState, Fct1Telemetry},
    task::{GenerationState, TaskRecord},
};
use serde::Deserialize;

/// Five honest local-first headset states (v2.0 spec).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalHealth {
    /// Driver missing, unregistered, or SteamVR not running.
    NotLoaded,
    /// Driver registered & SteamVR active, waiting for calibration panel / activation.
    AttachedIdle,
    /// Reference poses unavailable; driver passes native skeleton while retrying in background.
    RefsPending,
    /// Capacitive / hybrid local hand correction actively running.
    Active,
    /// Explicitly disabled or mode=0, safely passing native skeleton.
    NativeFallback,
}

impl LocalHealth {
    pub fn title(self) -> &'static str {
        match self {
            Self::NotLoaded => "未加载",
            Self::AttachedIdle => "已挂接待激活",
            Self::RefsPending => "参考姿态准备中",
            Self::Active => "本地修正生效",
            Self::NativeFallback => "已回到原生",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::NotLoaded => "驱动尚未加载或头显 SteamVR 未运行。",
            Self::AttachedIdle => "驱动已就绪。打开「VR 校准面板」并开启补偿即可生效。",
            Self::RefsPending => "暂用原生手骨，后台正在自动获取参考姿态，就绪后自动切换。",
            Self::Active => "本机指尖修正运行中。关闭此管理中心窗口不会中断追踪。",
            Self::NativeFallback => "当前使用原生手骨，你的十指校准与配对信息均已保留。",
        }
    }
}

/// Read-only parsed snapshot of `~/.local/share/frame-finger-release/state/settings-ui/curl-status.txt`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CurlRuntimeStatus {
    pub fresh: bool,
    pub linked: bool,
    pub live: bool,
    pub refs_ready: bool,
    pub mode: u8,
    pub hands: u8,
    pub smoothing: Option<u8>,
    pub native4: bool,
}

impl CurlRuntimeStatus {
    pub fn parse(text: &str, fresh: bool) -> Self {
        let mut out = Self {
            fresh,
            ..Self::default()
        };
        for token in text.split_whitespace() {
            let Some((k, v)) = token.split_once('=') else {
                continue;
            };
            match k {
                "linked" => out.linked = v == "true",
                "live" => out.live = v == "true",
                "refs_ready" => out.refs_ready = v == "true",
                "mode" => out.mode = v.parse().unwrap_or(0),
                "hands" => out.hands = v.parse().unwrap_or(0),
                "smoothing" => out.smoothing = v.parse().ok().filter(|&x| x <= 100),
                "native4" => out.native4 = v == "true",
                _ => {}
            }
        }
        out
    }
}

/// JSON output returned by `frame-task-runner status`.
#[derive(Default, Clone, Deserialize)]
pub struct RunnerStatus {
    pub release_ver: Option<String>,
    pub release_seq: Option<u64>,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub generation: Option<GenerationState>,
    #[serde(default)]
    pub can_rollback: bool,
    #[serde(default)]
    pub active: Option<TaskRecord>,
    #[serde(default)]
    pub tasks: Vec<TaskRecord>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub mode: Option<u8>,
    #[serde(default)]
    pub refs_pending: bool,
    #[serde(default)]
    pub driver_present: bool,
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub steamvr_active: bool,
    #[serde(default)]
    pub panel_running: bool,
    #[serde(default)]
    pub streaming: bool,
}

pub fn derive_local_health(runner: &RunnerStatus, curl: Option<&CurlRuntimeStatus>) -> LocalHealth {
    if !runner.installed || !runner.registered || !runner.driver_present || !runner.steamvr_active {
        return LocalHealth::NotLoaded;
    }
    if runner.disabled {
        return LocalHealth::NativeFallback;
    }
    if curl
        .filter(|c| c.fresh && c.linked)
        .map_or(runner.refs_pending, |c| !c.refs_ready)
    {
        return LocalHealth::RefsPending;
    }
    if let Some(c) = curl {
        if c.fresh && c.linked {
            if c.live && c.mode != 0 && c.refs_ready {
                return LocalHealth::Active;
            }
            if c.mode == 0 {
                return LocalHealth::NativeFallback;
            }
        }
    }
    if runner.mode == Some(0) {
        return LocalHealth::NativeFallback;
    }
    LocalHealth::AttachedIdle
}

/// Local-first rule: do NOT show a permanent "PC disconnected" card when no PC is paired.
pub fn should_show_pc_card(
    peers: &[HeadsetPeerEntry],
    relay: Option<&RelayStatusSnapshot>,
) -> bool {
    !peers.is_empty() || relay.is_some_and(|r| r.streaming || r.pairing_open || r.pending.is_some())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackAvailability {
    NotInstalled,
    FirstInstallOnly,
    CanRollback { previous_short: String },
}

pub fn rollback_availability(runner: &RunnerStatus) -> RollbackAvailability {
    if !runner.installed {
        return RollbackAvailability::NotInstalled;
    }
    if let Some(prev) = runner
        .generation
        .as_ref()
        .and_then(|g| g.previous.as_deref())
    {
        if runner.can_rollback && prev.len() >= 12 {
            return RollbackAvailability::CanRollback {
                previous_short: prev[..12].to_owned(),
            };
        }
    }
    RollbackAvailability::FirstInstallOnly
}

pub fn format_sas_grouped(sas: &str) -> String {
    if sas.len() == 6 && sas.bytes().all(|b| b.is_ascii_digit()) {
        format!("{} {}", &sas[..3], &sas[3..])
    } else {
        sas.to_owned()
    }
}

pub fn format_hz_x10(hz_x10: u16) -> String {
    format!("{:.1} Hz", f32::from(hz_x10) / 10.0)
}

pub fn format_packed_version(ver: u32) -> String {
    let (maj, min, pat) = unpack_version(ver);
    format!("{maj}.{min}.{pat}")
}

pub fn paired_via_label(via: PairedVia) -> &'static str {
    match via {
        PairedVia::WirelessSas => "无线核对码",
        PairedVia::UsbAdb => "USB 直配",
        PairedVia::LegacySsh => "旧版迁移",
    }
}

pub fn driver_state_label(state: DriverState) -> &'static str {
    match state {
        DriverState::Unknown => "状态未知",
        DriverState::Ready => "PC 驱动就绪",
        DriverState::WaitingDriver => "等待 PC 驱动",
        DriverState::UnsupportedApi => "PC 驱动接口不可用（原生透传）",
        DriverState::UnsupportedLayout => "PC 驱动结构不匹配（原生透传）",
        DriverState::Paused => "已暂停 PC 同步",
        DriverState::RestoreFailed => "PC 驱动卸载还原异常（需重启 SteamVR）",
    }
}

/// Honest telemetry view separating freshness, input rate, interpolator output target,
/// and per-hand actual SteamVR driver submission rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryView {
    NoStream,
    Stale {
        age_ms: Option<u64>,
    },
    Live {
        driver_label: &'static str,
        input_hz: String,
        output_hz: String,
        left_submit_hz: String,
        right_submit_hz: String,
        received_mask: u8,
        synced_mask: u8,
        missed_window: u32,
        direct_relay: bool,
        pc_addon_ver: String,
        steamvr_ver: String,
    },
}

pub fn build_telemetry_view(snapshot: &RelayStatusSnapshot) -> TelemetryView {
    if !snapshot.streaming {
        return TelemetryView::NoStream;
    }
    if snapshot.telemetry_stale {
        return TelemetryView::Stale {
            age_ms: snapshot.telemetry_age_ms,
        };
    }
    let Some(t): Option<&Fct1Telemetry> = snapshot.telemetry.as_ref() else {
        return TelemetryView::Stale {
            age_ms: snapshot.telemetry_age_ms,
        };
    };
    TelemetryView::Live {
        driver_label: driver_state_label(t.driver_state),
        input_hz: format_hz_x10(t.input_hz_x10),
        output_hz: format_hz_x10(t.output_hz_x10),
        left_submit_hz: format_hz_x10(t.left_submit_hz_x10),
        right_submit_hz: format_hz_x10(t.right_submit_hz_x10),
        received_mask: t.received_mask,
        synced_mask: t.synced_mask,
        missed_window: t.missed_window,
        direct_relay: t.direct_relay,
        pc_addon_ver: format_packed_version(t.pc_addon_ver),
        steamvr_ver: if t.steamvr_ver.is_empty() {
            "未知".into()
        } else {
            t.steamvr_ver.clone()
        },
    }
}
pub fn aged_view(snapshot: &RelayStatusSnapshot, elapsed: std::time::Duration) -> TelemetryView {
    let age_ms = snapshot
        .telemetry_age_ms
        .map(|age| age.saturating_add(elapsed.as_millis() as u64));
    if snapshot.streaming
        && age_ms.is_none_or(|age| age > frame_protocol::stream::TELEMETRY_STALE_MS)
    {
        return TelemetryView::Stale { age_ms };
    }
    build_telemetry_view(snapshot)
}
