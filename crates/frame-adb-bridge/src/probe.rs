use crate::devices::valid_usb_serial;
use crate::error::{AdbError, Result};
use crate::exec::AdbExecutor;
use std::collections::BTreeMap;

/// Constant read-only probe script to distinguish native Steam Frame Linux ARM64
/// hosts from the Lepton Android container or arbitrary Linux devices.
pub(crate) const PROBE_SCRIPT: &str = concat!(
    "printf 'os=%s\\n' \"$(uname -s 2>/dev/null || true)\";",
    "printf 'arch=%s\\n' \"$(uname -m 2>/dev/null || true)\";",
    "printf 'uid=%s\\n' \"$(id -u 2>/dev/null || true)\";",
    "printf 'android_prop=%s\\n' \"$([ -e /system/build.prop ] && echo 1 || echo 0)\";",
    "printf 'getprop=%s\\n' \"$(command -v getprop >/dev/null 2>&1 && getprop ro.build.version.release 2>/dev/null || true)\";",
    "printf 'lepton=%s\\n' \"$([ -e /etc/lepton-release ] || [ -e /system/bin/app_process ] && echo 1 || echo 0)\";",
    "printf 'vrpathreg=%s\\n' \"$([ -x /opt/steamvr/bin/linuxarm64/vrpathreg ] && echo 1 || echo 0)\";",
    "printf 'home=%s\\n' \"${HOME:-}\";",
    "printf 'user_bus=%s\\n' \"$([ -S \"/run/user/$(id -u 2>/dev/null)/bus\" ] && echo 1 || echo 0)\";",
    "printf 'runner_installed=%s\\n' \"$([ -x \"${HOME:-}/.local/share/frame-finger-release/manager/current/frame-task-runner\" ] && [ ! -L \"${HOME:-}/.local/share/frame-finger-release/manager/current/frame-task-runner\" ] && echo 1 || echo 0)\""
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHostInfo {
    pub uid: u32,
    pub home: String,
    pub user_bus_ready: bool,
    pub runner_installed: bool,
}

pub fn parse_probe_output(stdout: &str) -> Result<NativeHostInfo> {
    let mut kv = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once('=') {
            if kv.insert(k.trim(), v.trim()).is_some() {
                return Err(AdbError::InvalidInput("duplicate_probe_field"));
            }
        }
    }
    let get = |k: &str| kv.get(k).copied().unwrap_or("");

    if get("android_prop") != "0"
        || !kv.contains_key("getprop")
        || !get("getprop").is_empty()
        || get("lepton") != "0"
    {
        return Err(AdbError::NotNativeFrameHost {
            reason: "android_or_lepton_container",
        });
    }
    if get("os") != "Linux" {
        return Err(AdbError::NotNativeFrameHost {
            reason: "not_linux",
        });
    }
    if get("arch") != "aarch64" {
        return Err(AdbError::NotNativeFrameHost {
            reason: "not_aarch64",
        });
    }
    let uid: u32 = get("uid")
        .parse()
        .map_err(|_| AdbError::NotNativeFrameHost {
            reason: "invalid_uid",
        })?;
    if uid == 0 {
        return Err(AdbError::NotNativeFrameHost {
            reason: "root_not_allowed",
        });
    }
    if get("vrpathreg") != "1" {
        return Err(AdbError::NotNativeFrameHost {
            reason: "missing_steamvr_vrpathreg",
        });
    }
    let home = get("home");
    if home.is_empty()
        || !home.starts_with('/')
        || home.contains("..")
        || home.bytes().any(|b| b.is_ascii_control())
    {
        return Err(AdbError::NotNativeFrameHost {
            reason: "invalid_home",
        });
    }

    if !matches!(get("runner_installed"), "0" | "1") || !matches!(get("user_bus"), "0" | "1") {
        return Err(AdbError::NotNativeFrameHost {
            reason: "incomplete_probe",
        });
    }
    Ok(NativeHostInfo {
        uid,
        home: home.to_owned(),
        user_bus_ready: get("user_bus") == "1",
        runner_installed: get("runner_installed") == "1",
    })
}

/// Probe a user-selected physical USB ADB serial and verify it is a native
/// non-root Steam Frame Linux ARM64 host (not the Lepton Android container).
pub fn probe_native_frame_host(exec: &dyn AdbExecutor, serial: &str) -> Result<NativeHostInfo> {
    if !valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }
    let id = usb_transport(exec, serial)?;
    probe_bound(exec, &id)
}
pub(crate) fn usb_transport(exec: &dyn AdbExecutor, serial: &str) -> Result<String> {
    if !valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }
    let devices = crate::enumerate_devices(exec)?;
    let mut matches = devices.eligible.iter().filter(|d| d.serial == serial);
    let selected = matches.next().ok_or(AdbError::InvalidSerial)?;
    if matches.next().is_some() || devices.rejected.iter().any(|r| r.serial == serial) {
        return Err(AdbError::InvalidSerial);
    }
    let id = selected
        .transport_id
        .as_ref()
        .filter(|s| {
            s.parse::<u64>()
                .is_ok_and(|v| v > 0 && v.to_string() == **s)
        })
        .ok_or(AdbError::InvalidSerial)?;
    if selected.usb_port.as_deref().is_none_or(str::is_empty) {
        // Some Windows adb backends omit usb: in devices -l. -d selects USB only
        // and fails if there is no unambiguous physical target.
        let usb = exec.run_capture(&["-d", "get-serialno"], None, 256)?;
        if usb.exit_code != Some(0)
            || std::str::from_utf8(&usb.stdout).ok().map(str::trim) != Some(serial)
        {
            return Err(AdbError::InvalidSerial);
        }
    }
    let features = exec.run_capture(&["-t", id, "features"], None, 8192)?;
    if features.exit_code != Some(0)
        || !std::str::from_utf8(&features.stdout)
            .unwrap_or_default()
            .trim()
            .split([',', '\n'])
            .any(|s| s.trim() == "shell_v2")
    {
        return Err(AdbError::InvalidInput("shell_v2"));
    }
    Ok(id.clone())
}
pub(crate) fn probe_bound(exec: &dyn AdbExecutor, id: &str) -> Result<NativeHostInfo> {
    let out = exec.run_capture(&["-t", id, "shell", "-T", PROBE_SCRIPT], None, 8192)?;
    if out.exit_code != Some(0) {
        return Err(AdbError::CommandFailed {
            step: "probe_host",
            code: out.exit_code,
        });
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| AdbError::NotNativeFrameHost {
        reason: "non_utf8_probe",
    })?;
    parse_probe_output(text)
}
