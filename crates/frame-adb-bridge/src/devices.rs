use crate::error::{AdbError, Result};
use crate::exec::AdbExecutor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbAdbCandidate {
    pub serial: String,
    pub usb_port: Option<String>,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    Unauthorized,
    Offline,
    NetworkAdbRejected,
    UnsupportedState,
    InvalidSerial,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedDevice {
    pub serial: String,
    pub state: String,
    pub reason: RejectReason,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DeviceInventory {
    pub eligible: Vec<UsbAdbCandidate>,
    pub rejected: Vec<RejectedDevice>,
}

/// Strictly validate an explicit physical USB serial before passing it to `adb -s`.
pub fn valid_usb_serial(serial: &str) -> bool {
    if serial.is_empty() || serial.len() > 128 || serial.starts_with('-') {
        return false;
    }
    if is_network_or_emulator_serial(serial) {
        return false;
    }
    serial
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn is_network_or_emulator_serial(serial: &str) -> bool {
    let lower = serial.to_ascii_lowercase();
    serial.contains(':')
        || lower.starts_with("emulator-")
        || lower.contains("_adb-tls-connect._tcp")
        || lower.contains("_adb-tls-pairing._tcp")
        || lower.contains("_adb._tcp")
        || lower.ends_with(".local")
}

/// Parse `adb devices -l` strictly, separating authorized physical USB devices
/// from network ADB, emulators, unauthorized, or offline entries.
pub fn parse_devices_output(stdout: &str) -> DeviceInventory {
    let mut inv = DeviceInventory::default();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("List of devices")
            || line.starts_with('*')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };

        if is_network_or_emulator_serial(serial) {
            inv.rejected.push(RejectedDevice {
                serial: serial.to_owned(),
                state: state.to_owned(),
                reason: RejectReason::NetworkAdbRejected,
            });
            continue;
        }

        if !valid_usb_serial(serial) {
            inv.rejected.push(RejectedDevice {
                serial: serial.to_owned(),
                state: state.to_owned(),
                reason: RejectReason::InvalidSerial,
            });
            continue;
        }

        match state {
            "unauthorized" => {
                inv.rejected.push(RejectedDevice {
                    serial: serial.to_owned(),
                    state: state.to_owned(),
                    reason: RejectReason::Unauthorized,
                });
                continue;
            }
            "offline" => {
                inv.rejected.push(RejectedDevice {
                    serial: serial.to_owned(),
                    state: state.to_owned(),
                    reason: RejectReason::Offline,
                });
                continue;
            }
            "device" => {}
            other => {
                inv.rejected.push(RejectedDevice {
                    serial: serial.to_owned(),
                    state: other.to_owned(),
                    reason: RejectReason::UnsupportedState,
                });
                continue;
            }
        }

        let mut usb_port = None;
        let mut product = None;
        let mut model = None;
        let mut device = None;
        let mut transport_id = None;
        for token in parts {
            if let Some(v) = token.strip_prefix("usb:") {
                usb_port = Some(v.to_owned());
            } else if let Some(v) = token.strip_prefix("product:") {
                product = Some(v.to_owned());
            } else if let Some(v) = token.strip_prefix("model:") {
                model = Some(v.to_owned());
            } else if let Some(v) = token.strip_prefix("device:") {
                device = Some(v.to_owned());
            } else if let Some(v) = token.strip_prefix("transport_id:") {
                transport_id = Some(v.to_owned());
            }
        }

        // On Linux/macOS/Windows modern ADB includes `usb:` for physical USB links;
        // reject anything explicitly carrying a non-USB transport marker or missing valid serial.
        inv.eligible.push(UsbAdbCandidate {
            serial: serial.to_owned(),
            usb_port,
            product,
            model,
            device,
            transport_id,
        });
    }
    inv
}

/// Enumerate USB ADB candidates without ever auto-selecting among multiple devices.
pub fn enumerate_devices(exec: &dyn AdbExecutor) -> Result<DeviceInventory> {
    let out = exec.run_capture(&["devices", "-l"], None, 65536)?;
    if out.exit_code != Some(0) {
        return Err(AdbError::CommandFailed {
            step: "devices",
            code: out.exit_code,
        });
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| AdbError::InvalidInput("utf8"))?;
    Ok(parse_devices_output(text))
}
