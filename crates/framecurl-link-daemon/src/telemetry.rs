//! Honest 36-byte `FCT1` telemetry assembly separating interpolator output Hz
//! from real driver `UpdateSkeletonComponent` submission counts.
use crate::interpolate::InterpolatorStats;
use frame_protocol::stream::{pack_version, DriverState, Fct1Telemetry};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const STATUS_MAX_AGE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct DriverSnapshot {
    pub age: Duration,
    pub body: String,
}

pub trait DriverStatusReader: Send + Sync {
    fn read_status(&self) -> Option<DriverSnapshot>;
}

pub struct FileDriverStatusReader {
    status_path: PathBuf,
}

impl FileDriverStatusReader {
    pub fn new(root: &Path) -> Self {
        Self {
            status_path: root.join("status.txt"),
        }
    }
}

impl DriverStatusReader for FileDriverStatusReader {
    fn read_status(&self) -> Option<DriverSnapshot> {
        let meta = fs::metadata(&self.status_path).ok()?;
        let age = meta.modified().ok()?.elapsed().ok()?;
        let body = match fs::read_to_string(&self.status_path) {
            Ok(s) if !s.is_empty() => s,
            _ => fs::read_to_string(&self.status_path).ok()?,
        };
        Some(DriverSnapshot { age, body })
    }
}

fn get_field<'a>(s: &'a str, key: &str) -> &'a str {
    s.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key))
        .unwrap_or("")
}

fn parse_pair_u64(s: &str, key: &str) -> Option<[u64; 2]> {
    let body = s.split_once(key)?.1.split_once(']')?.0;
    let (l, r) = body.split_once(',')?;
    Some([l.trim().parse().ok()?, r.trim().parse().ok()?])
}

#[derive(Default)]
pub struct TelemetryCollector {
    expected_driver_pid: Option<u32>,
    last_pid: Option<u32>,
    last_submitted: [u64; 2],
    last_sample_at: Option<Instant>,
    steamvr_ver: String,
    pc_addon_ver: u32,
}

impl TelemetryCollector {
    pub fn new(expected_driver_pid: Option<u32>, steamvr_ver: String) -> Self {
        Self {
            expected_driver_pid,
            last_pid: None,
            last_submitted: [0, 0],
            last_sample_at: None,
            steamvr_ver,
            pc_addon_ver: pack_version(0, 7, 0),
        }
    }

    pub fn sample(
        &mut self,
        now: Instant,
        interp: InterpolatorStats,
        reader: &dyn DriverStatusReader,
    ) -> Fct1Telemetry {
        let mut state = DriverState::WaitingDriver;
        let mut received_mask = 0u8;
        let mut synced_mask = 0u8;
        let mut submit_hz_x10 = [0u16; 2];

        if let Some(snap) = reader.read_status() {
            if snap.age <= STATUS_MAX_AGE {
                let pid = get_field(&snap.body, "pid=").parse::<u32>().ok();
                let pid_ok = match (self.expected_driver_pid, pid) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, Some(_)) => true,
                    _ => false,
                };
                if pid_ok {
                    state = if snap.body.contains("restore_failed")
                        || snap.body.contains("restore-failed")
                    {
                        DriverState::RestoreFailed
                    } else if snap.body.contains("unsupported-api") {
                        DriverState::UnsupportedApi
                    } else if snap.body.contains("unsupported-layout") {
                        DriverState::UnsupportedLayout
                    } else if snap.body.contains(" ready") {
                        DriverState::Ready
                    } else {
                        DriverState::WaitingDriver
                    };

                    received_mask = get_field(&snap.body, "received=")
                        .parse::<u8>()
                        .ok()
                        .filter(|v| *v <= 3)
                        .unwrap_or(0);
                    let reported_synced = get_field(&snap.body, "synced=")
                        .parse::<u8>()
                        .ok()
                        .filter(|v| *v <= 3)
                        .unwrap_or(0);

                    if let Some(counts) = parse_pair_u64(&snap.body, "submitted=[") {
                        if self.last_pid == pid {
                            if let Some(prev_at) = self.last_sample_at {
                                let dt = now.saturating_duration_since(prev_at).as_secs_f32();
                                if dt >= 0.05 {
                                    for i in 0..2 {
                                        if counts[i] > self.last_submitted[i] {
                                            let delta = counts[i] - self.last_submitted[i];
                                            let hz = delta as f32 / dt;
                                            submit_hz_x10[i] = (hz * 10.0)
                                                .round()
                                                .clamp(0.0, u16::MAX as f32)
                                                as u16;
                                            if received_mask & (1 << i) != 0 {
                                                synced_mask |= 1 << i;
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            // First observation of this driver PID: trust driver's own synced mask
                            // until the next 500ms interval measures submission rate.
                            synced_mask = received_mask & reported_synced;
                        }
                        self.last_pid = pid;
                        self.last_submitted = counts;
                        self.last_sample_at = Some(now);
                    } else {
                        synced_mask = received_mask & reported_synced;
                    }
                } else {
                    self.last_sample_at = None;
                }
            } else {
                self.last_sample_at = None;
            }
        } else {
            self.last_sample_at = None;
        }

        if interp.paused_ack {
            state = DriverState::Paused;
            received_mask = 0;
            synced_mask = 0;
            submit_hz_x10 = [0, 0];
        }

        Fct1Telemetry {
            driver_state: state,
            received_mask,
            synced_mask,
            direct_relay: interp.direct_relay,
            paused_ack: interp.paused_ack,
            input_hz_x10: interp.input_hz_x10,
            output_hz_x10: interp.output_hz_x10,
            left_submit_hz_x10: submit_hz_x10[0],
            right_submit_hz_x10: submit_hz_x10[1],
            missed_window: interp.missed_window,
            pc_addon_ver: self.pc_addon_ver,
            steamvr_ver: self.steamvr_ver.clone(),
        }
    }
}

/// Read SteamVR version string once from `vrserver.txt` header (best-effort, strictly validated).
pub fn read_logged_steamvr_version(log_dir: Option<&Path>) -> String {
    let Some(dir) = log_dir else {
        return String::new();
    };
    let Ok(f) = fs::File::open(dir.join("vrserver.txt")) else {
        return String::new();
    };
    let mut buf = [0u8; 4096];
    let n = (&f).read(&mut buf).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    if let Some((_, tail)) = text.split_once("vrserver ") {
        let ver = tail.split_whitespace().next().unwrap_or("");
        if ver.len() <= 12
            && ver.split('.').count() == 3
            && ver
                .split('.')
                .all(|seg| !seg.is_empty() && seg.len() <= 3 && seg.bytes().all(|b| b.is_ascii_digit()))
        {
            return ver.to_owned();
        }
    }
    String::new()
}
