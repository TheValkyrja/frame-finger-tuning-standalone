use super::*;
const LEGACY: [&str; 6] = [
    "ab501a32819b6f5057511cea389fb8a8294b2ee17e1936b2f2380530baccfec6",
    "433e1685fc2fa8a99d9cf02c73cf3a7ab084933ebbd8c86a5832ef3b1a624ad3",
    "1ccc71136aca7abe553bce259cfd5a49d3ab0fe0e748de940fdd8b40aa47d55d",
    "81a855032f51fd0b623ccc602a96f56f4cefec32c937661f1f8939c85a82f39b",
    "d94701e13da4660d08904a1a57d480049e9247c135f7e8fe43d4792d355ee2e5",
    "02e98d829a6e7cfe066b7c6cd3d67dcf5466456dc08f04b3d46aaf0041d05f35",
];
pub fn valid_reference(raw: &[u8]) -> bool {
    if raw.len() != 3968 {
        return false;
    }
    let mut q = [[0.; 4]; 124];
    for (i, bone) in raw.as_chunks::<32>().0.iter().enumerate() {
        for (j, b) in bone.as_chunks::<4>().0.iter().enumerate() {
            let x = f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64;
            if !x.is_finite() {
                return false;
            }
            if j < 4 {
                if x.abs() >= 2. {
                    return false;
                }
            } else {
                q[i][j - 4] = x
            }
        }
    }
    let dot = |i: usize, j: usize| q[i].iter().zip(q[j]).map(|(a, b)| a * b).sum::<f64>();
    (0..124).all(|i| (0.96..1.04).contains(&dot(i, i)))
        && [8, 70].into_iter().all(|i| {
            dot(i, i + 31).abs()
                < 32.5_f64.to_radians().cos() * (dot(i, i) * dot(i + 31, i + 31)).sqrt()
        })
}
fn profile(s: &str) -> Option<u8> {
    if !s.is_ascii() || s.len() > 4096 {
        return None;
    }
    let mut t = s.split_ascii_whitespace();
    let v = match t.next()?.strip_prefix("FRAME_FINGER_PROFILE_")? {
        "1" => 1,
        "2" => 2,
        "3" => 3,
        "4" => 4,
        _ => return None,
    };
    if !matches!(t.next()?, "0" | "1") {
        return None;
    }
    if v >= 3 && t.next()?.parse::<u64>().ok()? == 0 && v == 3 {
        return None;
    }
    for row in 0..8 {
        if t.next()?.parse::<u8>().ok()? != row / 4
            || t.next()?.parse::<u8>().ok()? != row % 4
            || !matches!(t.next()?, "0" | "1")
            || !matches!(t.next()?, "manual" | "dynamic")
            || !(0.0..=0.9).contains(&t.next()?.parse::<f64>().ok()?)
        {
            return None;
        }
        if (v == 4 || (v >= 2 && row % 4 >= 2))
            && !(0.25..=1.).contains(&t.next()?.parse::<f64>().ok()?)
        {
            return None;
        }
    }
    t.next().is_none().then_some(v)
}
fn parse_mode(s: &str) -> Option<u8> {
    let v = s.trim().parse::<u8>().ok()?;
    (v <= 30 && v & 3 != 3 && v.to_string() == s.trim()).then_some(v)
}
fn good(n: &str, b: &[u8]) -> bool {
    let s = std::str::from_utf8(b).unwrap_or_default();
    match n {
        "reference.bin" => valid_reference(b),
        "curl-mode.txt" => b.len() <= 16 && parse_mode(s).is_some(),
        "preferences.txt" => profile(s).is_some(),
        "smoothing.txt" | "spread.txt" => {
            s.trim().bytes().all(|v| v.is_ascii_digit())
                && s.trim().parse::<u8>().is_ok_and(|x| x <= 100)
                && (s.trim().len() <= 2 || s.trim() == "100")
        }
        "spread-mode.txt" => matches!(s.trim(), "0" | "1" | "2"),
        "spread-deadzone.txt" => matches!(s.trim(), "0" | "1"),
        _ => true,
    }
}
impl<S: SystemOps> Runner<S> {
    fn known(&self) -> bool {
        if let Some(rid) = self.selected() {
            if LEGACY.contains(&rid.as_str()) {
                return true;
            }
            let launcher = self
                .root
                .join("releases")
                .join(rid)
                .join("launch-frame-release.py");
            if let Ok(b) = limited(&launcher, 1024 * 1024) {
                return String::from_utf8_lossy(&b).lines().any(|l| {
                    CALIBRATION_PROJECTS
                        .iter()
                        .any(|p| l == format!("FRAME_FINGER_PROJECT = '{p}'"))
                });
            }
        }
        limited(&self.root.join(LIB), 32000000).is_ok_and(|b| {
            ["curl-mode.txt", "curl-status.txt", "reference.bin"]
                .iter()
                .all(|s| b.windows(s.len()).any(|v| v == s.as_bytes()))
        })
    }
    pub(super) fn migrate(&self, t: &TaskRecord, driver: &Path) -> Result<()> {
        let state = self.root.join(STATE);
        fs::create_dir_all(&state)?;
        let known = self.known();
        let receipt = read::<Value>(&state.join("calibration-owner.json")).unwrap_or_default();
        for n in CALIBRATION_FILES.iter().chain(VALIDATED_SETTINGS) {
            let path = state.join(n);
            if !path.try_exists()? {
                continue;
            }
            let keep = limited(&path, 65536).is_ok_and(|b| {
                good(n, &b)
                    && (known
                        || (!self.root.join("selection.json").exists()
                            && receipt["project"]
                                .as_str()
                                .is_some_and(|p| CALIBRATION_PROJECTS.contains(&p))
                            && receipt["files"][n] == hash(&b)))
            });
            if !keep {
                let dst = self.manager.join("quarantine").join(&t.task_id).join(n);
                copy(&path, &dst)?;
                remove(&path)?;
            }
        }
        let reference = state.join("reference.bin");
        let pending = state.join("reference-pending");
        if !reference.exists() {
            let target = self.backup(t).join("captured.bin");
            if self
                .ops
                .capture_reference_poses(&driver.join("reference.py"), &target)
                .is_ok()
                && limited(&target, 3968).is_ok_and(|b| valid_reference(&b))
            {
                copy(&target, &reference)?;
            }
        }
        if reference.exists() {
            remove(&pending)?
        } else {
            write(&pending, b"pending\n")?
        }
        self.set_disabled(t.preserve_disabled)
    }
    pub(super) fn disabled(&self) -> bool {
        ["pc-disabled.json", "disabled.json"]
            .iter()
            .any(|n| self.root.join(STATE).join(n).is_file())
    }
    pub(super) fn set_disabled(&self, off: bool) -> Result<()> {
        let state = self.root.join(STATE);
        let mode = state.join("curl-mode.txt");
        let mut v = fs::read_to_string(&mode)
            .ok()
            .and_then(|x| parse_mode(&x))
            .unwrap_or(13);
        // The signed launcher only reads pc-disabled.json.
        let marker = state.join("pc-disabled.json");
        let old = state.join("disabled.json");
        let stored = [&marker, &old].into_iter().find_map(|p| {
            read::<Value>(p)
                .ok()
                .and_then(|d| parse_mode(&d["mode"].to_string()))
                .filter(|m| *m != 0)
        });
        if off {
            let restore = stored.unwrap_or(if v == 0 { 13 } else { v });
            save(&marker, &json!({"mode":restore}))?;
            remove(&old)?;
            v = 0;
        } else if self.disabled() {
            v = stored.unwrap_or(13);
            remove(&old)?;
            remove(&marker)?;
        }
        write(&mode, format!("{v}\n").as_bytes())
    }
    pub(super) fn receipt(&self) -> Result<()> {
        let state = self.root.join(STATE);
        let mut files = serde_json::Map::new();
        for n in CALIBRATION_FILES.iter().chain(VALIDATED_SETTINGS) {
            if let Ok(b) = limited(&state.join(n), 65536) {
                if good(n, &b) {
                    files.insert(n.to_string(), json!(hash(&b)));
                }
            }
        }
        save(
            &state.join("calibration-owner.json"),
            &json!({"project":frame_protocol::manifest::PROJECT,"files":files}),
        )
    }
}
