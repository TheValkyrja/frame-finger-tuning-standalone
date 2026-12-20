use super::*;
use flate2::read::MultiGzDecoder;
use frame_protocol::manifest::*;
use ring::signature::{UnparsedPublicKey, ED25519};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
pub const MANIFEST: &str = "bundle-manifest.json";
pub const SIG: &str = "bundle-manifest.json.sig";
pub const SO: &str = "driver_frame_finger_standalone.so";
pub const DRIVER_FILES: [&str; 10] = [
    "frame-finger-settings-beta",
    SO,
    "frame-release-dashboard",
    "LICENSE",
    "OPENVR-LICENSE",
    "frame-finger-beta-agent.py",
    "frame-standalone-session.py",
    "launch-frame-release.py",
    "stage-frame-release.py",
    "reference.py",
];
pub const UNITS: [&str; 2] = ["frame-task-runner.service", "frame-tuning-relay.service"];
pub const DESKTOP: [&str; 2] = [
    "frame-finger-manager.desktop",
    "frame-finger-calibration.desktop",
];

// Provisioned Ed25519 release public keys (dual-slot rotation).
// An absent or mismatched key is never replaced by data from the package or environment.
#[derive(Clone, Copy)]
pub struct Keys {
    pub primary: Option<[u8; 32]>,
    pub secondary: Option<[u8; 32]>,
}
pub const RELEASE_KEYS: Keys = Keys {
    // release-2026-primary (SHA-256: 41e5df8d271b5618dd2d11c4f1ad25b4f0210a9533d2ffa59e2656ae7e49c4ba)
    primary: Some([
        0xb0, 0x6a, 0x39, 0x9c, 0x67, 0x54, 0x42, 0x22,
        0x2c, 0x72, 0x0a, 0xb7, 0xa4, 0x19, 0xf6, 0x87,
        0xb9, 0xca, 0xb4, 0x37, 0xe3, 0x79, 0x1d, 0x84,
        0x8c, 0x99, 0x27, 0x52, 0xa7, 0x79, 0x91, 0x93,
    ]),
    // release-2026-secondary (SHA-256: d4854dc75e75f53bfe2d1cd4fcc81da5b513d5dfbae4edf6ba7fd772309b88fd)
    secondary: Some([
        0x5f, 0x64, 0x0f, 0x53, 0x39, 0xc8, 0xe7, 0x3c,
        0x68, 0x32, 0x64, 0x92, 0x60, 0xf9, 0x2d, 0x52,
        0xc6, 0x23, 0x2b, 0x0f, 0x46, 0xcc, 0x28, 0x2f,
        0x95, 0x7b, 0x9b, 0x30, 0x1e, 0x68, 0x0e, 0x49,
    ]),
};
pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn digest(p: &Path) -> Result<String> {
    let mut h = Sha256::new();
    let mut f = File::open(p)?;
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}
pub fn signed(bytes: &[u8], sig: &[u8], keys: Keys) -> Result<BundleManifest> {
    let m = BundleManifest::from_json_bytes(bytes).map_err(|_| err("manifest"))?;
    let pk = match m.key_id.as_str() {
        "release-2026-primary" => keys.primary,
        "release-2026-secondary" => keys.secondary,
        _ => None,
    }
    .ok_or_else(|| err("untrusted_key"))?;
    require(sig.len() == SIGNATURE_LEN, "signature")?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(bytes, sig)
        .map_err(|_| err("signature"))?;
    Ok(m)
}
fn collect(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            collect(root, &path, out)?
        } else {
            require(ty.is_file(), "unsafe")?;
            let p = path
                .strip_prefix(root)
                .map_err(|_| err("path"))?
                .to_str()
                .ok_or_else(|| err("utf8"))?
                .replace('\\', "/");
            require(out.insert(p) && out.len() <= MAX_ENTRIES, "entries")?;
        }
    }
    Ok(())
}
/// Revalidate a materialized generation using the same rules as unpacking.
pub fn verify(dir: &Path, keys: Keys) -> Result<(String, BundleManifest)> {
    let mut files = BTreeSet::new();
    collect(dir, dir, &mut files)?;
    require(files.remove(MANIFEST) && files.remove(SIG), "missing")?;
    let bytes = limited(&dir.join(MANIFEST), MAX_FILE_BYTES)?;
    let sig = limited(&dir.join(SIG), 64)?;
    let m = signed(&bytes, &sig, keys)?;
    require(files.iter().eq(m.files.keys()), "members")?;
    for (name, info) in &m.files {
        let p = dir.join(name);
        require(
            fs::metadata(&p)?.len() == info.size && digest(&p)? == info.sha256,
            "digest",
        )?;
    }
    for n in ["frame-app", "frame-task-runner", "frame-tuning-relay"] {
        require(files.contains(&format!("manager/{n}")), "manager")?;
    }
    for (sub, list) in [("systemd", UNITS), ("desktop", DESKTOP)] {
        for n in list {
            require(files.contains(&format!("manager/{sub}/{n}")), "manager")?;
        }
    }
    let payload = fs::read(dir.join("driver/payload.json"))?;
    require(
        canonical_driver_release_id(&payload).map_err(|_| err("payload"))? == m.driver_release_id,
        "driver_id",
    )?;
    let inner: BTreeMap<String, String> = serde_json::from_slice(&payload)?;
    require(inner.len() == DRIVER_FILES.len(), "payload")?;
    for n in DRIVER_FILES {
        let entry = m
            .files
            .get(&format!("driver/{n}"))
            .ok_or_else(|| err("payload"))?;
        require(inner.get(n) == Some(&entry.sha256), "payload")?;
    }
    Ok((hash(&bytes), m))
}
/// Owns a freshly unpacked tree. Dropping the guard removes the tree.
pub struct Stage(pub(crate) PathBuf);
impl Stage {
    pub fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
/// Verify and extract into a new directory under a trusted parent.
/// Keep the returned guard alive while consuming its files.
pub fn unpack(path: &Path, temp: PathBuf, keys: Keys) -> Result<(Stage, String, BundleManifest)> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    require(meta.is_file() && meta.len() <= MAX_ARCHIVE_BYTES, "archive")?;
    fs::create_dir(&temp)?;
    let stage = Stage(temp);
    let decoder = MultiGzDecoder::new(file.take(MAX_ARCHIVE_BYTES + 1));
    // Bound padding and headers too, and reject extensions before tar can interpret them.
    let mut archive = tar::Archive::new(decoder.take(MAX_TOTAL_BYTES + 1024 * 1024));
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut metadata = 0;
    for item in archive.entries()?.raw(true) {
        let mut entry = item?;
        let ty = entry.header().entry_type();
        require(ty.is_file() || ty.is_dir(), "type")?;
        // tar::Header truncates a name at NUL. Reject hidden suffixes.
        let field = &entry.header().as_bytes()[..100];
        if let Some(start) = field.iter().position(|&x| x == 0) {
            require(field[start..].iter().all(|&x| x == 0), "path")?;
        }
        let raw = entry.path_bytes();
        let name = std::str::from_utf8(&raw).map_err(|_| err("utf8"))?;
        let name = if ty.is_dir() {
            name.strip_suffix('/').unwrap_or(name)
        } else {
            name
        };
        validate_path(name).map_err(|_| err("path"))?;
        require(
            seen.insert(name.to_owned()) && seen.len() <= MAX_ENTRIES,
            "duplicate",
        )?;
        let p = stage.0.join(name);
        let size = entry.size();
        require(size <= MAX_FILE_BYTES, "size")?;
        total += size;
        require(total <= MAX_TOTAL_BYTES, "total")?;
        if ty.is_dir() {
            require(size == 0, "directory")?;
            fs::create_dir_all(p)?;
            continue;
        }
        if name == SIG {
            require(size == 64, "signature")?
        }
        fs::create_dir_all(parent(&p)?)?;
        let is_metadata = matches!(name, MANIFEST | SIG);
        let mut f = File::create_new(p)?;
        require(std::io::copy(&mut entry, &mut f)? == size, "short")?;
        #[cfg(unix)]
        f.sync_all()?;
        drop(f);
        if is_metadata {
            metadata += 1;
            // The packager writes these first. Reject bad signatures immediately.
            // Offline validation repeats the check against the materialized tree.
            if metadata == 2 {
                signed(
                    &limited(&stage.0.join(MANIFEST), MAX_FILE_BYTES)?,
                    &limited(&stage.0.join(SIG), 64)?,
                    keys,
                )?;
            }
        }
    }
    let mut tail = archive.into_inner();
    let mut buf = [0; 8192];
    loop {
        let n = tail.read(&mut buf)?;
        if n == 0 {
            break;
        }
        require(buf[..n].iter().all(|&b| b == 0), "trailing")?
    }
    require(
        tail.limit() > 0 && tail.into_inner().into_inner().limit() > 0,
        "archive",
    )?;
    let (id, m) = verify(&stage.0, keys)?;
    for (name, info) in &m.files {
        mode(&stage.0.join(name), info.mode)?;
    }
    Ok((stage, id, m))
}
