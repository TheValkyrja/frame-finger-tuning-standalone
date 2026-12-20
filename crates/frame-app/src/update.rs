//! Online release candidates are single-use. Only the signed manifest authorizes a version.
mod https;
use crate::backend::{runner_output, UpdateCheckResult};
use crate::state::RunnerStatus;
use frame_protocol::task::TaskReceipt;
use frame_task_runner::{Keys, RELEASE_KEYS};
use ring::rand::SecureRandom;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};
const LATEST: &str =
    "https://api.github.com/repos/TheValkyrja/frame-finger-tuning-standalone/releases/latest";
const DOWNLOAD: &str = "/TheValkyrja/frame-finger-tuning-standalone/releases/download/";
const ARCHIVE: &str = "FrameFingerTuning-ARM64.tar.gz";
const META: usize = 256 * 1024;
const MAX: usize = frame_protocol::manifest::MAX_ARCHIVE_BYTES as usize;
#[derive(Debug, PartialEq)]
enum Error {
    Network,
    Roots,
    Http(u16),
    Origin,
    Assets,
    Signature,
    Changed,
    Receipt,
    Stream,
    Disk,
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Network
    }
}
impl Error {
    fn message(&self) -> String {
        match self {
            Self::Network => "网络请求失败、超时或响应不完整。",
            Self::Roots => "找不到可用的系统 CA 证书，无法安全检查更新。",
            Self::Http(404) => "暂未发布稳定版或对应资产不存在。",
            Self::Http(403 | 429) => "更新服务拒绝请求或已限流，请稍后重试。",
            Self::Http(_) => "更新服务暂时不可用。",
            Self::Origin => "下载地址或重定向不受信任。",
            Self::Assets => "发布资产缺失、重复或校验文件无效。",
            Self::Signature => "更新包摘要、签名或版本校验失败。",
            Self::Changed => "当前安装代或更新候选已变化，请重新检查更新。",
            Self::Receipt => "升级未确认提交，请先检查任务记录。",
            Self::Stream => "正在串流，请结束串流或明确允许中断。",
            Self::Disk => "无法创建私有更新目录或保存安装包。",
        }
        .into()
    }
}
trait Fetch {
    fn get(
        &self,
        url: &str,
        limit: usize,
        prefix: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>, Error>;
}
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
    draft: bool,
    prerelease: bool,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}
impl Release {
    fn asset(&self, name: &str) -> Result<String, Error> {
        let mut iter = self.assets.iter().filter(|a| a.name == name);
        let a = iter.next().ok_or(Error::Assets)?;
        let url = format!("https://github.com{DOWNLOAD}{}/{name}", self.tag_name);
        if iter.next().is_some() || a.browser_download_url != url {
            return Err(Error::Origin);
        }
        Ok(url)
    }
}
fn version(v: &str) -> Result<[u64; 3], Error> {
    let mut numbers = [0; 3];
    let mut parts = v.split('.');
    for n in &mut numbers {
        let part = parts.next().ok_or(Error::Assets)?;
        if part.len() > 1 && part.starts_with('0') || !part.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Error::Assets);
        }
        *n = part.parse().map_err(|_| Error::Assets)?;
    }
    if parts.next().is_some() {
        return Err(Error::Assets);
    }
    Ok(numbers)
}
fn checksum(data: &[u8]) -> Result<String, Error> {
    let mut items = std::str::from_utf8(data)
        .map_err(|_| Error::Assets)?
        .lines()
        .filter_map(|line| {
            let (hex, path) = line.split_once(' ')?;
            let name = path.trim_start().trim_start_matches('*');
            (name == ARCHIVE).then_some(hex)
        });
    let hex = items.next().ok_or(Error::Assets)?;
    if items.next().is_some() || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Assets);
    }
    Ok(hex.to_ascii_lowercase())
}
// The release packer emits the manifest and signature first. Read a bounded
// range, never extract files during the check. The runner verifies the full tar.
fn signed_prefix(data: &[u8], keys: Keys) -> Result<(String, String, u64), Error> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(data).take((META + 4096) as u64));
    let mut entries = tar.entries().map_err(|_| Error::Signature)?.raw(true);
    let mut next = |name: &str, limit: u64| -> Result<Vec<u8>, Error> {
        let mut e = entries
            .next()
            .ok_or(Error::Signature)?
            .map_err(|_| Error::Signature)?;
        if e.path_bytes() != name.as_bytes()
            || !e.header().entry_type().is_file()
            || e.size() > limit
        {
            return Err(Error::Signature);
        }
        let mut v = Vec::new();
        e.read_to_end(&mut v).map_err(|_| Error::Signature)?;
        Ok(v)
    };
    let bytes = next("bundle-manifest.json", META as u64)?;
    let sig = next("bundle-manifest.json.sig", 64)?;
    let m = frame_task_runner::signed(&bytes, &sig, keys).map_err(|_| Error::Signature)?;
    Ok((
        format!("{:x}", Sha256::digest(bytes)),
        m.release_ver,
        m.release_seq,
    ))
}
fn nonce() -> Result<String, Error> {
    let mut id = [0; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| Error::Disk)?;
    Ok(format!("{:032x}", u128::from_be_bytes(id)))
}
#[derive(Debug)]
struct Installed {
    version: String,
    seq: u64,
    generation: String,
}
impl Installed {
    fn read(status: Option<RunnerStatus>) -> Result<Self, Error> {
        let s = status
            .filter(|s| s.installed && s.active.is_none())
            .ok_or(Error::Changed)?;
        Ok(Self {
            version: s.release_ver.ok_or(Error::Changed)?,
            seq: s.release_seq.ok_or(Error::Changed)?,
            generation: s.generation.ok_or(Error::Changed)?.current,
        })
    }
}
struct Candidate {
    id: String,
    version: String,
    seq: u64,
    from: String,
    url: String,
    digest: String,
    bundle: String,
}
#[derive(Default)]
pub(crate) struct Updates(Mutex<Option<Candidate>>);
impl Updates {
    fn inspect(
        &self,
        local: Installed,
        fetch: &impl Fetch,
        keys: Keys,
    ) -> Result<UpdateCheckResult, Error> {
        self.0.lock().map_err(|_| Error::Changed)?.take();
        let deadline = Instant::now() + Duration::from_secs(25);
        let release: Release = serde_json::from_slice(&fetch.get(LATEST, META, false, deadline)?)
            .map_err(|_| Error::Assets)?;
        if release.draft || release.prerelease {
            return Err(Error::Assets);
        }
        let remote = release
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&release.tag_name);
        let next = version(remote)?;
        let url = release.asset(ARCHIVE)?;
        let sums = release.asset("SHA256SUMS.txt")?;
        let digest = checksum(&fetch.get(&sums, META, false, deadline)?)?;
        let (bundle, ver, seq) = signed_prefix(&fetch.get(&url, META, true, deadline)?, keys)?;
        if ver != remote {
            return Err(Error::Signature);
        }
        if next <= version(&local.version)? {
            if seq > local.seq || seq == local.seq && bundle != local.generation {
                return Err(Error::Signature);
            }
            return Ok(UpdateCheckResult::UpToDate {
                current: local.version,
            });
        }
        if seq <= local.seq {
            return Err(Error::Signature);
        }
        let id = nonce()?;
        *self.0.lock().map_err(|_| Error::Changed)? = Some(Candidate {
            id: id.clone(),
            version: ver.clone(),
            seq,
            from: local.generation,
            url,
            digest,
            bundle,
        });
        Ok(UpdateCheckResult::Available {
            candidate_id: id,
            version: ver,
        })
    }
    pub(crate) fn check(&self, status: Option<RunnerStatus>) -> UpdateCheckResult {
        let result = (|| {
            self.0.lock().map_err(|_| Error::Changed)?.take();
            self.inspect(
                Installed::read(status)?,
                &https::Https::system()?,
                RELEASE_KEYS,
            )
        })();
        result.unwrap_or_else(|e| UpdateCheckResult::Unavailable(e.message()))
    }
    fn take(&self, id: &str, status: Option<RunnerStatus>) -> Result<Candidate, Error> {
        let c = self
            .0
            .lock()
            .map_err(|_| Error::Changed)?
            .take()
            .ok_or(Error::Changed)?;
        let local = Installed::read(status)?;
        if c.id != id || c.from != local.generation || c.seq <= local.seq {
            return Err(Error::Changed);
        }
        Ok(c)
    }
    pub(crate) fn install(
        &self,
        id: &str,
        status: Option<RunnerStatus>,
        runner: &Path,
        allow: bool,
    ) -> Result<String, String> {
        self.take(id, status)
            .and_then(|c| c.install(runner, allow))
            .map_err(|e| e.message())
    }
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join(ARCHIVE));
        let _ = fs::remove_dir(&self.0);
    }
}
impl Candidate {
    fn install(self, runner: &Path, allow: bool) -> Result<String, Error> {
        let data = https::Https::system()?.get(
            &self.url,
            MAX,
            false,
            Instant::now() + Duration::from_secs(180),
        )?;
        if format!("{:x}", Sha256::digest(&data)) != self.digest {
            return Err(Error::Signature);
        }
        let (bundle, ver, seq) = signed_prefix(&data, RELEASE_KEYS)?;
        if bundle != self.bundle || ver != self.version || seq != self.seq {
            return Err(Error::Signature);
        }
        let path = std::env::temp_dir().join(format!("frame-update-{}", nonce()?));
        let dir = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&path).map_err(|_| Error::Disk)?;
        let temp = Scratch(path);
        let archive = temp.0.join(ARCHIVE);
        let mut file = fs::File::create_new(&archive).map_err(|_| Error::Disk)?;
        file.write_all(&data)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Disk)?;
        drop(file);
        drop(data);
        let mut cmd = Command::new(runner);
        cmd.arg("install").arg("--bundle").arg(archive).args([
            "--expected-ver",
            &self.version,
            "--from-generation",
            &self.from,
            "--expected-bundle",
            &self.bundle,
            "--strict-seq",
        ]);
        if allow {
            cmd.arg("--allow-stream-interrupt");
        }
        let out = runner_output(&mut cmd, Duration::from_secs(600)).map_err(|_| Error::Receipt)?;
        if !out.status.success()
            && serde_json::from_slice::<serde_json::Value>(&out.stderr)
                .is_ok_and(|v| v["error"] == "stream")
        {
            return Err(Error::Stream);
        }
        TaskReceipt::committed(out.status.code(), &out.stdout, &bundle).ok_or(Error::Receipt)?;
        Ok(format!("已升级至 v{}，请重新打开管理中心。", self.version))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use frame_protocol::task::GenerationState;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    fn status(generation: &str) -> Option<RunnerStatus> {
        Some(RunnerStatus {
            installed: true,
            release_ver: Some("1.0.0".into()),
            release_seq: Some(1),
            generation: Some(GenerationState {
                current: generation.into(),
                previous: None,
                first_install: true,
            }),
            ..Default::default()
        })
    }
    struct Mock {
        code: u16,
        tag: &'static str,
        archive: Vec<u8>,
    }
    impl Fetch for Mock {
        fn get(&self, url: &str, _: usize, _: bool, _: Instant) -> Result<Vec<u8>, Error> {
            if self.code == 0 {
                return Err(Error::Network);
            }
            if self.code != 200 {
                return Err(Error::Http(self.code));
            }
            if url == LATEST {
                let asset = |name: &str| json!({"name":name,"browser_download_url":format!("https://github.com{DOWNLOAD}{}/{name}",self.tag)});
                return Ok(json!({"draft":false,"prerelease":false,"tag_name":self.tag,"assets":[asset(ARCHIVE),asset("SHA256SUMS.txt")]}).to_string().into_bytes());
            }
            if url.ends_with(".txt") {
                return Ok(format!("{}  {ARCHIVE}\n", "a".repeat(64)).into_bytes());
            }
            Ok(self.archive.clone())
        }
    }
    fn fixture() -> (Mock, Keys) {
        let key = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let bytes=json!({"schema_ver":1,"arch":"aarch64","release_ver":"1.1.0","release_seq":2,"project":frame_protocol::manifest::PROJECT,"key_id":"release-2026-primary","driver_release_id":"0".repeat(64),"files":{"manager/frame-app":{"mode":493,"size":1,"sha256":"0".repeat(64)}},"total_bytes":1}).to_string();
        let sig = key.sign(bytes.as_bytes());
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, data) in [
            ("bundle-manifest.json", bytes.as_bytes()),
            ("bundle-manifest.json.sig", sig.as_ref()),
        ] {
            let mut h = tar::Header::new_ustar();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, name, data).unwrap();
        }
        (
            Mock {
                code: 200,
                tag: "v1.1.0",
                archive: tar.into_inner().unwrap().finish().unwrap(),
            },
            Keys {
                primary: Some(key.public_key().as_ref().try_into().unwrap()),
                secondary: None,
            },
        )
    }
    #[test]
    fn check_failures_invalidate_and_never_report_current() {
        let (mut m, keys) = fixture();
        let u = Updates::default();
        for code in [0, 404, 403, 429, 500] {
            m.code = 200;
            assert!(matches!(
                u.inspect(Installed::read(status("old")).unwrap(), &m, keys),
                Ok(UpdateCheckResult::Available { .. })
            ));
            m.code = code;
            assert!(u
                .inspect(Installed::read(status("old")).unwrap(), &m, keys)
                .is_err());
            assert!(u.0.lock().unwrap().is_none());
        }
    }
    #[test]
    fn candidates_reject_rotation_mismatch_and_replay() {
        let (mut m, keys) = fixture();
        let u = Updates::default();
        let local = || Installed::read(status("old")).unwrap();
        assert!(matches!(
            u.inspect(local(), &m, RELEASE_KEYS),
            Err(Error::Signature)
        ));
        m.tag = "v1.1.1";
        assert!(matches!(
            u.inspect(local(), &m, keys),
            Err(Error::Signature)
        ));
        m.tag = "1.1.0";
        let UpdateCheckResult::Available { candidate_id, .. } =
            u.inspect(local(), &m, keys).unwrap()
        else {
            panic!()
        };
        assert!(u.take(&candidate_id, status("other")).is_err());
        assert!(u.take(&candidate_id, status("old")).is_err());
        assert!(TaskReceipt::committed(Some(0), b"{}", &"a".repeat(64)).is_none());
    }
    #[test]
    fn origins_and_checksums_are_strict() {
        for bad in [
            "http://github.com/x",
            "https://github.com/other/x",
            "https://github.com.fake.test/file",
            "https://objects.githubusercontent.com:444/file",
            "https://user@release-assets.githubusercontent.com/file",
            "https://api.github.com/repos/other",
        ] {
            assert!(https::validate(&url::Url::parse(bad).unwrap()).is_err());
        }
        let line = format!("{}  {ARCHIVE}\n", "a".repeat(64));
        assert!(checksum(line.repeat(2).as_bytes()).is_err());
        assert!(checksum(b"abcdef  other").is_err());
        assert!(version("1.2.3-beta").is_err());
    }
}
