use super::{probe, register, Error, UNCLEAN};
use frame_adb_bridge::{AdbError, CommandOutput, Remote};
use frame_protocol::peer::PairedVia;
use ring::rand::SecureRandom;
use russh::{
    client,
    keys::{
        ssh_key::private::{KeypairData, RsaKeypair},
        Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
    },
    ChannelMsg,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{runtime::Runtime, time::timeout};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Error>;

struct OneTime {
    key: Arc<PrivateKey>,
    line: Zeroizing<String>,
    tag: String,
    blob: String,
}
impl OneTime {
    fn generate(host: &str) -> Result<Self> {
        let mut suffix = [0; 4];
        ring::rand::SystemRandom::new()
            .fill(&mut suffix)
            .map_err(|_| Error::Local)?;
        let label: String = host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(24)
            .collect();
        let tag = format!(
            "FrameFingerTuning-{}-{:08x}",
            if label.is_empty() { "PC" } else { &label },
            u32::from_be_bytes(suffix)
        );
        // ssh-key's RSA private components zeroize on drop. Never serialize/export
        // a private key. The only OpenSSH string is the public registration line.
        let rsa = RsaKeypair::random(&mut rand::rng(), 3072).map_err(|_| Error::Local)?;
        let key = PrivateKey::new(KeypairData::from(rsa), tag.clone()).map_err(|_| Error::Local)?;
        let public = key.public_key().to_openssh().map_err(|_| Error::Local)?;
        let blob = public
            .split_ascii_whitespace()
            .nth(1)
            .ok_or(Error::Local)?
            .to_owned();
        let line = Zeroizing::new(format!("ssh-rsa {blob} {tag}"));
        Ok(Self {
            key: Arc::new(key),
            tag,
            line,
            blob,
        })
    }
}

struct Host {
    expected: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
}
impl client::Handler for Host {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        remote: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = remote else {
            return Ok(false);
        };
        let seen = key.fingerprint(HashAlg::Sha256).to_string();
        let Ok(mut slot) = self.observed.lock() else {
            return Ok(false);
        };
        if self
            .expected
            .as_ref()
            .or(slot.as_ref())
            .is_some_and(|p| p != &seen)
        {
            return Ok(false);
        }
        *slot = Some(seen);
        Ok(true)
    }
}
fn pin_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("devkit-{:x}.pin", Sha256::digest(id.as_bytes())))
}
fn pin(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(m) if m.is_file() && m.len() <= 128 => {
            let s = fs::read_to_string(path).map_err(|_| Error::Local)?;
            if s.starts_with("SHA256:") && s.len() > 30 {
                Ok(Some(s))
            } else {
                Err(Error::HostKeyChanged)
            }
        }
        _ => Err(Error::Local),
    }
}
fn remember(path: &Path, seen: &str) -> Result<()> {
    match pin(path)? {
        Some(old) if old == seen => Ok(()),
        Some(_) => Err(Error::HostKeyChanged),
        None => {
            let mut file = fs::File::create_new(path).map_err(|_| Error::Local)?;
            file.write_all(seen.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|_| Error::Local)
        }
    }
}
struct Session {
    runtime: Runtime,
    client: client::Handle<Host>,
    fingerprint: String,
    dir: PathBuf,
}
async fn login(
    ip: Ipv4Addr,
    expected: Option<String>,
    key: Arc<PrivateKey>,
) -> Result<(client::Handle<Host>, String)> {
    let observed = Arc::new(Mutex::new(None));
    let handler = Host {
        expected,
        observed: observed.clone(),
    };
    let mut config = client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        ..Default::default()
    };
    config
        .preferred
        .key
        .to_mut()
        .retain(|alg| !matches!(alg, Algorithm::Rsa { hash: None }));
    config
        .preferred
        .kex
        .to_mut()
        .retain(|k| !k.as_ref().contains("sha1"));
    config
        .preferred
        .mac
        .to_mut()
        .retain(|m| !m.as_ref().contains("sha1"));
    let mut client = client::connect(Arc::new(config), (ip, 22), handler)
        .await
        .map_err(|e| match e {
            russh::Error::UnknownKey => Error::HostKeyChanged,
            russh::Error::IO(_) => Error::Unreachable,
            _ => Error::Ssh,
        })?;
    let hash = match client
        .best_supported_rsa_hash()
        .await
        .map_err(|_| Error::Ssh)?
        .flatten()
    {
        Some(h @ (HashAlg::Sha256 | HashAlg::Sha512)) => h,
        _ => return Err(Error::Ssh),
    };
    let auth = client
        .authenticate_publickey("steamos", PrivateKeyWithHashAlg::new(key, Some(hash)))
        .await
        .map_err(|_| Error::Ssh)?;
    if !auth.success() {
        return Err(Error::Ssh);
    }
    let seen = observed
        .lock()
        .map_err(|_| Error::Ssh)?
        .clone()
        .ok_or(Error::HostKeyChanged)?;
    Ok((client, seen))
}
impl Session {
    fn open(
        ip: Ipv4Addr,
        dir: &Path,
        key: &OneTime,
        rt: Runtime,
        expected: Option<String>,
    ) -> Result<Self> {
        let (client, fingerprint) = rt.block_on(async {
            for i in 0..5 {
                match timeout(
                    Duration::from_secs(10),
                    login(ip, expected.clone(), key.key.clone()),
                )
                .await
                {
                    Ok(Err(Error::Unreachable)) if i < 4 => {
                        tokio::time::sleep(Duration::from_millis(500)).await
                    }
                    result => return result.map_err(|_| Error::Ssh)?,
                }
            }
            Err(Error::Ssh)
        })?;
        Ok(Self {
            runtime: rt,
            client,
            fingerprint,
            dir: dir.into(),
        })
    }
    async fn execute(
        &self,
        script: &str,
        input: Option<&[u8]>,
        path: Option<&Path>,
        limit: usize,
    ) -> Result<CommandOutput> {
        let mut ch = self
            .client
            .channel_open_session()
            .await
            .map_err(|_| Error::Ssh)?;
        ch.exec(true, script).await.map_err(|_| Error::Ssh)?;
        if let Some(bytes) = input {
            ch.data(bytes).await.map_err(|_| Error::Ssh)?;
        }
        if let Some(path) = path {
            let mut f = fs::File::open(path).map_err(|_| Error::Local)?;
            let mut buf = [0; 32768];
            loop {
                let n = f.read(&mut buf).map_err(|_| Error::Local)?;
                if n == 0 {
                    break;
                }
                ch.data(&buf[..n]).await.map_err(|_| Error::Ssh)?;
            }
        }
        ch.eof().await.map_err(|_| Error::Ssh)?;
        let mut stdout = Zeroizing::new(Vec::with_capacity(limit));
        let mut code = None;
        let mut stderr = 0;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if data.len() > limit - stdout.len() {
                        return Err(Error::BadResponse);
                    }
                    stdout.extend_from_slice(&data)
                }
                ChannelMsg::ExtendedData { data, .. } => {
                    stderr += data.len();
                    if stderr > 65536 {
                        return Err(Error::BadResponse);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } if code.is_none() => {
                    code = Some(i32::try_from(exit_status).map_err(|_| Error::BadResponse)?)
                }
                ChannelMsg::ExitSignal { .. }
                | ChannelMsg::Failure
                | ChannelMsg::ExitStatus { .. } => return Err(Error::Ssh),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        if code.is_none() {
            return Err(Error::Ssh);
        }
        Ok(CommandOutput {
            exit_code: code,
            stdout,
        })
    }
    fn command(
        &self,
        script: &str,
        input: Option<&[u8]>,
        path: Option<&Path>,
        limit: usize,
    ) -> Result<CommandOutput> {
        let seconds = if path.is_some() || script.contains(" install --bundle") {
            300
        } else {
            15
        };
        self.runtime.block_on(async {
            timeout(
                Duration::from_secs(seconds),
                self.execute(script, input, path, limit),
            )
            .await
            .map_err(|_| Error::Ssh)?
        })
    }
    fn cleanup(&self, key: &OneTime) -> bool {
        // Only constant program text is passed through the shell.
        const CLEAN: &str = concat!("python3 -B -c '", include_str!("revoke.py"), "'");
        let data = Zeroizing::new(serde_json::json!([key.blob, key.tag]).to_string());
        self.command(CLEAN, Some(data.as_bytes()), None, 128)
            .is_ok_and(|r| r.exit_code == Some(0) && r.stdout.as_slice() == b"removed\n")
    }
}
impl Remote for Session {
    fn run(
        &self,
        script: &str,
        input: Option<&[u8]>,
        limit: usize,
    ) -> frame_adb_bridge::Result<CommandOutput> {
        let script=format!("export XDG_RUNTIME_DIR=/run/user/$(id -u); export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus; {script}");
        self.command(&script, input, None, limit)
            .map_err(|_| AdbError::Io("ssh"))
    }
    fn upload(&self, path: &Path, dest: &str) -> frame_adb_bridge::Result<()> {
        if !dest.starts_with("/tmp/frame-adb-deploy.")
            || dest.contains("..")
            || !dest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.-".contains(&b))
        {
            return Err(AdbError::InvalidInput("path"));
        }
        let cmd = format!("umask 077; set -C; cat > {dest}");
        if self
            .command(&cmd, None, Some(path), 256)
            .is_ok_and(|r| r.exit_code == Some(0))
        {
            Ok(())
        } else {
            Err(AdbError::Io("upload"))
        }
    }
    fn via(&self) -> PairedVia {
        PairedVia::LegacySsh
    }
    fn bind_machine(&self, machine: &str) -> frame_adb_bridge::Result<()> {
        remember(&pin_path(&self.dir, machine), &self.fingerprint)
            .map_err(|_| AdbError::InvalidInput("host_key_changed"))
    }
}

fn uncertain(msg: &str) -> String {
    format!("{msg} {UNCLEAN} (cleanup_unconfirmed)")
}
/// Authorize once, execute a bounded operation, and revoke even after failure.
pub fn with_session(
    ip: Ipv4Addr,
    dir: &Path,
    host: &str,
    notify: impl FnOnce(&str),
    operation: impl FnOnce(&dyn Remote) -> std::result::Result<String, String>,
) -> std::result::Result<String, String> {
    let message = |e: Error| e.message().to_owned();
    probe(ip).map_err(message)?;
    let path = pin_path(dir, &ip.to_string());
    let expected = pin(&path).map_err(message)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| message(Error::Local))?;
    let key = OneTime::generate(host).map_err(message)?;
    notify(&key.tag);
    // A truncated response can follow a successful append. In that case
    // authenticate solely to clean up, never to start deployment.
    let registration = match register((ip, 32000).into(), &key.line) {
        Ok(()) => Ok(()),
        Err(e @ (Error::BadResponse | Error::InstallFailed | Error::Uncertain)) => Err(message(e)),
        Err(Error::Declined(detail)) => {
            return Err(format!("头显未批准此次开发主机授权。{detail}"))
        }
        Err(e) => return Err(message(e)),
    };
    let session = Session::open(ip, dir, &key, rt, expected).map_err(|e| {
        uncertain(
            registration
                .as_ref()
                .err()
                .map_or(e.message(), String::as_str),
        )
    })?;
    let result = registration
        .and_then(|()| remember(&path, &session.fingerprint).map_err(message))
        .and_then(|()| operation(&session));
    let cleaned = session.cleanup(&key);
    let _ = session.runtime.block_on(async {
        timeout(
            Duration::from_secs(2),
            session
                .client
                .disconnect(russh::Disconnect::ByApplication, "", ""),
        )
        .await
    });
    finish(result, cleaned)
}
fn finish(
    result: std::result::Result<String, String>,
    cleaned: bool,
) -> std::result::Result<String, String> {
    if cleaned {
        result
    } else {
        Err(uncertain(&result.unwrap_or_else(|e| e)))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_is_part_of_completion() {
        assert!(finish(Ok("已部署".into()), false)
            .unwrap_err()
            .contains("cleanup_unconfirmed"));
        assert!(finish(Err("未安装".into()), false)
            .unwrap_err()
            .contains("未安装"));
        assert_eq!(finish(Ok("已部署".into()), true), Ok("已部署".into()));
    }
    #[test]
    fn dedicated_key_is_one_token_and_3072_bits() {
        let key = OneTime::generate("测试 PC / \n").unwrap();
        assert_eq!(key.line.split(' ').count(), 3);
        assert!(!key.line.contains(['\n', '\r', '\0']));
        assert!(key.line.starts_with("ssh-rsa "));
        assert!(key.tag.is_ascii());
        assert!(russh::keys::PublicKey::from_openssh(&key.line).is_ok());
        let KeypairData::Rsa(rsa) = key.key.key_data() else {
            panic!()
        };
        assert_eq!(rsa.public().key_size(), 3072)
    }
    #[test]
    fn pins_never_silently_change() {
        let path = std::env::temp_dir().join(format!("devkit-{}.pin", std::process::id()));
        let a = format!("SHA256:{}", "a".repeat(43));
        remember(&path, &a).unwrap();
        remember(&path, &a).unwrap();
        assert_eq!(remember(&path, "other"), Err(Error::HostKeyChanged));
        assert_eq!(pin(&path).unwrap(), Some(a));
        fs::remove_file(path).unwrap();
    }
}
