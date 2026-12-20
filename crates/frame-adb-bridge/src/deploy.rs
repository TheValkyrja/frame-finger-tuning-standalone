use crate::devices::valid_usb_serial;
use crate::error::{AdbError, Result};
use crate::exec::AdbExecutor;
use crate::{Remote, Usb};
use frame_protocol::manifest::BundleManifest;
use frame_task_runner::{unpack, Keys};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

#[derive(Debug, Default, Clone, Copy)]
pub struct DeployOptions {
    pub allow_stream_interrupt: bool,
    pub allow_downgrade: bool,
    pub no_restart: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployResult {
    pub bundle_id: String,
    pub archive_sha256: String,
    pub release_ver: String,
    pub task_id: Option<String>,
}

fn temp_stage_path() -> Result<PathBuf> {
    let mut rnd = [0u8; 16];
    SystemRandom::new()
        .fill(&mut rnd)
        .map_err(|_| AdbError::RandomFailed)?;
    let suffix = format!("{:032x}", u128::from_be_bytes(rnd));
    Ok(std::env::temp_dir().join(format!("frame-adb-verify-{suffix}")))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|_| AdbError::Io("open_archive"))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).map_err(|_| AdbError::Io("hash_archive"))?;
    Ok(format!("{:x}", hasher.finalize()))
}

struct Snapshot(PathBuf);
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
impl Snapshot {
    fn capture(src: &Path) -> Result<Self> {
        use std::io::Read;
        let path = temp_stage_path()?;
        let builder = &mut std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|_| AdbError::Io("private_stage"))?;
        let snapshot = Self(path);
        let input = File::open(src).map_err(|_| AdbError::Io("open_archive"))?;
        if !input.metadata().is_ok_and(|m| m.is_file()) {
            return Err(AdbError::InvalidInput("archive"));
        }
        let mut file =
            File::create_new(snapshot.0.join("bundle")).map_err(|_| AdbError::Io("snapshot"))?;
        let max = frame_protocol::manifest::MAX_ARCHIVE_BYTES;
        if io::copy(&mut input.take(max + 1), &mut file).map_err(|_| AdbError::Io("snapshot"))?
            > max
        {
            return Err(AdbError::InvalidInput("archive_size"));
        }
        Ok(snapshot)
    }
}
fn parse_runner_error(output: &[u8]) -> Option<String> {
    for line in std::str::from_utf8(output).ok()?.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(code) = v["error"].as_str().filter(|c| {
                !c.is_empty()
                    && c.len() <= 48
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }) {
                return Some(code.to_owned());
            }
        }
    }
    None
}

fn map_verify_err(err: &io::Error) -> AdbError {
    let reason = match err.to_string().as_str() {
        "signature" => "signature",
        "untrusted_key" => "untrusted_key",
        "manifest" => "manifest",
        "members" => "members",
        "digest" => "digest",
        "payload" | "driver_id" => "driver_payload",
        "type" | "path" | "duplicate" => "unsafe_archive",
        "size" | "total" | "archive" => "archive_bounds",
        _ => "verification_failed",
    };
    AdbError::BundleVerificationFailed(reason)
}

/// Verify the signed ARM64 bundle locally on the PC first, then push and execute
/// `frame-task-runner install` over the explicitly selected physical USB serial.
pub fn deploy_bundle(
    exec: &dyn AdbExecutor,
    serial: &str,
    archive_path: &Path,
    keys: Keys,
    options: DeployOptions,
    on_progress: &mut dyn FnMut(&str),
) -> Result<DeployResult> {
    if !valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }

    // 1. Fail-closed Ed25519 signature + tar + member verification BEFORE any ADB push.
    on_progress("verifying_local_bundle");
    let bundle = VerifiedBundle::open(archive_path, keys)?;
    let usb = Usb::bind(exec, serial)?;
    bundle.deploy(&usb, options, on_progress)
}

/// Keeps the original snapshot and the verified runner alive across preflight.
/// Both transports upload exactly these bytes and require the same receipt.
pub struct VerifiedBundle {
    stage: frame_task_runner::Stage,
    snapshot: Snapshot,
    bundle_id: String,
    manifest: BundleManifest,
    archive_sha256: String,
}
impl VerifiedBundle {
    pub fn open(path: &Path, keys: Keys) -> Result<Self> {
        let snapshot = Snapshot::capture(path)?;
        let file = snapshot.0.join("bundle");
        let (stage, bundle_id, manifest) =
            unpack(&file, snapshot.0.join("verified"), keys).map_err(|e| map_verify_err(&e))?;
        let archive_sha256 = sha256_file(&file)?;
        Ok(Self {
            stage,
            snapshot,
            bundle_id,
            manifest,
            archive_sha256,
        })
    }
    pub fn id(&self) -> &str {
        &self.bundle_id
    }
    pub fn driver_release_id(&self) -> &str {
        &self.manifest.driver_release_id
    }
    pub fn deploy(
        &self,
        exec: &dyn Remote,
        options: DeployOptions,
        on_progress: &mut dyn FnMut(&str),
    ) -> Result<DeployResult> {
        let path = self.snapshot.0.join("bundle");
        let archive_path = path.as_path();
        let Self {
            stage,
            bundle_id,
            manifest,
            archive_sha256,
            ..
        } = self;
        on_progress("probing_native_host");
        let host = crate::remote::native(exec)?;
        if !host.user_bus_ready {
            return Err(AdbError::InvalidInput("user_bus"));
        }
        // Select the name locally. No remote stdout is ever used as a deletion path.
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| AdbError::RandomFailed)?;
        let remote_dir = format!("/tmp/frame-adb-deploy.{:032x}", u128::from_be_bytes(nonce));
        let create = format!("umask 077; mkdir -m 700 -- {remote_dir}");
        let created = exec.run(&create, None, 512)?;
        if created.exit_code != Some(0) {
            return Err(AdbError::CommandFailed {
                step: "mkdir",
                code: created.exit_code,
            });
        }
        let deploy_outcome = (|| -> Result<Option<String>> {
            let remote_archive = format!("{remote_dir}/FrameFingerTuning-ARM64.tar.gz");
            on_progress("pushing_bundle");
            exec.upload(archive_path, &remote_archive)?;

            let remote_runner = if host.runner_installed {
                "$HOME/.local/share/frame-finger-release/manager/current/frame-task-runner"
                    .to_owned()
            } else {
                let local_runner = stage.path().join("manager/frame-task-runner");
                let dst = format!("{remote_dir}/frame-task-runner");
                on_progress("pushing_bootstrap_runner");
                exec.upload(&local_runner, &dst)?;
                let expected = &manifest
                    .files
                    .get("manager/frame-task-runner")
                    .ok_or(AdbError::RemoteHashMismatch)?
                    .sha256;
                let check = format!("sha256sum {dst}");
                let res = exec.run(&check, None, 512)?;
                if res.exit_code != Some(0)
                    || std::str::from_utf8(&res.stdout)
                        .ok()
                        .and_then(|s| s.split_whitespace().next())
                        != Some(expected.as_str())
                {
                    return Err(AdbError::RemoteHashMismatch);
                }
                dst
            };

            // Verify pushed archive SHA-256 on the headset before invoking frame-task-runner.
            on_progress("verifying_remote_sha256");
            let sha_cmd = format!("sha256sum \"{remote_archive}\" | awk '{{print $1}}'");
            let sha_out = exec.run(&sha_cmd, None, 512)?;
            if sha_out.exit_code != Some(0) {
                return Err(AdbError::CommandFailed {
                    step: "remote_sha256",
                    code: sha_out.exit_code,
                });
            }
            let remote_sha = std::str::from_utf8(&sha_out.stdout)
                .map_err(|_| AdbError::RemoteHashMismatch)?
                .trim();
            if remote_sha != archive_sha256 {
                return Err(AdbError::RemoteHashMismatch);
            }

            let mut flags = String::new();
            if options.allow_stream_interrupt {
                flags.push_str(" --allow-stream-interrupt");
            }
            if options.allow_downgrade {
                flags.push_str(" --allow-downgrade");
            }
            if options.no_restart {
                flags.push_str(" --no-restart");
            }

            let err_file = format!("{remote_dir}/runner.err");
            let exec_cmd = if host.runner_installed {
                format!(
                    "\"{remote_runner}\" install --bundle \"{remote_archive}\"{flags} 2>\"{err_file}\"; rc=$?; if [ \"$rc\" -ne 0 ]; then cat \"{err_file}\" 2>/dev/null; fi; exit \"$rc\""
                )
            } else {
                format!(
                    "chmod 0700 \"{remote_runner}\" && (\"{remote_runner}\" install --bundle \"{remote_archive}\"{flags} 2>\"{err_file}\"; rc=$?; if [ \"$rc\" -ne 0 ]; then cat \"{err_file}\" 2>/dev/null; fi; exit \"$rc\")"
                )
            };

            on_progress("running_task_runner");
            let mut output = Vec::new();
            let rc = exec.run_install(&exec_cmd, &mut |line| {
                output.extend_from_slice(line.as_bytes());
                output.push(b'\n');
            })?;

            if rc != Some(0) {
                if let Some(code) = parse_runner_error(&output) {
                    return Err(AdbError::TaskRunnerRejected(code));
                }
                return Err(AdbError::CommandFailed {
                    step: "task_runner_install",
                    code: rc,
                });
            }
            frame_protocol::task::TaskReceipt::committed(rc, &output, bundle_id)
                .map(Some)
                .ok_or(AdbError::InvalidInput("uncommitted_task"))
        })();

        // Best-effort cleanup of remote temp directory regardless of install outcome.
        let cleanup_cmd = format!("rm -f -- {remote_dir}/FrameFingerTuning-ARM64.tar.gz {remote_dir}/frame-task-runner {remote_dir}/runner.err && rmdir -- {remote_dir}");
        let _ = exec.run(&cleanup_cmd, None, 256);

        let task_id = deploy_outcome?;
        Ok(DeployResult {
            bundle_id: bundle_id.clone(),
            archive_sha256: archive_sha256.clone(),
            release_ver: manifest.release_ver.clone(),
            task_id,
        })
    }
}
