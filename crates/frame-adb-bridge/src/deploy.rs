use crate::devices::valid_usb_serial;
use crate::error::{AdbError, Result};
use crate::exec::AdbExecutor;
use crate::probe::probe_native_frame_host;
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

fn valid_remote_tmp_dir(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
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
    let stage_dir = temp_stage_path()?;
    let (stage, bundle_id, manifest): (_, String, BundleManifest) =
        unpack(archive_path, stage_dir, keys).map_err(|e| map_verify_err(&e))?;
    let archive_sha256 = sha256_file(archive_path)?;

    // 2. Verify physical target is a native Steam Frame Linux ARM64 host.
    on_progress("probing_native_host");
    let host = probe_native_frame_host(exec, serial)?;

    // 3. Create restricted remote temporary directory (umask 077).
    let mktemp_out = exec.run_capture(
        &[
            "-s",
            serial,
            "exec-out",
            "sh",
            "-c",
            "umask 077; mktemp -d \"${TMPDIR:-/tmp}/frame-adb-deploy.XXXXXXXX\"",
        ],
        None,
        1024,
    )?;
    if mktemp_out.exit_code != Some(0) {
        return Err(AdbError::CommandFailed {
            step: "mktemp",
            code: mktemp_out.exit_code,
        });
    }
    let remote_dir = std::str::from_utf8(&mktemp_out.stdout)
        .map_err(|_| AdbError::InvalidInput("remote_dir_utf8"))?
        .trim()
        .to_owned();
    if !valid_remote_tmp_dir(&remote_dir) {
        return Err(AdbError::InvalidInput("remote_dir"));
    }

    let deploy_outcome = (|| -> Result<Option<String>> {
        let remote_archive = format!("{remote_dir}/FrameFingerTuning-ARM64.tar.gz");
        on_progress("pushing_bundle");
        exec.push_file(serial, archive_path, &remote_archive)?;

        let remote_runner = if host.runner_installed {
            "$HOME/.local/share/frame-finger-release/manager/current/frame-task-runner".to_owned()
        } else {
            let local_runner = stage.path().join("manager/frame-task-runner");
            let dst = format!("{remote_dir}/frame-task-runner");
            on_progress("pushing_bootstrap_runner");
            exec.push_file(serial, &local_runner, &dst)?;
            dst
        };

        // Verify pushed archive SHA-256 on the headset before invoking frame-task-runner.
        on_progress("verifying_remote_sha256");
        let sha_cmd = format!("sha256sum \"{remote_archive}\" | awk '{{print $1}}'");
        let sha_out =
            exec.run_capture(&["-s", serial, "exec-out", "sh", "-c", &sha_cmd], None, 512)?;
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

        let exec_cmd = if host.runner_installed {
            format!("exec {remote_runner} install --bundle \"{remote_archive}\"{flags}")
        } else {
            format!(
                "chmod 0700 \"{remote_runner}\" && exec \"{remote_runner}\" install --bundle \"{remote_archive}\"{flags}"
            )
        };

        on_progress("running_task_runner");
        let mut last_task_id = None;
        let rc = exec.run_streaming(
            &["-s", serial, "exec-out", "sh", "-c", &exec_cmd],
            &mut |line| {
                on_progress(line);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(id) = v.get("task_id").and_then(|x| x.as_str()) {
                        last_task_id = Some(id.to_owned());
                    }
                }
            },
        )?;

        if rc != Some(0) {
            return Err(AdbError::CommandFailed {
                step: "task_runner_install",
                code: rc,
            });
        }
        Ok(last_task_id)
    })();

    // Best-effort cleanup of remote temp directory regardless of install outcome.
    let cleanup_cmd = format!("rm -rf -- \"{remote_dir}\"");
    let _ = exec.run_capture(&["-s", serial, "exec-out", "sh", "-c", &cleanup_cmd], None, 256);

    let task_id = deploy_outcome?;
    Ok(DeployResult {
        bundle_id,
        archive_sha256,
        release_ver: manifest.release_ver,
        task_id,
    })
}
