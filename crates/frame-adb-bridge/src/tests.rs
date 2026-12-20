use super::*;
use flate2::{write::GzEncoder, Compression};
use frame_protocol::manifest::{
    canonical_driver_release_id, BundleFileEntry, BundleManifest, PROJECT, TRUSTED_KEY_IDS,
};
use frame_protocol::peer::{PairedVia, ProtocolHint};
use frame_task_runner::Keys;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::Zeroizing;

const NATIVE_PROBE_OK: &str = "\
os=Linux\n\
arch=aarch64\n\
uid=1000\n\
android_prop=0\n\
getprop=\n\
lepton=0\n\
vrpathreg=1\n\
home=/home/steamos\n\
user_bus=1\n\
runner_installed=1\n";

struct MockExec {
    probe_reply: String,
    probe_exit: Option<i32>,
    pair_reply: Mutex<Option<Vec<u8>>>,
    pair_exit: Option<i32>,
    remote_sha_override: Mutex<Option<String>>,
    pushes: Mutex<Vec<(String, String)>>,
    captured_stdin: Mutex<Option<Vec<u8>>>,
    runner_exit: Option<i32>,
    receipt: String,
    runner_sha: Option<String>,
}

impl Default for MockExec {
    fn default() -> Self {
        Self {
            probe_reply: NATIVE_PROBE_OK.to_owned(),
            probe_exit: Some(0),
            pair_reply: Mutex::new(None),
            pair_exit: Some(0),
            remote_sha_override: Mutex::new(None),
            pushes: Mutex::new(Vec::new()),
            captured_stdin: Mutex::new(None),
            runner_exit: Some(0),
            receipt: String::new(),
            runner_sha: None,
        }
    }
}

impl AdbExecutor for MockExec {
    fn run_capture(
        &self,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        max_stdout: usize,
    ) -> Result<CommandOutput> {
        if let Some(bytes) = stdin_bytes {
            *self.captured_stdin.lock().unwrap() = Some(bytes.to_vec());
        }
        let joined = args.join(" ");
        if args == ["devices", "-l"] {
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(b"SF2026USB001 device usb:1-2 transport_id:17\n".to_vec()),
            });
        }
        assert_eq!(&args[..2], &["-t", "17"]);
        if args[2] == "features" {
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(b"cmd\r\nshell_v2\r\nstat_v2\r\n".to_vec()),
            });
        }
        assert_eq!(&args[2..4], &["shell", "-T"]);
        if joined.contains("uname -s") {
            return Ok(CommandOutput {
                exit_code: self.probe_exit,
                stdout: Zeroizing::new(self.probe_reply.as_bytes().to_vec()),
            });
        }
        if joined.contains("mkdir -m") {
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(b"/tmp/frame-adb-deploy.test123\n".to_vec()),
            });
        }
        if joined.contains("sha256sum") && joined.ends_with("/frame-task-runner") {
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(self.runner_sha.clone().unwrap_or_default().into_bytes()),
            });
        }
        if joined.contains("sha256sum") {
            let sha = self
                .remote_sha_override
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default();
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(format!("{sha}\n").into_bytes()),
            });
        }
        if joined.contains("direct-pair-usb") {
            let body = self.pair_reply.lock().unwrap().clone().unwrap_or_default();
            if body.len() > max_stdout {
                return Err(AdbError::OutputTooLarge);
            }
            return Ok(CommandOutput {
                exit_code: self.pair_exit,
                stdout: Zeroizing::new(body),
            });
        }
        if joined.contains("rmdir --") {
            return Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(Vec::new()),
            });
        }
        Err(AdbError::CommandFailed {
            step: "unexpected_mock_call",
            code: Some(1),
        })
    }

    fn run_streaming(&self, args: &[&str], on_line: &mut dyn FnMut(&str)) -> Result<Option<i32>> {
        let joined = args.join(" ");
        if joined.contains("install --bundle") {
            on_line(&self.receipt);
            return Ok(self.runner_exit);
        }
        Ok(Some(1))
    }

    fn push_file(&self, serial: &str, local_path: &Path, remote_path: &str) -> Result<()> {
        let _ = local_path;
        self.pushes
            .lock()
            .unwrap()
            .push((serial.to_owned(), remote_path.to_owned()));
        Ok(())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn build_signed_bundle(dir: &Path, tamper_sig: bool) -> (PathBuf, Keys, String) {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    let keys = Keys {
        primary: Some(pubkey),
        secondary: None,
    };

    const DRIVER_FILES: [&str; 10] = [
        "frame-finger-settings-beta",
        "driver_frame_finger_standalone.so",
        "frame-release-dashboard",
        "LICENSE",
        "OPENVR-LICENSE",
        "frame-finger-beta-agent.py",
        "frame-standalone-session.py",
        "launch-frame-release.py",
        "stage-frame-release.py",
        "reference.py",
    ];
    let mut files = BTreeMap::new();
    let mut inner = BTreeMap::new();
    for name in DRIVER_FILES {
        let body = format!("sample-{name}").into_bytes();
        inner.insert(name, sha256_hex(&body));
        files.insert(format!("driver/{name}"), body);
    }
    let payload = serde_json::to_vec(&inner).unwrap();
    let driver_rid = canonical_driver_release_id(&payload).unwrap();
    files.insert("driver/payload.json".into(), payload);

    for name in [
        "manager/frame-app",
        "manager/frame-task-runner",
        "manager/frame-tuning-relay",
        "manager/systemd/frame-task-runner.service",
        "manager/systemd/frame-tuning-relay.service",
        "manager/desktop/frame-finger-manager.desktop",
        "manager/desktop/frame-finger-calibration.desktop",
    ] {
        files.insert(
            name.into(),
            b"# Frame Finger\nExec=__EXEC_PATH__\n".to_vec(),
        );
    }

    let manifest = BundleManifest {
        schema_ver: 1,
        project: PROJECT.into(),
        release_ver: "0.7.0".into(),
        release_seq: 700,
        arch: "aarch64".into(),
        driver_release_id: driver_rid,
        total_bytes: files.values().map(|v| v.len() as u64).sum(),
        key_id: TRUSTED_KEY_IDS[0].into(),
        files: files
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    BundleFileEntry {
                        sha256: sha256_hex(v),
                        size: v.len() as u64,
                        mode: 0o755,
                    },
                )
            })
            .collect(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let mut sig = kp.sign(&manifest_bytes).as_ref().to_vec();
    if tamper_sig {
        sig[0] ^= 0xff;
    }

    let archive_path = dir.join(if tamper_sig {
        "tampered.tar.gz"
    } else {
        "valid.tar.gz"
    });
    let mut tar = tar::Builder::new(GzEncoder::new(
        File::create(&archive_path).unwrap(),
        Compression::fast(),
    ));
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("bundle-manifest.json".into(), manifest_bytes),
        ("bundle-manifest.json.sig".into(), sig),
    ];
    entries.extend(files);
    for (name, bytes) in entries {
        let mut h = tar::Header::new_ustar();
        h.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o755);
        h.set_size(bytes.len() as u64);
        h.set_cksum();
        tar.append(&h, &bytes[..]).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();

    let archive_sha = sha256_hex(&fs::read(&archive_path).unwrap());
    (archive_path, keys, archive_sha)
}

#[test]
fn parses_and_filters_network_emulator_unauthorized_and_multi_usb() {
    let sample = "\
List of devices attached
SF2026USB001           device usb:1-2.1 product:frame model:Steam_Frame device:frame transport_id:1
SF2026USB002           device usb:1-2.2 product:frame model:Steam_Frame device:frame transport_id:2
192.168.1.50:5555      device product:frame model:Steam_Frame transport_id:3
adb-SF001._adb-tls-connect._tcp device product:frame transport_id:4
emulator-5554          device product:sdk transport_id:5
SF2026UNAUTH           unauthorized usb:1-3 transport_id:6
SF2026OFFLINE          offline usb:1-4 transport_id:7
";
    let inv = parse_devices_output(sample);
    assert_eq!(inv.eligible.len(), 2);
    assert_eq!(inv.eligible[0].serial, "SF2026USB001");
    assert_eq!(inv.eligible[1].serial, "SF2026USB002");

    assert_eq!(inv.rejected.len(), 5);
    assert_eq!(inv.rejected[0].reason, RejectReason::NetworkAdbRejected);
    assert_eq!(inv.rejected[1].reason, RejectReason::NetworkAdbRejected);
    assert_eq!(inv.rejected[2].reason, RejectReason::NetworkAdbRejected);
    assert_eq!(inv.rejected[3].reason, RejectReason::Unauthorized);
    assert_eq!(inv.rejected[4].reason, RejectReason::Offline);

    for bad in [
        "",
        "-s",
        "192.168.1.50:5555",
        "emulator-5554",
        "abc;id",
        "abc def",
        "abc\nid",
    ] {
        assert!(!valid_usb_serial(bad), "should reject {bad:?}");
    }
    assert!(valid_usb_serial("SF2026USB001"));
}

#[test]
fn distinguishes_native_steam_frame_host_from_lepton_android_and_root() {
    let ok = parse_probe_output(NATIVE_PROBE_OK).unwrap();
    assert_eq!(ok.uid, 1000);
    assert!(ok.user_bus_ready);
    assert!(ok.runner_installed);

    let bad_cases = [
        NATIVE_PROBE_OK.replace("android_prop=0\n", ""),
        NATIVE_PROBE_OK.replace("runner_installed=1\n", ""),
        NATIVE_PROBE_OK.replace("user_bus=1", "user_bus=unknown"),
        NATIVE_PROBE_OK.replace("lepton=0\n", ""),
        NATIVE_PROBE_OK.replace("android_prop=0", "android_prop=1"),
        NATIVE_PROBE_OK.replace("getprop=", "getprop=14"),
        NATIVE_PROBE_OK.replace("lepton=0", "lepton=1"),
        NATIVE_PROBE_OK.replace("arch=aarch64", "arch=x86_64"),
        NATIVE_PROBE_OK.replace("uid=1000", "uid=0"),
        NATIVE_PROBE_OK.replace("vrpathreg=1", "vrpathreg=0"),
    ];
    for case in bad_cases {
        let err = parse_probe_output(&case).unwrap_err();
        assert!(
            matches!(err, AdbError::NotNativeFrameHost { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn tampered_bundle_blocks_before_any_adb_push() {
    let tmp = std::env::temp_dir().join(format!("frame-adb-test-bad-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let (archive, keys, _) = build_signed_bundle(&tmp, true);
    let mock = MockExec::default();
    let mut logs = Vec::new();
    let err = deploy_bundle(
        &mock,
        "SF2026USB001",
        &archive,
        keys,
        DeployOptions::default(),
        &mut |s| logs.push(s.to_owned()),
    )
    .unwrap_err();
    assert!(matches!(err, AdbError::BundleVerificationFailed(_)));
    assert!(mock.pushes.lock().unwrap().is_empty());
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn valid_bundle_deploys_and_streams_task_id() {
    let tmp = std::env::temp_dir().join(format!("frame-adb-test-ok-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let (archive, keys, archive_sha) = build_signed_bundle(&tmp, false);
    let (_guard, id, _) = frame_task_runner::unpack(&archive, tmp.join("check"), keys).unwrap();
    let mut mock=MockExec{receipt:serde_json::json!({"schema_ver":1,"action":"install","task_id":"0123456789abcdef0123456789abcdef","status":"succeeded","phase":"committed","source_bundle_id":id}).to_string(),..Default::default()};
    *mock.remote_sha_override.lock().unwrap() = Some(archive_sha.clone());
    let mut logs = Vec::new();

    let res = deploy_bundle(
        &mock,
        "SF2026USB001",
        &archive,
        keys,
        DeployOptions::default(),
        &mut |s| logs.push(s.to_owned()),
    )
    .unwrap();
    assert_eq!(res.release_ver, "0.7.0");
    assert_eq!(res.archive_sha256, archive_sha);
    assert_eq!(
        res.task_id.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(mock.pushes.lock().unwrap().len(), 1);
    let receipt = mock.receipt.clone();
    let wrong_bundle = receipt.replace(&id, &"0".repeat(64));
    let incomplete = receipt.replace("committed", "verifying");
    for line in [
        &wrong_bundle[..],
        &incomplete[..],
        "",
        r#"{"error":"verification"}"#,
        r#"{"task_id":"0123456789abcdef0123456789abcdef","status":"succeeded"}"#,
    ] {
        mock.receipt = line.into();
        assert!(deploy_bundle(
            &mock,
            "SF2026USB001",
            &archive,
            keys,
            DeployOptions::default(),
            &mut |_| {}
        )
        .is_err());
    }
    mock.receipt = receipt;
    mock.probe_reply = NATIVE_PROBE_OK.replace("runner_installed=1", "runner_installed=0");
    mock.runner_sha = Some("0".repeat(64));
    let deploy = |m: &MockExec| {
        deploy_bundle(
            m,
            "SF2026USB001",
            &archive,
            keys,
            DeployOptions::default(),
            &mut |_| {},
        )
    };
    assert!(matches!(deploy(&mock), Err(AdbError::RemoteHashMismatch)));
    mock.runner_sha = Some(sha256_hex(b"# Frame Finger\nExec=__EXEC_PATH__\n"));
    assert!(deploy(&mock).is_ok());
    mock.runner_exit = Some(1);
    assert!(deploy(&mock).is_err());
    drop(_guard);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn usb_direct_pair_uses_stdin_json_and_never_leaks_key_on_error() {
    let peer_id = "0123456789abcdef0123456789abcdef";
    let secret_key = [0xab_u8; 32];
    let cert_der = vec![0x30_u8; 200];

    let mock = MockExec::default();
    let resp = serde_json::json!({
        "id": peer_id,
        "key": secret_key.to_vec(),
        "cert_der": cert_der,
        "port": 43521,
        "hostname": "steamframe.local"
    });
    *mock.pair_reply.lock().unwrap() = Some(format!("{resp}\n").into_bytes());

    let pc_name = "Alice's \"Gaming\" PC; $(id)";
    let paired = direct_pair_usb(&mock, "SF2026USB001", pc_name, Some(peer_id)).unwrap();
    assert_eq!(paired.version, 2);
    assert_eq!(paired.id, peer_id);
    assert_eq!(paired.key, secret_key);
    assert_eq!(paired.port, 43521);
    assert_eq!(paired.hostname.as_deref(), Some("steamframe.local"));
    assert!(paired.host_cache.is_none());
    assert_eq!(paired.protocol_hint, ProtocolHint::Fca2);
    assert_eq!(paired.paired_via, PairedVia::UsbAdb);

    // Confirm parameters traveled cleanly via stdin JSON rather than shell args.
    let sent = mock.captured_stdin.lock().unwrap().clone().unwrap();
    let sent_val: serde_json::Value = serde_json::from_slice(&sent).unwrap();
    assert_eq!(sent_val["pc_name"], pc_name);
    assert_eq!(sent_val["peer_id"], peer_id);

    // Simulate cable unplug / corrupt output with secret material embedded: error text must not leak it.
    let bad_mock = MockExec {
        pair_reply: Mutex::new(Some(b"CORRUPT_SECRET_DEADBEAF_KEY_MATERIAL".to_vec())),
        ..MockExec::default()
    };
    let err = direct_pair_usb(&bad_mock, "SF2026USB001", "PC", Some(peer_id)).unwrap_err();
    let err_text = format!("{err} {err:?}");
    assert!(!err_text.contains("DEADBEAF"));
    assert!(!err_text.contains("CORRUPT_SECRET"));

    let unplug_mock = MockExec {
        pair_exit: Some(1),
        ..MockExec::default()
    };
    let err2 = direct_pair_usb(&unplug_mock, "SF2026USB001", "PC", Some(peer_id)).unwrap_err();
    assert!(matches!(
        err2,
        AdbError::CommandFailed {
            step: "direct_pair_usb",
            code: Some(1)
        }
    ));
}

#[test]
fn transport_binding_and_local_pairing_never_put_peer_fields_in_argv() {
    struct Endpoint(PairedVia);
    const ID: &str = "0123456789abcdef0123456789abcdef";
    impl Remote for Endpoint {
        fn via(&self) -> PairedVia {
            self.0
        }
        fn upload(&self, _: &Path, _: &str) -> Result<()> {
            panic!()
        }
        fn run(&self, script: &str, input: Option<&[u8]>, _: usize) -> Result<CommandOutput> {
            assert!(!script.contains(ID) && !script.contains("alice-pc"));
            let reply = if script.contains("uname -s") {
                NATIVE_PROBE_OK.to_owned()
            } else {
                let request: serde_json::Value = serde_json::from_slice(input.unwrap()).unwrap();
                assert!(input.unwrap().ends_with(b"\n"));
                if script.contains("direct-pair-local") {
                    assert_eq!(
                        request,
                        serde_json::json!({"pc_name":"alice-pc","peer_id":ID,"paired_via":self.0})
                    );
                    serde_json::json!({"id":ID,"key":vec![7u8;32],"cert_der":vec![0x30;200],"port":43521,"hostname":"frame.local"}).to_string()
                } else if script.contains("revoke-local") {
                    assert_eq!(request, serde_json::json!({"peer_id":ID}));
                    "{\"revoked\":true}\n".into()
                } else {
                    assert!(script.contains("/etc/machine-id"));
                    assert_eq!(request, serde_json::json!({"peer":ID}));
                    serde_json::json!({"machine":"f".repeat(64),"binding":sha256_hex(&[7;32]),"cert":sha256_hex(&[0x30;200])}).to_string()
                }
            };
            Ok(CommandOutput {
                exit_code: Some(0),
                stdout: Zeroizing::new(reply.into_bytes()),
            })
        }
    }
    for via in [PairedVia::UsbAdb, PairedVia::LegacySsh] {
        let transport = Endpoint(via);
        let mut peer = pair_local(&transport, ID, "alice-pc").unwrap();
        assert_eq!(peer.paired_via, via);
        assert_eq!(peer.protocol_hint, ProtocolHint::Fca2);
        assert!(inspect(&transport, Some(&peer)).unwrap().owns_peer);
        peer.key[0] ^= 1;
        assert!(!inspect(&transport, Some(&peer)).unwrap().owns_peer);
        peer.key[0] ^= 1;
        peer.cert_der[0] ^= 1;
        assert!(!inspect(&transport, Some(&peer)).unwrap().owns_peer);
        revoke_local(&transport, ID).unwrap();
    }
}

#[test]
fn runner_rejection_surfaces_stream_error_code() {
    let tmp = std::env::temp_dir().join(format!(
        "frame-adb-stream-err-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let (archive, keys, archive_sha) = build_signed_bundle(&tmp, false);
    let exec = MockExec {
        runner_exit: Some(1),
        receipt: r#"{"error":"stream"}"#.into(),
        ..Default::default()
    };
    *exec.remote_sha_override.lock().unwrap() = Some(archive_sha);

    let err = deploy_bundle(
        &exec,
        "SF2026USB001",
        &archive,
        keys,
        DeployOptions::default(),
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(err, AdbError::TaskRunnerRejected("stream".into()));
    let _ = fs::remove_dir_all(&tmp);
}
