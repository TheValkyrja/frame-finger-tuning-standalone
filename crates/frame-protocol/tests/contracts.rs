use frame_protocol::{ipc::*, manifest::*, pairing::*, peer::*, task::*};
use serde_json::{json, Value};

fn peer() -> Value {
    json!({"version":2,"id":"a1".repeat(16),"key":vec![0;32],"cert_der":vec![0;129],
        "port":1024,"protocol_hint":"fca2","paired_via":"usb_adb","hostname":"frame.local"})
}
fn read_peer(value: &Value) -> frame_protocol::Result<PeerConfigV2> {
    PeerConfigV2::from_json_bytes(&serde_json::to_vec(value).unwrap())
}
#[test]
fn unplugged_usb_and_legacy_migration() {
    let mut v = peer();
    let p = read_peer(&v).unwrap();
    assert_eq!(p.protocol_hint, ProtocolHint::Fca2);
    assert_eq!(p.paired_via, PairedVia::UsbAdb);
    assert!(p.host_cache.is_none());
    v["host_cache"] = Value::Null;
    assert!(p == read_peer(&v).unwrap());
    let legacy =
        json!({"id":v["id"],"key":v["key"],"cert":v["cert_der"],"port":65535,"host":"10.0.0.1"});
    let old = read_peer(&legacy).unwrap();
    assert_eq!(old.protocol_hint, ProtocolHint::Fca1);
    assert_eq!(old.paired_via, PairedVia::LegacySsh);
    assert_eq!(old.host_cache.unwrap().octets(), [10, 0, 0, 1]);
    assert_eq!(old.version, 2);
    assert!(old.cert_der == p.cert_der);
    let mut bad = legacy;
    bad["version"] = json!(2);
    assert!(read_peer(&bad).is_err());
    bad.as_object_mut().unwrap().remove("version");
    bad.as_object_mut().unwrap().remove("host");
    assert!(read_peer(&bad).is_err());
}

#[test]
fn usb_handoff_can_wipe_the_peer_record() {
    use zeroize::{Zeroize, Zeroizing};
    let mut p = Zeroizing::new(read_peer(&peer()).unwrap());
    p.key.fill(1);
    p.zeroize();
    assert!(p.key == [0; 32] && p.cert_der.is_empty() && p.id.is_empty());
    assert!(p.validate().is_err());
}
#[test]
fn peer_rejects_malformed_or_public_values() {
    for (field, value) in [
        ("host_cache", json!("127.0.0.1")),
        ("host_cache", json!("203.0.113.7")),
        ("id", json!("A".repeat(32))),
        ("id", json!("a".repeat(31))),
        ("id", json!("g".repeat(32))),
        ("key", json!(vec![0; 31])),
        ("cert_der", json!(vec![0; 128])),
        ("cert_der", json!(vec![0; 8193])),
        ("port", json!(1023)),
        ("port", json!(65536)),
        ("hostname", json!("a.b.local")),
        ("hostname", json!("-bad.local")),
        ("protocol_hint", json!("auto")),
        ("version", json!(3)),
    ] {
        let mut v = peer();
        v[field] = value;
        assert!(read_peer(&v).is_err(), "{field}");
    }
}

#[test]
fn canonical_python_digest() {
    let data = r#"{"z":"last","手":"👋","a":"first"}"#;
    assert_eq!(
        canonical_driver_release_id(data.as_bytes()).unwrap(),
        "d06a8fb2feb661892e4e7052390692c273efc4a585a70de3cab95ca2367b69a7"
    );
    assert!(canonical_driver_release_id(br#"{"a":"1","a":"2"}"#).is_err());
}
#[test]
fn signed_file_map() {
    let m = json!({"schema_ver":1,"project":PROJECT,"release_ver":"0.7.0","release_seq":700,
        "arch":"aarch64","driver_release_id":"a".repeat(64),"total_bytes":3,"key_id":TRUSTED_KEY_IDS[0],
        "files":{"driver/payload.json":{"sha256":"b".repeat(64),"size":3,"mode":420}}});
    let parse = |v: &Value| BundleManifest::from_json_bytes(v.to_string().as_bytes());
    assert!(parse(&m).is_ok());
    for (key, value) in [
        ("schema_ver", json!(2)),
        ("arch", json!("x86_64")),
        ("release_ver", json!("v0")),
        ("total_bytes", json!(4)),
        ("key_id", json!("unknown")),
        ("project", json!("foreign")),
    ] {
        let mut bad = m.clone();
        bad[key] = value;
        assert!(parse(&bad).is_err());
    }
    for path in [
        "../",
        "/etc/passwd",
        r"a\b",
        "",
        "driver/../x",
        "a\0b",
        "a//b",
        "C:/file",
        "driver/./x",
    ] {
        assert!(validate_path(path).is_err());
        let mut bad = m.clone();
        bad["files"] = json!({(path):m["files"]["driver/payload.json"]});
        assert!(parse(&bad).is_err());
    }
    assert!(validate_paths(["driver/file", "driver/file"]).is_err());
    let repeated = m.to_string().replace(
        "\"driver/payload.json\":",
        &format!(
            "\"driver/payload.json\":{},\"driver/\\u0070ayload.json\":",
            m["files"]["driver/payload.json"]
        ),
    );
    assert!(BundleManifest::from_json_bytes(repeated.as_bytes()).is_err());
    let mut huge = m.clone();
    huge["files"]["driver/payload.json"]["size"] = json!(MAX_FILE_BYTES + 1);
    huge["total_bytes"] = json!(MAX_FILE_BYTES + 1);
    assert!(parse(&huge).is_err());
}

#[test]
fn pairing_hashes_match_independent_vectors() {
    // Synthetic ascending counters, not captured pairing material.
    let sid = std::array::from_fn(|i| i as u8);
    let peer = std::array::from_fn(|i| 16 + i as u8);
    let a = std::array::from_fn(|i| 32 + i as u8);
    let b = std::array::from_fn(|i| 64 + i as u8);
    let cert = [1, 2, 3];
    let hex = |data: [u8; 32]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(compute_commit(&sid, &cert, &a, &peer, "测A").unwrap()),
        "5e0bb085e2be400c9721f84f5209d89108656e363ffcbbee2a5d943110bdae4d"
    );
    assert_eq!(
        hex(compute_transcript(&sid, &cert, &peer, "测A", "Frame", &a, &b).unwrap()),
        "8b3da06ba1c37a486cc5e58be5d7c680eb0e240da422b0d95322625317d9de1e"
    );
    assert_eq!(format_sas_from_bytes(1_042_819u32.to_be_bytes()), "042819");
}

fn wire(v: Value) -> Vec<u8> {
    let b = v.to_string();
    [(b.len() as u32).to_be_bytes().as_slice(), b.as_bytes()].concat()
}
#[test]
fn pairing_messages_and_limits() {
    let id = "1".repeat(32);
    let field = "a".repeat(64);
    for msg in [
        json!({"type":"FCP1_START","role":"pc","proto_ver":2,"pc_name":"测试","peer_id":id}),
        json!({"type":"FCP1_COMMIT","role":"frame","proto_ver":2,"frame_name":"Frame","commit":field,"session_id":id}),
        json!({"type":"FCP1_PC_NONCE","session_id":id,"pc_nonce":field}),
        json!({"type":"FCP1_REVEAL","session_id":id,"frame_nonce":field}),
        json!({"type":"FCP1_PC_CONFIRM","session_id":id,"mac_pc":field}),
        json!({"type":"FCP1_GRANT","session_id":id,"key":field,"stream_port":1024,"hostname":"frame.local","mac_frame":field}),
        json!({"type":"FCP1_PERSISTED","session_id":id,"mac_ack":field}),
        json!({"type":"FCP1_DONE","session_id":id}),
        json!({"type":"FCP1_ABORT","reason":"timeout"}),
    ] {
        let parsed = decode_frame(&wire(msg.clone())).unwrap();
        let encoded = encode_frame(&parsed).unwrap();
        assert!(parsed == decode_frame(&encoded).unwrap());
        assert!(msg == serde_json::from_slice::<Value>(&encoded[4..]).unwrap());
    }
    for value in ["G".repeat(64), "A".repeat(64), "a".repeat(63)] {
        assert!(decode_frame(&wire(
            json!({"type":"FCP1_REVEAL","session_id":id,"frame_nonce":value})
        ))
        .is_err());
    }
    for name in ["".to_string(), "测".repeat(22), "bad\nname".into()] {
        assert!(decode_frame(&wire(
            json!({"type":"FCP1_START","role":"pc","proto_ver":2,"pc_name":name,"peer_id":id})
        ))
        .is_err());
    }
    let mut b = wire(json!({"type":"FCP1_DONE","session_id":id}));
    b.resize(4 + 16384, b' ');
    b[..4].copy_from_slice(&16384u32.to_be_bytes());
    assert!(decode_frame(&b).is_ok());
    b.push(b' ');
    assert!(decode_frame(&b).is_err());
    b[..4].copy_from_slice(&16385u32.to_be_bytes());
    assert!(decode_frame(&b).is_err());
    assert!(decode_frame(&[0; 3]).is_err());
}

#[test]
fn task_names_and_generation() {
    let record = json!({"schema_ver":1,"task_id":"20261218T143000Z-a1b2c3d4","action":"upgrade",
        "phase":"restarting_steamvr","status":"running","created_unix_ms":1,"updated_unix_ms":2,
        "source_bundle_id":"a".repeat(64),"previous_bundle_id":null,"backup_dir":"test",
        "preserve_disabled":true,"allow_stream_interrupt":false,"error_code":null,
        "steps":[{"name":"verify_bundle","code":0,"elapsed_ms":120,"reason":"ok"}]});
    let task: TaskRecord = serde_json::from_value(record.clone()).unwrap();
    assert_eq!(task.phase, TaskPhase::RestartingSteamvr);
    assert_eq!(record, serde_json::to_value(task).unwrap());
    let state: GenerationState = serde_json::from_value(
        json!({"current":"a".repeat(64),"previous":null,"first_install":true}),
    )
    .unwrap();
    assert!(state.first_install);
    assert_eq!(CALIBRATION_FILES.len(), 10);
    assert!(CALIBRATION_FILES.contains(&"spread.txt"));
    assert!(CALIBRATION_FILES.contains(&"spread-mode.txt"));
    assert!(CALIBRATION_FILES.contains(&"spread-deadzone.txt"));
    assert!(CALIBRATION_PROJECTS.contains(&PROJECT));
}
#[test]
fn ipc_lines_and_staleness() {
    let request = RelayIpcRequest::OpenPairing {
        ttl_secs: 120,
        allow_replace: false,
    };
    let line = request.encode_line().unwrap();
    assert_eq!(
        line,
        b"{\"cmd\":\"open_pairing\",\"ttl_secs\":120,\"allow_replace\":false}\n"
    );
    assert!(request == RelayIpcRequest::decode_line(&line).unwrap());
    assert!(RelayIpcRequest::decode_line(&line[..line.len() - 1]).is_err());
    assert!(RelayIpcRequest::decode_line(&line.repeat(2)).is_err());
    assert!(RelayIpcRequest::decode_line(&[b'\n'; 8193]).is_err());
    assert!(
        RelayIpcRequest::decode_line(b"{\"cmd\":\"revoke_peer\",\"peer_id\":\"../\"}\n").is_err()
    );
    let reply = RelayIpcResponse::PairingOpened { port: 45678 };
    assert!(reply == RelayIpcResponse::decode_line(&reply.encode_line().unwrap()).unwrap());
    let mut status = RelayStatusSnapshot {
        streaming: false,
        peer_id: None,
        pc_name: None,
        paused: false,
        pairing_open: false,
        remaining_secs: 0,
        pending: None,
        telemetry: None,
        telemetry_age_ms: None,
        telemetry_stale: true,
    };
    let mut b = [0; 36];
    b[..4].copy_from_slice(b"FCT1");
    for age in [1500, 1501] {
        status.set_telemetry(Some((
            frame_protocol::stream::Fct1Telemetry::decode(&b).unwrap(),
            age,
        )));
        assert_eq!(status.telemetry_stale, age > 1500);
    }
    status.set_telemetry(None);
    assert!(status.telemetry_stale);
}
