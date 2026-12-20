use crate::{
    discovery::{resolve_candidates, DiscoverySources},
    interpolate::{blend, pump, InterpolatorStats, Packet, PumpInput, Queue, DELAY, PERIOD},
    session::{run_tls_session, SessionError},
    telemetry::{DriverSnapshot, DriverStatusReader, TelemetryCollector},
};
use frame_protocol::{
    peer::{PairedVia, PeerConfigV2, ProtocolHint},
    stream::{
        ControlOpcode, DriverState, Fca1Hello, Fca2Hello, Fcc1Control, Fcs2UdpEnvelope,
        Fct1Telemetry, CAP_CONTROL_FCC1, CAP_TELEMETRY_FCT1, FC01_LEN, FCA1_ACK, FCS2_LEN,
        FCT1_LEN,
    },
};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

fn read_f32(p: &Packet, k: usize) -> f32 {
    f32::from_le_bytes(p[k..k + 4].try_into().unwrap())
}

fn put_f32(p: &mut Packet, k: usize, v: f32) {
    p[k..k + 4].copy_from_slice(&v.to_le_bytes());
}

fn hand(v: f32) -> Packet {
    let mut p = [0u8; FC01_LEN];
    p[..6].copy_from_slice(b"FC01\x09\x03");
    for i in 0..62 {
        let k = 8 + 32 * i;
        put_f32(&mut p, k, v);
        put_f32(&mut p, k + 16, 1.0);
    }
    p
}

// ---------- Original interpolate.rs 7 regression tests ----------

#[test]
fn coalesced_frames_preserve_capture_spacing_across_wrap() {
    let mut q = Queue::default();
    let start = Instant::now();
    for (at, stamp, value) in [(0, 65530u16, 0.0), (20, 5, 0.5), (20, 15, 1.0)] {
        let mut p = hand(value);
        p[6..8].copy_from_slice(&stamp.to_le_bytes());
        q.push(start + Duration::from_millis(at), p);
    }
    let y = q
        .sample(start + DELAY + Duration::from_millis(10))
        .unwrap()
        .0;
    assert!((read_f32(&y, 8) - 0.5).abs() < 0.01);
    assert!(q.sample(start + Duration::from_millis(96)).is_none());
}

#[test]
fn step_and_single_hand_are_not_blended_with_old_data() {
    let mut q = Queue::default();
    let t = Instant::now();
    q.push(t, hand(1.0));
    let mut new = hand(0.2);
    new[5] = 1;
    q.push(t + PERIOD, new);
    assert_eq!(q.sample(t + PERIOD).unwrap(), (new, false));
}

#[test]
fn jittered_linear_motion() {
    let t = Instant::now();
    let mut q = Queue::default();
    let mut next = 0u64;
    let mut worst = 0.0f32;
    let mut repeated = 0;
    let mut last = -1.0f32;
    for ms in (0..1000u64).step_by(10) {
        while next + [0, 14, 3, 6, 0, 11, 1][next as usize / 10 % 7] <= ms {
            let at = next + [0, 14, 3, 6, 0, 11, 1][next as usize / 10 % 7];
            let mut frame = hand(next as f32 / 1000.0);
            frame[6..8].copy_from_slice(&((next + 1) as u16).to_le_bytes());
            q.push(t + Duration::from_millis(at), frame);
            next += 10;
        }
        let sample = q.sample(t + Duration::from_millis(ms)).unwrap().0;
        let actual = read_f32(&sample, 8);
        if ms >= 40 {
            assert!(actual >= last);
            if actual == last {
                repeated += 1;
            }
            worst = worst.max((actual - (ms as f32 - 18.0) / 1000.0).abs());
        }
        last = actual;
    }
    assert!(
        worst < 0.009 && repeated == 0,
        "worst={worst}, repeated={repeated}"
    );
}

#[test]
fn opposite_signs() {
    let a = hand(0.0);
    let mut b = hand(1.0);
    put_f32(&mut b, 24, -1.0);
    let c = blend(&a, &b, 0.5);
    assert_eq!(read_f32(&c, 8), 0.5);
    assert_eq!(read_f32(&c, 24), 1.0);
}

#[test]
fn rotation() {
    let a = hand(0.0);
    let mut b = hand(1.0);
    put_f32(&mut b, 24, 0.0);
    put_f32(&mut b, 28, 1.0);
    let c = blend(&a, &b, 0.5);
    assert!((read_f32(&c, 24) - 0.70710677).abs() < 0.0001);
    assert_eq!(read_f32(&c, 24), read_f32(&c, 28));
}

#[test]
fn gap_and_disconnect() {
    let mut q = Queue::default();
    let s = Instant::now();
    let t = |ms| s + Duration::from_millis(ms);
    q.push(s, hand(0.0));
    q.push(t(20), hand(1.0));
    let (v, m) = q.sample(t(28)).unwrap();
    assert!(m);
    assert!((read_f32(&v, 8) - 0.5).abs() < 0.00001);
    assert!(q.sample(t(97)).is_none());
    q.push(t(100), hand(1.0));
    let mut stop = hand(0.0);
    stop[5] = 0;
    q.push(t(101), stop);
    assert_eq!(q.sample(t(102)).unwrap().0[5], 0);
}

#[test]
fn resample_60_to_100() {
    let mut q = Queue::default();
    let t = Instant::now();
    let mut next = 0u64;
    let mut samples = 0;
    let mut mixed = 0;
    for ms in (0..1000u64).step_by(10) {
        while next * 1000 <= ms * 60 {
            q.push(
                t + Duration::from_micros(next * 1_000_000 / 60),
                hand(next as f32 / 60.0),
            );
            next += 1;
        }
        if let Some((_, m)) = q.sample(t + Duration::from_millis(ms)) {
            samples += 1;
            mixed += usize::from(m);
        }
    }
    assert_eq!(samples, 100);
    assert!(mixed > 50);
}

// ---------- Discovery & peer.bin v1/v2 tests ----------

struct MockDiscovery {
    log_tail: Option<String>,
    dns: Vec<(String, Vec<Ipv4Addr>)>,
}

impl DiscoverySources for MockDiscovery {
    fn remote_connections_tail(&self) -> Option<String> {
        self.log_tail.clone()
    }
    fn resolve_hostname(&self, hostname: &str, _port: u16) -> Vec<Ipv4Addr> {
        self.dns
            .iter()
            .find(|(k, _)| k == hostname)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
}

#[test]
fn unplugged_usb_discovery_respects_priority_and_filters_public_ips() {
    let peer = PeerConfigV2 {
        version: 2,
        id: "a1".repeat(16),
        key: [9; 32],
        cert_der: vec![0x30; 200],
        port: 43521,
        hostname: Some("my-frame.local".into()),
        host_cache: None,
        protocol_hint: ProtocolHint::Fca2,
        paired_via: PairedVia::UsbAdb,
    };
    let src = MockDiscovery {
        log_tail: Some(
            "[2026-12-19 00:00:01] Received broadcast message from client 1 (Steam Frame): 8.8.8.8:27036\n\
             [2026-12-19 00:00:02] Received broadcast message from client 2 (Steam Frame): 192.168.10.20:27036\n"
                .into(),
        ),
        dns: vec![(
            "my-frame.local".into(),
            vec![
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 55),
                Ipv4Addr::new(1, 1, 1, 1),
            ],
        )],
    };

    let list = resolve_candidates(&peer, &src, None, true);
    assert_eq!(
        list,
        vec![
            SocketAddr::from((Ipv4Addr::new(192, 168, 10, 20), 43521)),
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 55), 43521)),
        ]
    );
}

// ---------- FCC1 Pause/Resume zero-residue test ----------

#[test]
fn pause_clears_queue_emits_empty_fcs2_and_drops_inflight_frames() {
    let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    recv_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
    dst.connect(recv_sock.local_addr().unwrap()).unwrap();
    let token = [0x42u8; 16];
    let stats = Arc::new(Mutex::new(InterpolatorStats::default()));
    let (tx, rx) = mpsc::sync_channel::<PumpInput>(32);

    let stats_c = stats.clone();
    let handle = thread::spawn(move || pump(rx, dst, token, stats_c, None));

    // Feed live frames.
    for i in 0..4 {
        let mut f = hand(0.5);
        f[6..8].copy_from_slice(&((i + 1) as u16).to_le_bytes());
        tx.send(PumpInput::Frame(Instant::now(), Box::new(f)))
            .unwrap();
        thread::sleep(Duration::from_millis(12));
    }

    // Drain active packets, then trigger Pause.
    let mut buf = [0u8; FCS2_LEN];
    let mut saw_active = false;
    for _ in 0..10 {
        if let Ok(n) = recv_sock.recv(&mut buf) {
            let env = Fcs2UdpEnvelope::decode(&buf[..n], &token).unwrap();
            if env.payload[5] == 3 {
                saw_active = true;
                break;
            }
        }
    }
    assert!(saw_active);

    tx.send(PumpInput::Pause).unwrap();
    // Send in-flight frames while paused; they MUST be ignored.
    for _ in 0..3 {
        tx.send(PumpInput::Frame(Instant::now(), Box::new(hand(0.9))))
            .unwrap();
    }

    let mut saw_empty_after_pause = false;
    for _ in 0..20 {
        if let Ok(n) = recv_sock.recv(&mut buf) {
            let env = Fcs2UdpEnvelope::decode(&buf[..n], &token).unwrap();
            if env.payload[4] == 0 && env.payload[5] == 0 {
                saw_empty_after_pause = true;
                break;
            }
        }
    }
    assert!(saw_empty_after_pause);
    assert!(stats.lock().unwrap().paused_ack);

    // Resume and feed a new frame: must output active hands again.
    tx.send(PumpInput::Resume).unwrap();
    for i in 10..15 {
        let mut f = hand(0.25);
        f[6..8].copy_from_slice(&(i as u16).to_le_bytes());
        tx.send(PumpInput::Frame(Instant::now(), Box::new(f)))
            .unwrap();
        thread::sleep(Duration::from_millis(12));
    }
    let mut saw_resumed = false;
    for _ in 0..20 {
        if let Ok(n) = recv_sock.recv(&mut buf) {
            let env = Fcs2UdpEnvelope::decode(&buf[..n], &token).unwrap();
            if env.payload[5] == 3 {
                saw_resumed = true;
                break;
            }
        }
    }
    assert!(saw_resumed);
    drop(tx);
    handle.join().unwrap().unwrap();
}

// ---------- FCT1 Telemetry honesty tests ----------

struct MockStatus(Mutex<Option<DriverSnapshot>>);
impl DriverStatusReader for MockStatus {
    fn read_status(&self) -> Option<DriverSnapshot> {
        self.0.lock().unwrap().clone()
    }
}

#[test]
fn fct1_telemetry_separates_output_hz_from_driver_submission_and_stale_status() {
    let reader = MockStatus(Mutex::new(Some(DriverSnapshot {
        age: Duration::from_millis(100),
        body: "pid=77 ready received=3 synced=3 submitted=[100, 100]\n".into(),
    })));
    let mut collector = TelemetryCollector::new(Some(77), "2.9.6".into());
    let t0 = Instant::now();
    let interp = InterpolatorStats {
        input_hz_x10: 900,
        output_hz_x10: 1000,
        missed_window: 0,
        direct_relay: true,
        hands_mask: 3,
        paused_ack: false,
    };

    // Baseline sample.
    let s0 = collector.sample(t0, interp, &reader);
    assert_eq!(s0.driver_state, DriverState::Ready);
    assert_eq!(s0.synced_mask, 0);
    assert_eq!(
        TelemetryCollector::new(None, "2.9.6".into())
            .sample(t0, interp, &reader)
            .driver_state,
        DriverState::WaitingDriver
    );

    // Case 1: DLL stops submitting (submitted=[100, 100] unchanged) while interpolator runs at 100 Hz.
    let s1 = collector.sample(t0 + Duration::from_millis(500), interp, &reader);
    assert_eq!(s1.output_hz_x10, 1000);
    assert_eq!(s1.left_submit_hz_x10, 0);
    assert_eq!(s1.right_submit_hz_x10, 0);
    assert_eq!(s1.synced_mask, 0);

    // Case 2: Only left hand submits (+45 frames in 0.5s -> 90.0 Hz), right hand drops out.
    *reader.0.lock().unwrap() = Some(DriverSnapshot {
        age: Duration::from_millis(50),
        body: "pid=77 ready received=1 synced=1 submitted=[145, 100]\n".into(),
    });
    let s2 = collector.sample(t0 + Duration::from_millis(1000), interp, &reader);
    assert_eq!(s2.received_mask, 1);
    assert_eq!(s2.synced_mask, 1);
    assert_eq!(s2.left_submit_hz_x10, 900);
    assert_eq!(s2.right_submit_hz_x10, 0);

    // Case 3: status.txt stale (> 2s) -> WaitingDriver and zeroed submit rates.
    *reader.0.lock().unwrap() = Some(DriverSnapshot {
        age: Duration::from_secs(3),
        body: "pid=77 ready received=3 synced=3 submitted=[200, 200]\n".into(),
    });
    let s3 = collector.sample(t0 + Duration::from_millis(1500), interp, &reader);
    assert_eq!(s3.driver_state, DriverState::WaitingDriver);
    assert_eq!(s3.received_mask, 0);
    assert_eq!(s3.synced_mask, 0);
    assert_eq!(s3.left_submit_hz_x10, 0);
    assert_eq!(s3.right_submit_hz_x10, 0);
}

// ---------- Strict TLS 1.3 FCA2 no-downgrade & FCA1 compat tests ----------

fn seq_der(x: &[u8]) -> Vec<u8> {
    let mut der = vec![0x30];
    if x.len() > 255 {
        der.push(0x82);
        der.extend((x.len() as u16).to_be_bytes());
    } else if x.len() > 127 {
        der.extend([0x81, x.len() as u8]);
    } else {
        der.push(x.len() as u8);
    }
    der.extend(x);
    der
}

fn make_test_server_identity() -> (Arc<ServerConfig>, Vec<u8>) {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pk = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, pk.as_ref(), &rng).unwrap();
    let sig = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    let cn = b"\x30\x10\x31\x0e\x30\x0c\x06\x03\x55\x04\x03\x0c\x05Frame";
    let dates = b"\x30\x1e\x17\x0d250101000000Z\x17\x0d490101000000Z";
    let spki = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
    let tbs = seq_der(
        &[
            &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
            sig,
            cn,
            dates,
            cn,
            spki,
            key.public_key().as_ref(),
        ]
        .concat(),
    );
    let signed = key.sign(&rng, &tbs).unwrap();
    let leaf = seq_der(
        &[
            &tbs[..],
            sig,
            &[3, signed.as_ref().len() as u8 + 1, 0],
            signed.as_ref(),
        ]
        .concat(),
    );
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let cfg = ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.clone())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pk.as_ref().to_vec())),
        )
        .unwrap();
    (Arc::new(cfg), leaf)
}

#[test]
fn fca2_never_downgrades_on_auth_reject_or_wrong_cert_and_exchanges_fct1() {
    let (srv_cfg, leaf) = make_test_server_identity();
    let (wrong_srv_cfg, _) = make_test_server_identity();

    let peer = PeerConfigV2 {
        version: 2,
        id: "11".repeat(16),
        key: [0x22; 32],
        cert_der: leaf,
        port: 43521,
        hostname: Some("steamframe.local".into()),
        host_cache: None,
        protocol_hint: ProtocolHint::Fca2,
        paired_via: PairedVia::WirelessSas,
    };

    // Subtest A: Wrong cert -> TlsOrCertRejected, zero FCA1 fallback.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(wrong_srv_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut b = [0u8; 4];
        let _ = tls.read(&mut b);
    });
    let client_sock = TcpStream::connect(addr).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect("127.0.0.1:9").unwrap();
    let reader = MockStatus(Mutex::new(None));
    let stop = AtomicBool::new(false);
    let err = run_tls_session(
        client_sock,
        &peer,
        [1; 16],
        udp,
        &reader,
        None,
        "2.9.6",
        &stop,
        |_| {},
        None,
    )
    .unwrap_err();
    assert_eq!(err, SessionError::TlsOrCertRejected);
    srv_thread.join().unwrap();

    // Subtest B: Server rejects FCA2 auth -> AuthRejected, server sees ONLY FCA2 (never FCA1).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg_b = srv_cfg.clone();
    let srv_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(srv_cfg_b).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut hello = [0u8; 64];
        tls.read_exact(&mut hello).unwrap();
        assert_eq!(&hello[..4], b"FCA2");
        // Immediately close without Ack to simulate auth rejection.
    });
    let client_sock = TcpStream::connect(addr).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect("127.0.0.1:9").unwrap();
    let err = run_tls_session(
        client_sock,
        &peer,
        [1; 16],
        udp,
        &reader,
        None,
        "2.9.6",
        &stop,
        |_| {},
        None,
    )
    .unwrap_err();
    assert_eq!(err, SessionError::AuthRejected);
    srv_thread.join().unwrap();

    // Subtest C: Full FCA2 handshake + FCC1 pause + FCT1 telemetry upload.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg_c = srv_cfg.clone();
    let srv_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let conn = ServerConnection::new(srv_cfg_c).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut hbuf = [0u8; 64];
        tls.read_exact(&mut hbuf).unwrap();
        let hello = Fca2Hello::decode(&hbuf).unwrap();
        let ack = hello.negotiate(CAP_CONTROL_FCC1 | CAP_TELEMETRY_FCT1);
        tls.write_all(&ack.encode()).unwrap();
        let ctrl = Fcc1Control {
            opcode: ControlOpcode::PauseSync,
            seq: 1,
            sent_monotonic_ms: 100,
        };
        tls.write_all(&ctrl.encode()).unwrap();
        tls.flush().unwrap();

        let mut fct_buf = [0u8; FCT1_LEN];
        tls.read_exact(&mut fct_buf).unwrap();
        Fct1Telemetry::decode(&fct_buf).unwrap()
    });
    let client_sock = TcpStream::connect(addr).unwrap();
    let udp_recv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp_recv.local_addr().unwrap()).unwrap();
    let stop_c = Arc::new(AtomicBool::new(false));
    let stop_trigger = stop_c.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(700));
        stop_trigger.store(true, Ordering::Relaxed);
    });
    let _ = run_tls_session(
        client_sock,
        &peer,
        [3; 16],
        udp,
        &reader,
        None,
        "2.9.6",
        &stop_c,
        |_| {},
        None,
    );
    let telemetry = srv_thread.join().unwrap();
    assert_eq!(telemetry.steamvr_ver, "2.9.6");

    // Subtest D: Explicit legacy FCA1 peer still interoperates.
    let legacy_peer = PeerConfigV2 {
        version: 2,
        id: peer.id.clone(),
        key: peer.key,
        cert_der: peer.cert_der.clone(),
        port: peer.port,
        hostname: peer.hostname.clone(),
        host_cache: peer.host_cache,
        protocol_hint: ProtocolHint::Fca1,
        paired_via: PairedVia::LegacySsh,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(srv_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut hbuf = [0u8; 52];
        tls.read_exact(&mut hbuf).unwrap();
        let hello = Fca1Hello::decode(&hbuf).unwrap();
        assert_eq!(hello.key, [0x22; 32]);
        tls.write_all(FCA1_ACK).unwrap();
        tls.write_all(&hand(0.4)).unwrap();
        tls.flush().unwrap();
        thread::sleep(Duration::from_millis(120));
    });
    let client_sock = TcpStream::connect(addr).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp_recv.local_addr().unwrap()).unwrap();
    let stop_d = AtomicBool::new(false);
    let mut saw_auth = false;
    let _ = run_tls_session(
        client_sock,
        &legacy_peer,
        [4; 16],
        udp,
        &reader,
        None,
        "2.9.6",
        &stop_d,
        |s| {
            if s == "authenticated" {
                saw_auth = true;
            }
        },
        None,
    );
    assert!(saw_auth);
    srv_thread.join().unwrap();
}
#[test]
fn cached_address_cannot_revive_or_replace_pairing() {
    use crate::store::{update_host_cache, FilePeerStore, PeerStore};
    let dir = std::env::temp_dir().join(format!(
        "pair-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = FilePeerStore::new(&dir);
    let mut old = PeerConfigV2 {
        version: 2,
        id: "ab".repeat(16),
        key: [1; 32],
        cert_der: vec![1; 180],
        port: 43521,
        hostname: None,
        host_cache: None,
        protocol_hint: ProtocolHint::Fca2,
        paired_via: PairedVia::WirelessSas,
    };
    let ip = Ipv4Addr::new(192, 168, 1, 3);
    store.save(&old).unwrap();
    assert!(update_host_cache(&store, &mut old, ip).unwrap());
    old.host_cache = None;
    store.forget().unwrap();
    assert!(!update_host_cache(&store, &mut old, ip).unwrap());
    assert!(store.load().unwrap().is_none());
    let mut next = PeerConfigV2::from_json_bytes(&serde_json::to_vec(&old).unwrap()).unwrap();
    next.key = [2; 32];
    store.save(&next).unwrap();
    assert!(!update_host_cache(&store, &mut old, ip).unwrap());
    assert!(*store.load().unwrap().unwrap() == next);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn fragmented_fc01_does_not_delay_fct1_telemetry() {
    let (srv_cfg, leaf) = make_test_server_identity();
    let peer = PeerConfigV2 {
        version: 2,
        id: "33".repeat(16),
        key: [0x44; 32],
        cert_der: leaf,
        port: 43521,
        hostname: Some("steamframe.local".into()),
        host_cache: None,
        protocol_hint: ProtocolHint::Fca2,
        paired_via: PairedVia::WirelessSas,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();

    let srv_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let conn = ServerConnection::new(srv_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);

        let mut hbuf = [0u8; 64];
        tls.read_exact(&mut hbuf).unwrap();
        let hello = Fca2Hello::decode(&hbuf).unwrap();
        let ack = hello.negotiate(CAP_CONTROL_FCC1 | CAP_TELEMETRY_FCT1);
        tls.write_all(&ack.encode()).unwrap();
        tls.flush().unwrap();

        // First immediate FCT1 telemetry packet right after handshake.
        let mut t1 = [0u8; FCT1_LEN];
        tls.read_exact(&mut t1).unwrap();
        Fct1Telemetry::decode(&t1).unwrap();

        // Send only the first half of an FC01 frame, then wait for the 500 ms FCT1 tick
        // BEFORE sending the second half. Previously read_exact_or_stop blocked up to 3s here!
        let frame = hand(0.6);
        tls.write_all(&frame[..600]).unwrap();
        tls.flush().unwrap();

        let started = Instant::now();
        let mut t2 = [0u8; FCT1_LEN];
        tls.read_exact(&mut t2).unwrap();
        Fct1Telemetry::decode(&t2).unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "500 ms FCT1 tick was delayed by fragmented FC01 read"
        );

        // Now complete the FC01 frame and keep TLS open briefly while stop takes effect.
        tls.write_all(&frame[600..]).unwrap();
        tls.flush().unwrap();
        thread::sleep(Duration::from_millis(80));
        stop_srv.store(true, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(150));
    });

    let client_sock = TcpStream::connect(addr).unwrap();
    let udp_recv = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_recv
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp_recv.local_addr().unwrap()).unwrap();
    let token = [0x99u8; 16];
    let reader = MockStatus(Mutex::new(None));
    let res = run_tls_session(
        client_sock,
        &peer,
        token,
        udp,
        &reader,
        Some(1234),
        "2.9.6",
        &stop,
        |_| {},
        None,
    );
    assert!(res.is_ok(), "session should stop cleanly: {res:?}");
    srv_thread.join().unwrap();

    // Confirm the reassembled fragmented FC01 frame reached UDP with the expected FCS2 token.
    let mut pkt = [0u8; FCS2_LEN];
    let n = udp_recv.recv(&mut pkt).unwrap();
    assert_eq!(n, FCS2_LEN);
    let env = Fcs2UdpEnvelope::decode(&pkt, &token).unwrap();
    assert_eq!(env.session_token, token);
    assert_eq!(env.payload[4], 9);
}
