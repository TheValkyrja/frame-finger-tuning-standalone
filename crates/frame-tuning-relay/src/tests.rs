use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
pub(crate) struct Home(pub PathBuf);
impl Home {
    pub fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "relay-{}-{}-{}",
            std::process::id(),
            clock_ms(),
            COUNT.fetch_add(1, SeqCst)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[derive(Default)]
struct Stub {
    link: AtomicBool,
    allow: AtomicBool,
}
impl Host for Stub {
    fn session(&self) -> Option<u32> {
        self.link.load(SeqCst).then_some(42)
    }
    fn permitted(&self, _: Ipv4Addr) -> bool {
        self.allow.load(SeqCst)
    }
    fn driver(&self) -> Driver {
        Driver::default()
    }
    fn uid(&self) -> u32 {
        0
    }
    fn now_ns(&self) -> u64 {
        999_000_000
    }
}
fn hand(ms: u64, mode: u8, side: u8) -> [u8; 1008] {
    let mut b = [side + 1; 1008];
    b[..8].copy_from_slice(&(ms * 1_000_000).to_le_bytes());
    b[8] = mode;
    b[9] = side;
    b
}
#[test]
fn expiration_freeze_and_heartbeat() {
    let mut f = Frames::default();
    f.driver(1);
    f.add(&hand(100, 1, 0), 100_000_000, 7, 7, 1);
    f.add(&hand(110, 1, 1), 110_000_000, 7, 7, 1);
    let p = f.publish(110_000_000, 3).unwrap();
    assert_eq!(p[5], 3);
    assert_eq!(p[8..1000], [1; 992]);
    assert_eq!(p[1000..], [2; 992]);
    assert!(f.publish(144_999_999, 3).is_none());
    let p = f.publish(145_000_000, 3).unwrap();
    assert_eq!(p[5], 2);
    assert_eq!(p[8..1000], [0; 992]);
    assert_eq!(f.publish(155_000_000, 3).unwrap()[5], 0);
    assert!(f.publish(204_999_999, 3).is_none());
    assert_eq!(f.publish(205_000_000, 3).unwrap()[5], 0);
}
#[test]
fn credentials_modes_order_and_restart() {
    let mut f = Frames::default();
    f.driver(5);
    for (stamp, mode, side, uid, pid) in [
        (100, 1, 0, 6, 5),
        (100, 1, 1, 7, 4),
        (101, 1, 0, 7, 5),
        (55, 1, 1, 7, 5),
        (100, 3, 0, 7, 5),
        (100, 0, 0, 7, 5),
        (100, 1, 2, 7, 5),
    ] {
        f.add(&hand(stamp, mode, side), 100_000_000, 7, uid, pid);
    }
    assert_eq!(f.publish(100_000_000, 3).unwrap()[5], 0);
    f.add(&hand(101, 1, 0), 101_000_000, 7, 7, 5);
    f.add(&hand(100, 2, 1), 101_000_000, 7, 7, 5);
    assert_eq!(f.publish(101_000_000, 3).unwrap()[5], 1);
    f.add(&hand(100, 1, 0), 102_000_000, 7, 7, 5);
    assert!(f.publish(102_000_000, 3).is_none());
    f.add(&hand(103, 2, 1), 103_000_000, 7, 7, 5);
    let p = f.publish(103_000_000, 3).unwrap();
    assert_eq!(&p[4..6], &[2, 2]);
    f.driver(6);
    assert_eq!(f.publish(104_000_000, 3).unwrap()[5], 0);
}
fn status(r: &Arc<Relay>) -> RelayStatusSnapshot {
    let Response::Status { snapshot } = r.request(Request::Status) else {
        panic!()
    };
    snapshot
}
fn wait(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(5))
    }
}
const ID: &str = "01010101010101010101010101010101";
#[test]
fn usb_reuses_identity_and_refuses_silent_overwrite() {
    let home = Home::new();
    let input = format!("{{\"pc_name\":\"My PC\",\"peer_id\":\"{ID}\"}}\n");
    let mut out = Vec::new();
    direct_pair(&home.0, input.as_bytes(), &mut out).unwrap();
    assert_eq!(out.iter().filter(|&&b| b == 10).count(), 1);
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let store = Store::open(&home.0).unwrap();
    let d = store.device().unwrap();
    assert_eq!(v["port"], d.port);
    assert_eq!(v["cert_der"], serde_json::json!(d.der));
    let key: [u8; 32] = serde_json::from_value(v["key"].clone()).unwrap();
    assert_eq!(store.authenticated(ID, &key).unwrap(), "My PC");
    let mut again = Vec::new();
    direct_pair(&home.0, input.as_bytes(), &mut again).unwrap();
    assert!(again == out);
    assert!(direct_pair(
        &home.0,
        input.replace("My PC", "Other").as_bytes(),
        io::sink()
    )
    .is_err());
    assert!(store.authenticated(ID, &key).is_ok());
}
#[test]
fn retired_sas_never_listens_and_historical_peers_survive() {
    let home = Home::new();
    let r = Relay::new(&home.0, Arc::new(Stub::default())).unwrap();
    let store = Store::open(&home.0).unwrap();
    store
        .commit(ID, "existing", &[7; 32], PairedVia::WirelessSas, false)
        .unwrap();
    for req in [
        Request::OpenPairing {
            ttl_secs: 120,
            allow_replace: true,
        },
        Request::ConfirmPairing {
            session_id: ID.into(),
            accept: true,
        },
    ] {
        assert!(matches!(r.request(req),Response::Error{code} if code=="disabled"));
        assert!(matches!(r.request(Request::ClosePairing), Response::Ok));
    }
    let st = status(&r);
    assert!(!st.pairing_open && st.pending.is_none() && st.remaining_secs == 0);
    let other = "ab".repeat(16);
    let req = format!(
        "{}\n",
        serde_json::json!({"peer_id":other,"pc_name":"PC","paired_via":"legacy_ssh"})
    );
    let mut first = Vec::new();
    let mut retry = Vec::new();
    direct_pair(&home.0, req.as_bytes(), &mut first).unwrap();
    direct_pair(&home.0, req.as_bytes(), &mut retry).unwrap();
    assert!(first == retry);
    let peers = store.peers().unwrap();
    assert_eq!(peers.len(), 2);
    assert!(peers.iter().any(|e| e.peer_id == other
        && e.paired_via == PairedVia::LegacySsh
        && e.protocol_ver == 2));
    let revoke = format!("{}\n", serde_json::json!({"peer_id":other}));
    revoke_local(&home.0, revoke.as_bytes(), io::sink()).unwrap();
    assert_eq!(store.peers().unwrap().len(), 1);
    assert!(store.authenticated(ID, &[7; 32]).is_ok());
}
type Client = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;
#[allow(deprecated)]
fn client(r: &Arc<Relay>, d: &Device, l: &mut Option<TcpListener>) -> Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(d.der.clone().into()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let c = rustls::ClientConnection::new(config.into(), "framecurl.local".try_into().unwrap())
        .unwrap();
    let s = TcpStream::connect((Ipv4Addr::LOCALHOST, d.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    r.listen(l).unwrap();
    Client::new(c, s)
}
fn setup() -> (Home, Arc<Stub>, Arc<Relay>, Device, Option<TcpListener>) {
    let home = Home::new();
    let host = Arc::new(Stub::default());
    let r = Relay::new(&home.0, host.clone()).unwrap();
    let store = Store::open(&home.0).unwrap();
    store
        .commit(ID, "pc", &[2; 32], PairedVia::UsbAdb, false)
        .unwrap();
    host.link.store(true, SeqCst);
    host.allow.store(true, SeqCst);
    let mut l = None;
    r.listen(&mut l).unwrap();
    (home, host, r, store.device().unwrap(), l)
}
fn receive<const N: usize>(client: &mut Client) -> [u8; N] {
    let mut bytes = [0; N];
    client.read_exact(&mut bytes).unwrap();
    bytes
}
#[test]
fn latest_address_block_and_legacy_disconnect() {
    let log="UDPServerAddresses:\n192.168.0.1\nUDPServerAddresses:\n[x] - 10.0.0.1*\n127.0.0.1\n1.1.1.1\n";
    assert_eq!(addresses(log), vec![Ipv4Addr::new(10, 0, 0, 1)]);
    assert!(addresses(&format!("{log}172.16.0.2\n")).contains(&Ipv4Addr::new(172, 16, 0, 2)));
    let (_home, h, r, d, mut l) = setup();
    h.allow.store(false, SeqCst);
    let mut bad = client(&r, &d, &mut l);
    assert!(bad.read_exact(&mut [0; 4]).is_err());
    assert!(!status(&r).streaming);
    h.allow.store(true, SeqCst);
    let mut c = client(&r, &d, &mut l);
    c.write_all(
        &Fca1Hello {
            peer_id: [1; 16],
            key: [2; 32],
        }
        .encode(),
    )
    .unwrap();
    assert_eq!(&receive::<12>(&mut c), FCA1_ACK);
    let mut p = [0; FC01_LEN];
    p[..4].copy_from_slice(b"FC01");
    r.publish(p);
    assert_eq!(receive::<FC01_LEN>(&mut c), p);
    h.link.store(false, SeqCst);
    r.listen(&mut l).unwrap();
    assert!(l.is_none());
    wait(|| !status(&r).streaming);
}
#[test]
fn controls_partial_telemetry_staleness_revoke() {
    let (_home, _h, r, d, mut l) = setup();
    let mut c = client(&r, &d, &mut l);
    let hello = Fca2Hello {
        peer_id: [1; 16],
        key: [2; 32],
        caps: 7,
    }
    .encode();
    c.write_all(&hello).unwrap();
    assert_eq!(
        Fca2Ack::decode(&receive::<16>(&mut c))
            .unwrap()
            .negotiated_caps,
        7
    );
    let mut sample = [0; 36];
    sample[..4].copy_from_slice(b"FCT1");
    sample[4] = 1;
    sample[5] = 3;
    sample[24..27].copy_from_slice(b"2.1");
    c.write_all(&sample[..7]).unwrap();
    c.flush().unwrap();
    for (paused, op) in [
        (true, ControlOpcode::PauseSync),
        (false, ControlOpcode::ResumeSync),
    ] {
        assert!(matches!(
            r.request(Request::SetPaused { paused }),
            Response::Ok
        ));
        assert_eq!(
            Fcc1Control::decode(&receive::<16>(&mut c)).unwrap().opcode,
            op
        );
        if paused {
            r.publish([1; FC01_LEN])
        }
    }
    c.write_all(&sample[7..]).unwrap();
    c.flush().unwrap();
    wait(|| !status(&r).telemetry_stale);
    assert_eq!(status(&r).telemetry.unwrap().received_mask, 3);
    wait(|| status(&r).telemetry_stale);
    // Measure socket closure independently of the metadata fsync latency.
    let revoker = r.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let revoke = thread::spawn(move || {
        tx.send(Instant::now()).unwrap();
        revoker.request(Request::RevokePeer { peer_id: ID.into() })
    });
    let start = rx.recv().unwrap();
    assert!(c.read_exact(&mut [0]).is_err());
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(matches!(revoke.join().unwrap(), Response::Ok));
    wait(|| !status(&r).streaming);
    let mut old = client(&r, &d, &mut l);
    assert!(old
        .write_all(&hello)
        .and_then(|_| old.read_exact(&mut [0; 16]))
        .is_err());
}
#[test]
fn usb_requires_matching_live_identity() {
    let home = Home::new();
    let relay = Relay::new(&home.0, Arc::new(Stub::default())).unwrap();
    assert!(Relay::new(&home.0, Arc::new(Stub::default())).is_err());
    let store = Store::open(&home.0).unwrap();
    let device = store.device().unwrap();
    let input = format!("{{\"pc_name\":\"Test PC\",\"peer_id\":\"{ID}\"}}\n");
    let root = home.0.join(".local/share/framecurl-auto");
    let port = root.join("port");
    let key = root.join("leaf.key");
    fs::write(
        &port,
        if device.port == 43521 {
            "43522"
        } else {
            "43521"
        },
    )
    .unwrap();
    assert!(direct_pair(&home.0, input.as_bytes(), io::sink()).is_err());
    fs::write(&port, device.port.to_string()).unwrap();
    let old = fs::read(&key).unwrap();
    fs::remove_file(&key).unwrap();
    let mut out = vec![];
    assert!(direct_pair(&home.0, input.as_bytes(), &mut out).is_err());
    assert!(out.is_empty() && !key.exists() && store.peers().unwrap().is_empty());
    fs::write(key, old).unwrap();
    direct_pair(&home.0, input.as_bytes(), &mut out).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(value["cert_der"] == serde_json::json!(device.der));
    drop(relay);
    assert!(Relay::new(&home.0, Arc::new(Stub::default())).is_ok());
}
#[test]
fn occupied_stream_port_reports_and_recovers() {
    let home = Home::new();
    let host = Arc::new(Stub::default());
    let r = Relay::new(&home.0, host.clone()).unwrap();
    let d = Store::open(&home.0).unwrap().device().unwrap();
    let busy = TcpListener::bind((Ipv4Addr::UNSPECIFIED, d.port)).unwrap();
    host.link.store(true, SeqCst);
    let mut l = None;
    assert!(r.listen(&mut l).is_err());
    assert!(l.is_none());
    drop(busy);
    r.listen(&mut l).unwrap();
    assert!(l.is_some());
}
