use super::*;
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{net::TcpListener, sync::Mutex, thread};

// Minimal X.509 test certificate, with a fresh signing key on every run.
fn seq(x: &[u8]) -> Vec<u8> {
    let mut der = vec![0x30];
    if x.len() > 255 {
        der.push(0x82);
        der.extend((x.len() as u16).to_be_bytes())
    } else if x.len() > 127 {
        der.extend([0x81, x.len() as u8])
    } else {
        der.push(x.len() as u8)
    }
    der.extend(x);
    der
}
fn identity() -> (Identity, Vec<u8>) {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pk = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, pk.as_ref(), &rng).unwrap();
    let sig = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    let cn = b"\x30\x10\x31\x0e\x30\x0c\x06\x03\x55\x04\x03\x0c\x05Frame";
    let dates = b"\x30\x1e\x17\x0d250101000000Z\x17\x0d490101000000Z";
    let spki=b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
    let tbs = seq(&[
        &[0xa0, 3, 2, 1, 2, 2, 1, 1][..],
        sig,
        cn,
        dates,
        cn,
        spki,
        key.public_key().as_ref(),
    ]
    .concat());
    let signed = key.sign(&rng, &tbs).unwrap();
    let leaf = seq(&[
        &tbs[..],
        sig,
        &[3, signed.as_ref().len() as u8 + 1, 0],
        signed.as_ref(),
    ]
    .concat());
    (
        Identity::new(
            leaf.clone().into(),
            PrivatePkcs8KeyDer::from(pk.as_ref().to_vec()).into(),
        )
        .unwrap(),
        leaf,
    )
}
fn sockets() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let pc = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    (pc, l.accept().unwrap().0)
}
#[derive(Default)]
struct Store {
    pc: Mutex<Option<PeerConfigV2>>,
    sas: Mutex<Option<String>>,
    commits: Mutex<usize>,
    existing: bool,
    fail_pc: bool,
    fail_frame: bool,
    reject: bool,
}
impl ClientPairingCallbacks for Store {
    fn confirm_sas(&self, _: &str, sas: &str) -> bool {
        *self.sas.lock().unwrap() = Some(sas.into());
        !self.reject
    }
    fn persist_peer(&self, peer: PeerConfigV2) -> PairResult<()> {
        if self.fail_pc {
            return Err("disk");
        }
        *self.pc.lock().unwrap() = Some(peer);
        Ok(())
    }
}
impl ServerPairingStore for Store {
    fn contains(&self, _: &str) -> PairResult<bool> {
        Ok(self.existing)
    }
    fn commit_peer(&self, id: &str, _: &str, key: &[u8; 32], replace: bool) -> PairResult<()> {
        assert!(!self.existing || replace);
        let guard = self.pc.lock().unwrap();
        let peer = guard.as_ref().unwrap();
        assert!(peer.id == id && &peer.key == key);
        *self.commits.lock().unwrap() += 1;
        if self.fail_frame {
            return Err("disk");
        }
        Ok(())
    }
}
fn flip(s: &mut String) {
    let bit = u8::from_str_radix(&s[..1], 16).unwrap() ^ 1;
    s.replace_range(..1, &format!("{bit:x}"))
}
fn tamper(m: &mut Msg) {
    match m {
        Msg::Reveal { frame_nonce: x, .. }
        | Msg::Grant { mac_frame: x, .. }
        | Msg::PcConfirm { mac_pc: x, .. }
        | Msg::Persisted { mac_ack: x, .. } => flip(x),
        _ => {}
    }
}
#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Normal,
    Reveal,
    Pc,
    Grant,
    Ack,
    Reject,
    Timeout,
    Busy,
}
type Outcome = (PairResult<()>, PairResult<()>);
fn run(gate: &PairingGate, store: &Store, mode: Mode) -> Outcome {
    let (identity, leaf) = identity();
    let (a, b) = sockets();
    let peer = hex(&*random::<16>().unwrap());
    let make = || Server {
        identity: &identity,
        gate,
        store,
        frame_name: "Frame",
        hostname: "frame.local",
        stream_port: 43521,
    };
    let results = thread::scope(|s| {
        let server = s.spawn(|| {
            let mut ch = Channel::server(b, &identity).unwrap();
            ch.edit = match mode {
                Mode::Reveal => Some(|m| {
                    if matches!(m, Msg::Reveal { .. }) {
                        tamper(m)
                    }
                }),
                Mode::Grant => Some(|m| {
                    if matches!(m, Msg::Grant { .. }) {
                        tamper(m)
                    }
                }),
                _ => None,
            };
            ch.run(|c| make().exchange(c))
        });
        let pc = s.spawn(|| {
            let mut ch = Channel::client(a).unwrap();
            ch.edit = match mode {
                Mode::Pc => Some(|m| {
                    if matches!(m, Msg::PcConfirm { .. }) {
                        tamper(m)
                    }
                }),
                Mode::Ack => Some(|m| {
                    if matches!(m, Msg::Persisted { .. }) {
                        tamper(m)
                    }
                }),
                _ => None,
            };
            ch.run(|c| client(c, &peer, "PC", store))
        });
        let mut shown = None;
        while !server.is_finished() && !pc.is_finished() {
            if let Some(p) = gate.pending() {
                if mode == Mode::Busy {
                    let (a, b) = sockets();
                    let other = s.spawn(move || make().accept(b));
                    assert_eq!(pair(a, &peer, "B", store), Err("busy"));
                    assert_eq!(other.join().unwrap(), Err("busy"));
                }
                if mode != Mode::Timeout {
                    assert!(gate.confirm("wrong", true).is_err());
                    let _ = gate.confirm(&p.session_id, mode != Mode::Reject);
                }
                shown = Some(p.sas);
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let results = (pc.join().unwrap(), server.join().unwrap());
        if results.0.is_ok() {
            assert!(shown.is_some() && shown == *store.sas.lock().unwrap());
            assert!(store.pc.lock().unwrap().as_ref().unwrap().cert_der == leaf);
            assert!(!gate.is_open());
        }
        results
    });
    assert!(gate.pending().is_none());
    results
}
fn opened() -> PairingGate {
    let g = PairingGate::default();
    g.open(Duration::from_secs(15), false).unwrap();
    g
}
#[test]
fn successful_pair_and_busy() {
    let st = Store::default();
    assert_eq!(run(&opened(), &st, Mode::Busy), (Ok(()), Ok(())));
    assert_eq!(*st.commits.lock().unwrap(), 1);
}
#[test]
fn corrupt_reveal() {
    let st = Store::default();
    assert_eq!(run(&opened(), &st, Mode::Reveal).0, Err("commit_mismatch"));
    assert!(st.sas.lock().unwrap().is_none());
}
#[test]
fn corrupt_each_mac() {
    for mode in [Mode::Pc, Mode::Grant, Mode::Ack] {
        let st = Store::default();
        let r = run(&opened(), &st, mode);
        assert_eq!(if mode == Mode::Grant { r.0 } else { r.1 }, Err("bad_mac"));
        assert!(r.0.is_err() && r.1.is_err());
        assert_eq!(*st.commits.lock().unwrap(), 0);
        assert_eq!(st.pc.lock().unwrap().is_some(), mode == Mode::Ack);
    }
}
#[test]
fn persistence_failures() {
    for fail_pc in [true, false] {
        let g = opened();
        let st = Store {
            fail_pc,
            fail_frame: !fail_pc,
            ..Store::default()
        };
        let err = Err(if fail_pc {
            "persist_failed"
        } else {
            "commit_failed"
        });
        assert_eq!(run(&g, &st, Mode::Normal), (err, err));
        assert_eq!(*st.commits.lock().unwrap(), usize::from(!fail_pc));
        assert!(g.is_open());
    }
}
#[test]
fn replace_requires_consent() {
    let g = opened();
    let st = Store {
        existing: true,
        ..Store::default()
    };
    assert_eq!(run(&g, &st, Mode::Normal).0, Err("already_paired"));
    g.open(Duration::from_secs(10), true).unwrap();
    assert_eq!(run(&g, &st, Mode::Normal), (Ok(()), Ok(())));
}
#[test]
fn cancellation_and_retry() {
    let g = opened();
    for mode in [Mode::Normal, Mode::Reject, Mode::Timeout] {
        let st = Store {
            reject: mode == Mode::Normal,
            ..Store::default()
        };
        if mode == Mode::Timeout {
            g.open(Duration::from_secs(1), false).unwrap();
        }
        let r = run(&g, &st, mode);
        assert!(r.0.is_err() && r.1.is_err());
        assert_eq!(*st.commits.lock().unwrap(), 0);
    }
    g.open(Duration::from_secs(10), false).unwrap();
    assert_eq!(run(&g, &Store::default(), Mode::Normal), (Ok(()), Ok(())));
}
fn link() -> (Channel, Channel) {
    let (id, _) = identity();
    let (a, b) = sockets();
    let t = thread::spawn(move || Channel::server(b, &id).unwrap());
    (Channel::client(a).unwrap(), t.join().unwrap())
}
#[test]
fn distinct_tls_legs_cannot_share_confirmation() {
    let (mut pc, mut middle_a) = link();
    let (mut middle_b, mut frame) = link();
    let sid = random().unwrap();
    let peer = random().unwrap();
    let f = random().unwrap();
    let p = random().unwrap();
    let derive = |ch: &Channel| {
        Keys::derive(
            &ch.conn,
            compute_transcript(&sid, &ch.leaf, &peer, "PC", "Frame", &f, &p).unwrap(),
        )
        .unwrap()
    };
    let a = derive(&pc);
    let b = derive(&frame);
    assert!(pc.leaf != frame.leaf);
    assert!(
        compute_commit(&sid, &pc.leaf, &f, &peer, "PC").unwrap()
            != compute_commit(&sid, &frame.leaf, &f, &peer, "PC").unwrap()
    );
    // Even if both users were to confirm, forwarding the original MAC fails.
    pc.send(Msg::PcConfirm {
        session_id: hex(&*sid),
        mac_pc: a.sign(PC_CONFIRM_LABEL, &[]),
    })
    .unwrap();
    middle_b.send(middle_a.recv(|| Ok(())).unwrap()).unwrap();
    let Msg::PcConfirm { mac_pc, .. } = &frame.recv(|| Ok(())).unwrap() else {
        panic!()
    };
    assert!(b.verify(PC_CONFIRM_LABEL, &[], mac_pc).is_err());
    assert!(format!("{a:?}") == "Keys [redacted]");
    // A six-digit collision is possible, so try a second independent transcript.
    if a.sas == b.sas {
        let f = random().unwrap();
        let again = |c: &Channel| {
            Keys::derive(
                &c.conn,
                compute_transcript(&sid, &c.leaf, &peer, "PC", "Frame", &f, &p).unwrap(),
            )
            .unwrap()
        };
        assert!(again(&pc).sas != again(&frame).sas);
    }
}
