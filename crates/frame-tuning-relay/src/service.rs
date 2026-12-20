use super::*;
use std::{
    collections::VecDeque,
    net::Shutdown,
    sync::atomic::{AtomicUsize, Ordering},
};
type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;
const CAPS: u32 = CAP_CONTROL_FCC1 | CAP_TELEMETRY_FCT1 | CAP_DIRECT_RELAY;

struct Active {
    id: String,
    name: String,
    socket: TcpStream,
    controls: VecDeque<bool>,
    latest: Option<(Packet, Instant)>,
    sample: Option<(Fct1Telemetry, Instant)>,
}
#[derive(Default)]
struct Live {
    active: Option<Active>,
    paused: bool,
}
// A5 holds the gate lock through the durable peer commit. Keep status
// independent of that lock and of slow storage, including during fsync.
#[derive(Default)]
struct Preview {
    closed: std::sync::atomic::AtomicBool,
    prompt: Mutex<Option<frame_pairing_proto::Prompt>>,
}
#[derive(Clone)]
struct Window {
    preview: Arc<Preview>,
    gate: Arc<PairingGate>,
    until: Instant,
}
pub struct Relay {
    store: Store,
    device: Device,
    pub(super) host: Arc<dyn Host>,
    window: Mutex<Option<Window>>,
    live: Mutex<Live>,
    admission: Mutex<()>,
    workers: Arc<AtomicUsize>,
}
// Bound concurrent handshakes, including clients which never send a hello.
pub(crate) fn worker(count: &Arc<AtomicUsize>, f: impl FnOnce() + Send + 'static) {
    struct Slot(Arc<AtomicUsize>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let slot = Slot(count.clone());
    if count.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    let _ = thread::Builder::new().spawn(move || {
        let _slot = slot;
        f()
    });
}
impl Relay {
    pub fn new(home: &Path, host: Arc<dyn Host>) -> Result<Arc<Self>> {
        let store = Store::open(home)?;
        Ok(Arc::new(Self {
            device: store.open_device(true)?,
            store,
            host,
            window: Mutex::default(),
            live: Mutex::default(),
            admission: Mutex::new(()),
            workers: Arc::default(),
        }))
    }
    fn open(self: &Arc<Self>, ttl: u32, replace: bool) -> Result<u16> {
        let mut window = self.window.lock().map_err(|_| invalid())?;
        if window
            .as_ref()
            .is_some_and(|w| !w.preview.closed.load(Ordering::Acquire) && Instant::now() < w.until)
        {
            return Err(invalid());
        }
        let listen = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        listen.set_nonblocking(true)?;
        let port = listen.local_addr()?.port();
        let gate = Arc::new(PairingGate::default());
        let duration = Duration::from_secs(ttl.clamp(1, 600).into());
        gate.open(duration, replace).map_err(|_| invalid())?;
        let preview = Arc::new(Preview::default());
        let w = Window {
            preview: preview.clone(),
            gate: gate.clone(),
            until: Instant::now() + duration,
        };
        let relay = self.clone();
        thread::Builder::new().spawn(move || {
            let attempts = Arc::new(AtomicUsize::new(0));
            while gate.is_open() {
                let prompt = gate.pending();
                if let Ok(mut slot) = preview.prompt.lock() {
                    *slot = prompt;
                }
                match listen.accept() {
                    Ok((socket, _)) => {
                        let g = gate.clone();
                        let r = relay.clone();
                        worker(&attempts, move || {
                            let _ = Server {
                                identity: &r.device.identity,
                                gate: &g,
                                store: &r.store,
                                frame_name: "Steam Frame",
                                hostname: &r.device.hostname,
                                stream_port: r.device.port,
                            }
                            .accept(socket);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            preview.closed.store(true, Ordering::Release);
            let _ = gate.close();
        })?;
        *window = Some(w);
        Ok(port)
    }
    fn status(&self) -> Result<RelayStatusSnapshot> {
        let window = self.window.lock().map_err(|_| invalid())?;
        let w = window
            .as_ref()
            .filter(|w| Instant::now() < w.until && !w.preview.closed.load(Ordering::Acquire));
        let pending = w
            .and_then(|w| w.preview.prompt.lock().ok()?.clone())
            .map(|p| PendingPairingView {
                session_id: p.session_id,
                pc_name: p.pc_name,
                sas: p.sas,
            });
        let live = self.live.lock().map_err(|_| invalid())?;
        let a = live.active.as_ref();
        let mut snapshot = RelayStatusSnapshot {
            streaming: a.is_some(),
            peer_id: a.map(|a| a.id.clone()),
            pc_name: a.map(|a| a.name.clone()),
            paused: live.paused,
            pairing_open: w.is_some(),
            remaining_secs: w.map_or(0, |w| {
                w.until
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .div_ceil(1000) as u32
            }),
            pending,
            telemetry: None,
            telemetry_age_ms: None,
            telemetry_stale: true,
        };
        snapshot.set_telemetry(
            a.and_then(|a| a.sample.as_ref())
                .map(|(t, s)| (t.clone(), s.elapsed().as_millis() as u64)),
        );
        Ok(snapshot)
    }
    pub fn request(self: &Arc<Self>, req: Request) -> Response {
        self.handle(req).unwrap_or_else(|_| Response::Error {
            code: "rejected".into(),
        })
    }
    fn handle(self: &Arc<Self>, req: Request) -> Result<Response> {
        match req {
            Request::Status => {
                return Ok(Response::Status {
                    snapshot: self.status()?,
                })
            }
            Request::ListPeers => {
                return Ok(Response::Peers {
                    peers: self.store.peers()?,
                })
            }
            Request::OpenPairing {
                ttl_secs,
                allow_replace,
            } => {
                return Ok(Response::PairingOpened {
                    port: self.open(ttl_secs, allow_replace)?,
                })
            }
            Request::ClosePairing => {
                let closing = self.window.lock().map_err(|_| invalid())?.clone();
                if let Some(w) = closing {
                    w.preview.closed.store(true, Ordering::Release);
                    w.gate.close().map_err(|_| invalid())?;
                }
            }
            Request::ConfirmPairing { session_id, accept } => {
                let w = self
                    .window
                    .lock()
                    .map_err(|_| invalid())?
                    .clone()
                    .ok_or_else(invalid)?;
                w.gate.confirm(&session_id, accept).map_err(|_| invalid())?;
                *w.preview.prompt.lock().map_err(|_| invalid())? = None;
            }
            Request::SetPaused { paused } => {
                let mut l = self.live.lock().map_err(|_| invalid())?;
                if l.paused != paused {
                    if let Some(a) = l.active.as_mut() {
                        if a.controls.len() >= 32 {
                            return Err(invalid());
                        }
                        a.latest = None;
                        a.controls.push_back(paused);
                    }
                    l.paused = paused;
                }
            }
            Request::RevokePeer { peer_id } => {
                let _guard = self.admission.lock().map_err(|_| invalid())?;
                {
                    let l = self.live.lock().map_err(|_| invalid())?;
                    if let Some(a) = l.active.as_ref().filter(|a| a.id == peer_id) {
                        let _ = a.socket.shutdown(Shutdown::Both);
                    }
                }
                self.store.revoke(&peer_id)?;
            }
            Request::DirectPairUsb { .. } => return Err(invalid()),
        }
        Ok(Response::Ok)
    }
    pub fn publish(&self, p: Packet) {
        if let Ok(mut l) = self.live.lock() {
            if !l.paused {
                if let Some(a) = l.active.as_mut() {
                    a.latest = Some((p, Instant::now()));
                }
            }
        }
    }
    pub fn listen(self: &Arc<Self>, listener: &mut Option<TcpListener>) -> Result<()> {
        let Some(pid) = self.host.session() else {
            *listener = None;
            return Ok(());
        };
        if listener.is_none() {
            let l = TcpListener::bind((Ipv4Addr::UNSPECIFIED, self.device.port))?;
            l.set_nonblocking(true)?;
            *listener = Some(l);
        }
        let (socket, addr) = match listener.as_ref().ok_or_else(invalid)?.accept() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            r => r?,
        };
        let std::net::IpAddr::V4(ip) = addr.ip() else {
            return Ok(());
        };
        let r = self.clone();
        worker(&self.workers, move || {
            if r.host.permitted(ip) {
                let _ = r.stream(socket, pid, ip);
            }
        });
        Ok(())
    }
    fn stream(&self, socket: TcpStream, pid: u32, ip: Ipv4Addr) -> Result<()> {
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        socket.set_write_timeout(Some(Duration::from_millis(150)))?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        let mut tls = Tls::new(
            rustls::ServerConnection::new(self.device.tls.clone()).map_err(|_| invalid())?,
            socket,
        );
        let mut data = Zeroizing::new([0; FCA2_LEN]);
        let deadline = Instant::now() + Duration::from_secs(3);
        while tls.conn.is_handshaking() {
            if Instant::now() >= deadline {
                return Err(invalid());
            }
            tls.conn.complete_io(&mut tls.sock)?;
        }
        let mut read = |mut out: &mut [u8]| -> Result<()> {
            while !out.is_empty() {
                if Instant::now() >= deadline {
                    return Err(invalid());
                }
                let n = tls.read(out)?;
                if n == 0 {
                    return Err(invalid());
                }
                out = &mut out[n..];
            }
            Ok(())
        };
        read(&mut data[..4])?;
        let (id, key, caps, ack) = match &data[..4] {
            b"FCA1" => {
                read(&mut data[4..FCA1_LEN])?;
                let h = Fca1Hello::decode(&data[..FCA1_LEN]).map_err(|_| invalid())?;
                (hex(&h.peer_id), Zeroizing::new(h.key), 0, FCA1_ACK.to_vec())
            }
            b"FCA2" => {
                read(&mut data[4..])?;
                let h = Fca2Hello::decode(&data[..]).map_err(|_| invalid())?;
                let ack = h.negotiate(CAPS);
                (
                    hex(&h.peer_id),
                    Zeroizing::new(h.key),
                    ack.negotiated_caps,
                    ack.encode().to_vec(),
                )
            }
            _ => return Err(invalid()),
        };
        drop(data);
        if self.host.session() != Some(pid) || !self.host.permitted(ip) {
            return Err(invalid());
        }
        {
            let _guard = self.admission.lock().map_err(|_| invalid())?;
            let name = self.store.authenticated(&id, &key)?;
            let mut l = self.live.lock().map_err(|_| invalid())?;
            if l.active.is_some() {
                return Err(invalid());
            }
            let mut controls = VecDeque::new();
            if l.paused {
                controls.push_back(true)
            }
            l.active = Some(Active {
                id: id.clone(),
                name,
                socket: tls.sock.try_clone()?,
                controls,
                latest: None,
                sample: None,
            });
        }
        let result = tls
            .write_all(&ack)
            .and_then(|_| tls.flush())
            .and_then(|_| self.pump(&mut tls, pid, &id, &key, caps));
        self.live.lock().map_err(|_| invalid())?.active = None;
        result
    }
    fn pump(&self, tls: &mut Tls, pid: u32, id: &str, key: &[u8; 32], caps: u32) -> Result<()> {
        tls.sock.set_read_timeout(Some(Duration::from_millis(3)))?;
        let mut check = Instant::now();
        let mut seq = 0u16;
        let mut buf = [0; FCT1_LEN];
        let mut filled = 0;
        loop {
            if check.elapsed() >= Duration::from_millis(600) {
                if self.host.session() != Some(pid) {
                    return Err(invalid());
                }
                self.store.authenticated(id, key)?;
                check = Instant::now();
            }
            let (change, frame) = {
                let mut live = self.live.lock().map_err(|_| invalid())?;
                let a = live.active.as_mut().ok_or_else(invalid)?;
                match a.controls.pop_front() {
                    Some(p) => (Some(p), None),
                    None => (None, a.latest.take()),
                }
            };
            if let Some(paused) = change {
                if caps & CAP_CONTROL_FCC1 != 0 {
                    seq = seq.wrapping_add(1);
                    let opcode = if paused {
                        ControlOpcode::PauseSync
                    } else {
                        ControlOpcode::ResumeSync
                    };
                    tls.write_all(
                        &Fcc1Control {
                            opcode,
                            seq,
                            sent_monotonic_ms: self.host.now_ns() / 1_000_000,
                        }
                        .encode(),
                    )?;
                } else if paused {
                    let mut empty = [0; FC01_LEN];
                    empty[..4].copy_from_slice(b"FC01");
                    tls.write_all(&empty)?;
                }
                tls.flush()?;
                continue;
            }
            if let Some((p, _)) = frame.filter(|(_, t)| t.elapsed() < Duration::from_millis(45)) {
                tls.write_all(&p)?;
                tls.flush()?;
            }
            if caps & CAP_TELEMETRY_FCT1 == 0 {
                let mut b = [0];
                match tls.sock.peek(&mut b) {
                    Err(e) if timeout(&e) => continue,
                    _ => return Err(invalid()),
                }
            }
            match tls.read(&mut buf[filled..]) {
                Ok(0) => return Ok(()),
                Err(e) if timeout(&e) => continue,
                Err(e) => return Err(e),
                Ok(n) => filled += n,
            }
            if filled == FCT1_LEN {
                let sample = Fct1Telemetry::decode(&buf).map_err(|_| invalid())?;
                self.live
                    .lock()
                    .map_err(|_| invalid())?
                    .active
                    .as_mut()
                    .ok_or_else(invalid)?
                    .sample = Some((sample, Instant::now()));
                filled = 0;
            }
        }
    }
}
fn timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}
