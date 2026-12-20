//! Strict `FCA2` / `FCA1` TLS streaming session with zero automatic downgrade on auth failure.
use crate::{
    interpolate::{self, InterpolatorStats, Packet, PumpInput},
    telemetry::{DriverStatusReader, TelemetryCollector},
    tls::build_pinned_client_config,
};
use frame_protocol::{
    peer::{PeerConfigV2, ProtocolHint},
    stream::{
        validate_fc01, ControlOpcode, Fca1Hello, Fca2Ack, Fca2Hello, Fcc1Control,
        CAP_CONTROL_FCC1, CAP_DIRECT_RELAY, CAP_TELEMETRY_FCT1, FCA1_ACK, FCA2_ACK_LEN, FCC1_LEN,
        FC01_LEN, TELEMETRY_INTERVAL_MS,
    },
};
use rustls::{pki_types::ServerName, ClientConnection, StreamOwned};
use std::{
    io::{self, Read, Write},
    net::{TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    TlsOrCertRejected,
    AuthRejected,
    ProtocolViolation,
    Io,
}

fn parse_peer_id_bytes(id: &str) -> Result<[u8; 16], SessionError> {
    if id.len() != 32 || !id.is_ascii() {
        return Err(SessionError::ProtocolViolation);
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&id[i * 2..i * 2 + 2], 16)
            .map_err(|_| SessionError::ProtocolViolation)?;
    }
    Ok(out)
}

fn read_exact_or_stop<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    stop: &AtomicBool,
    deadline_idle: Duration,
) -> Result<(), SessionError> {
    let mut pos = 0;
    let mut last_progress = Instant::now();
    while pos < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Err(SessionError::Io);
        }
        match reader.read(&mut buf[pos..]) {
            Ok(0) => return Err(SessionError::Io),
            Ok(n) => {
                pos += n;
                last_progress = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if last_progress.elapsed() >= deadline_idle {
                    return Err(SessionError::Io);
                }
            }
            Err(_) => return Err(SessionError::Io),
        }
    }
    Ok(())
}

/// Run one authenticated TLS 1.3 streaming session over `sock`.
///
/// Downgrade red line: when `peer.protocol_hint == ProtocolHint::Fca2`, any certificate
/// mismatch, handshake rejection, or `FCA2` auth failure immediately returns an error
/// without ever sending an `FCA1` fallback.
#[allow(clippy::too_many_arguments)]
pub fn run_tls_session(
    sock: TcpStream,
    peer: &PeerConfigV2,
    session_token: [u8; 16],
    udp_dst: UdpSocket,
    status_reader: &dyn DriverStatusReader,
    expected_driver_pid: Option<u32>,
    steamvr_ver: &str,
    stop: &AtomicBool,
    mut on_status: impl FnMut(&str),
    on_rates_line: Option<Box<dyn FnMut(String) + Send>>,
) -> Result<(), SessionError> {
    sock.set_nodelay(true).map_err(|_| SessionError::Io)?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|_| SessionError::Io)?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| SessionError::Io)?;

    let cfg =
        build_pinned_client_config(&peer.cert_der).map_err(|_| SessionError::TlsOrCertRejected)?;
    let server_name =
        ServerName::try_from("framecurl.local").map_err(|_| SessionError::TlsOrCertRejected)?;
    let conn = ClientConnection::new(cfg, server_name).map_err(|_| SessionError::TlsOrCertRejected)?;
    let mut tls = StreamOwned::new(conn, sock);
    let peer_id_bytes = parse_peer_id_bytes(&peer.id)?;

    // Handshake strictly according to peer.protocol_hint (NEVER auto-downgrade FCA2 -> FCA1).
    let negotiated_caps = match peer.protocol_hint {
        ProtocolHint::Fca2 => {
            let hello = Fca2Hello {
                peer_id: peer_id_bytes,
                key: peer.key,
                caps: CAP_CONTROL_FCC1 | CAP_TELEMETRY_FCT1 | CAP_DIRECT_RELAY,
            };
            let wire = hello.encode();
            tls.write_all(&wire)
                .map_err(|e| classify_tls_err(&e))?;
            tls.flush().map_err(|e| classify_tls_err(&e))?;

            let mut ack_buf = [0u8; FCA2_ACK_LEN];
            read_exact_or_stop(&mut tls, &mut ack_buf, stop, Duration::from_secs(3))
                .map_err(|_| SessionError::AuthRejected)?;
            let ack = Fca2Ack::decode(&ack_buf).map_err(|_| SessionError::AuthRejected)?;
            on_status("authenticated");
            Some(ack)
        }
        ProtocolHint::Fca1 => {
            let hello = Fca1Hello {
                peer_id: peer_id_bytes,
                key: peer.key,
            };
            let wire = hello.encode();
            tls.write_all(&wire)
                .map_err(|e| classify_tls_err(&e))?;
            tls.flush().map_err(|e| classify_tls_err(&e))?;

            let mut magic = [0u8; 12];
            read_exact_or_stop(&mut tls, &mut magic, stop, Duration::from_secs(3))
                .map_err(|_| SessionError::AuthRejected)?;
            if &magic != FCA1_ACK {
                return Err(SessionError::AuthRejected);
            }
            on_status("authenticated");
            None
        }
    };

    let stats = Arc::new(Mutex::new(InterpolatorStats::default()));
    let stats_pump = stats.clone();

    thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<PumpInput>(32);
        let pump_handle = scope.spawn(move || {
            interpolate::pump(rx, udp_dst, session_token, stats_pump, on_rates_line)
        });

        let mut collector = TelemetryCollector::new(expected_driver_pid, steamvr_ver.to_owned());
        let mut last_telemetry = Instant::now() - Duration::from_millis(TELEMETRY_INTERVAL_MS);
        let mut last_reported_state = 255u8;
        let telemetry_enabled = negotiated_caps
            .as_ref()
            .is_some_and(|a| a.negotiated_caps & CAP_TELEMETRY_FCT1 != 0);

        let mut acc = FrameAccumulator::new();

        let loop_res: Result<(), SessionError> = loop {
            if stop.load(Ordering::Relaxed) {
                break Ok(());
            }

            if telemetry_enabled
                && last_telemetry.elapsed() >= Duration::from_millis(TELEMETRY_INTERVAL_MS)
            {
                let snap = stats.lock().map(|g| *g).unwrap_or_default();
                let pkt = collector.sample(Instant::now(), snap, status_reader);
                if let Ok(encoded) = pkt.encode() {
                    if tls.write_all(&encoded).is_err() || tls.flush().is_err() {
                        break Err(SessionError::Io);
                    }
                }
                last_telemetry = Instant::now();
            }

            // Incremental non-blocking framing: each 50 ms read tick returns to the loop so
            // 500 ms FCT1 telemetry and stop signals are never delayed by fragmented reads.
            let frame_len = match acc.step(&mut tls, negotiated_caps.as_ref()) {
                Ok(Some(len)) => len,
                Ok(None) => continue,
                Err(e) => break Err(e),
            };

            if frame_len == FC01_LEN {
                if validate_fc01(&acc.buf[..]).is_err() {
                    break Err(SessionError::ProtocolViolation);
                }
                let frame = acc.take_fc01();
                let state = (frame[4] << 2) | frame[5];
                let mode = frame[4];
                let hands = frame[5];
                if matches!(
                    tx.try_send(PumpInput::Frame(Instant::now(), frame)),
                    Err(mpsc::TrySendError::Disconnected(_))
                ) {
                    break Err(SessionError::Io);
                }
                if state != last_reported_state {
                    on_status(&format!("connected mode={mode} hands={hands}"));
                    last_reported_state = state;
                }
            } else if frame_len == FCC1_LEN {
                let ctrl = match Fcc1Control::decode(&acc.buf[..FCC1_LEN]) {
                    Ok(c) => c,
                    Err(_) => break Err(SessionError::ProtocolViolation),
                };
                acc.reset();
                match ctrl.opcode {
                    ControlOpcode::PauseSync => {
                        let _ = tx.send(PumpInput::Pause);
                        on_status("paused");
                    }
                    ControlOpcode::ResumeSync => {
                        let _ = tx.send(PumpInput::Resume);
                        on_status("resumed");
                    }
                    ControlOpcode::Keepalive => {}
                }
            }
        };

        drop(tx);
        let _ = pump_handle.join();
        loop_res
    })
}

const PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(3);

struct FrameAccumulator {
    buf: Box<Packet>,
    filled: usize,
    expected: Option<usize>,
    last_progress: Option<Instant>,
}

impl FrameAccumulator {
    fn new() -> Self {
        Self {
            buf: Box::new([0u8; FC01_LEN]),
            filled: 0,
            expected: None,
            last_progress: None,
        }
    }

    fn reset(&mut self) {
        self.filled = 0;
        self.expected = None;
        self.last_progress = None;
    }

    fn take_fc01(&mut self) -> Box<Packet> {
        self.reset();
        std::mem::replace(&mut self.buf, Box::new([0u8; FC01_LEN]))
    }

    fn step<R: Read>(
        &mut self,
        reader: &mut R,
        negotiated_caps: Option<&Fca2Ack>,
    ) -> Result<Option<usize>, SessionError> {
        let target = self.expected.unwrap_or(4);
        match reader.read(&mut self.buf[self.filled..target]) {
            Ok(0) => Err(SessionError::Io),
            Ok(n) => {
                self.filled += n;
                self.last_progress = Some(Instant::now());
                if self.expected.is_none() && self.filled == 4 {
                    let magic: [u8; 4] = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
                    let len = match negotiated_caps {
                        Some(ack) => ack
                            .downstream_len(&magic)
                            .map_err(|_| SessionError::ProtocolViolation)?,
                        None => {
                            if &magic == b"FC01" {
                                FC01_LEN
                            } else {
                                return Err(SessionError::ProtocolViolation);
                            }
                        }
                    };
                    self.expected = Some(len);
                }
                if self.expected == Some(self.filled) {
                    Ok(self.expected)
                } else {
                    Ok(None)
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if self.filled > 0
                    && self
                        .last_progress
                        .is_some_and(|t| t.elapsed() >= PARTIAL_FRAME_TIMEOUT)
                {
                    return Err(SessionError::Io);
                }
                Ok(None)
            }
            Err(e) => Err(classify_tls_err(&e)),
        }
    }
}

fn classify_tls_err(err: &io::Error) -> SessionError {
    if err.kind() == io::ErrorKind::InvalidData {
        SessionError::TlsOrCertRejected
    } else {
        SessionError::Io
    }
}
