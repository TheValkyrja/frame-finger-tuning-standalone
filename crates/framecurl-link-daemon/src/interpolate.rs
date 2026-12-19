//! 100 Hz parent-space skeleton interpolator with immediate `FCC1` pause clearing
//! and per-session `FCS2` UDP token encapsulation.
use frame_protocol::stream::{Fcs2UdpEnvelope, FC01_LEN};
use std::{
    collections::VecDeque,
    io,
    net::UdpSocket,
    sync::{
        mpsc::{Receiver, TryRecvError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub type Packet = [u8; FC01_LEN];
pub const PERIOD: Duration = Duration::from_millis(10);
pub const DELAY: Duration = Duration::from_millis(18);
pub const STALE: Duration = Duration::from_millis(75);

#[derive(Debug, Clone)]
pub enum PumpInput {
    Frame(Instant, Box<Packet>),
    Pause,
    Resume,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InterpolatorStats {
    pub input_hz_x10: u16,
    pub output_hz_x10: u16,
    pub missed_window: u32,
    pub direct_relay: bool,
    pub hands_mask: u8,
    pub paused_ack: bool,
}

#[cfg(windows)]
mod win_timer {
    #[link(name = "winmm")]
    extern "system" {
        fn timeBeginPeriod(ms: u32) -> u32;
        fn timeEndPeriod(ms: u32) -> u32;
    }

    pub struct HighResTimer(bool);

    impl HighResTimer {
        pub fn inactive() -> Self {
            Self(false)
        }
        pub fn set_active(&mut self, active: bool) {
            if active && !self.0 {
                // SAFETY: WinMM timer resolution paired with timeEndPeriod on disable/drop.
                self.0 = unsafe { timeBeginPeriod(1) == 0 };
            } else if !active && self.0 {
                // SAFETY: Matches the prior successful timeBeginPeriod(1).
                unsafe {
                    timeEndPeriod(1);
                }
                self.0 = false;
            }
        }
    }

    impl Drop for HighResTimer {
        fn drop(&mut self) {
            self.set_active(false);
        }
    }
}

#[cfg(not(windows))]
mod win_timer {
    pub struct HighResTimer;
    impl HighResTimer {
        pub fn inactive() -> Self {
            Self
        }
        pub fn set_active(&mut self, _active: bool) {}
    }
}

fn read_f32(p: &Packet, k: usize) -> f32 {
    f32::from_le_bytes(p[k..k + 4].try_into().unwrap())
}

fn write_f32(p: &mut Packet, k: usize, v: f32) {
    p[k..k + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn blend(a: &Packet, b: &Packet, t: f32) -> Packet {
    let mut out = *b;
    if a[..6] != b[..6] || b[5] == 0 || b[4] == 0 {
        return out;
    }
    let t = t.clamp(0.0, 1.0);
    for hand in 0..2 {
        if b[5] & (1 << hand) == 0 {
            continue;
        }
        for bone in 0..31 {
            let pos = 8 + 992 * hand + bone * 32;
            for k in (pos..pos + 16).step_by(4) {
                write_f32(&mut out, k, read_f32(a, k) * (1.0 - t) + read_f32(b, k) * t);
            }
            let start = pos + 16;
            let dot = (0..4)
                .map(|i| read_f32(a, start + i * 4) * read_f32(b, start + i * 4))
                .sum::<f32>();
            let sign = if dot < 0.0 { -1.0 } else { 1.0 };
            let mut q = [0.0f32; 4];
            for (i, v) in q.iter_mut().enumerate() {
                let k = start + i * 4;
                *v = read_f32(a, k) * (1.0 - t) + sign * read_f32(b, k) * t;
            }
            let norm = q.iter().map(|n| n * n).sum::<f32>().sqrt();
            if !norm.is_finite() || norm < 0.001 {
                return *b;
            }
            for (i, v) in q.iter().enumerate() {
                write_f32(&mut out, start + i * 4, *v / norm);
            }
        }
    }
    out
}

#[derive(Default)]
pub struct Queue {
    frames: VecDeque<(Instant, Packet)>,
    arrival: Option<Instant>,
}

impl Queue {
    pub fn clear(&mut self) {
        self.frames.clear();
        self.arrival = None;
    }

    pub fn push(&mut self, when: Instant, p: Packet) {
        let mut play = when;
        if let (Some((previous, last)), Some(arrival)) = (self.frames.back(), self.arrival) {
            let stamp = |v: &Packet| u16::from_le_bytes([v[6], v[7]]) as u32;
            let (a, b) = (stamp(last), stamp(&p));
            if last[..6] != p[..6]
                || when.saturating_duration_since(arrival) > STALE
                || (a == 0) != (b == 0)
            {
                self.frames.clear();
            } else if a != 0 && p[5] != 0 {
                let delta = (b + 65535 - a) % 65535;
                if delta == 0 {
                    return;
                }
                if delta > 75 {
                    self.frames.clear();
                } else {
                    let proposed = *previous + Duration::from_millis(delta.into());
                    play = if proposed > when {
                        when.max(*previous)
                    } else {
                        proposed
                            + when
                                .duration_since(proposed)
                                .min(Duration::from_micros(100))
                    };
                }
            }
        }
        self.arrival = Some(when);
        self.frames.push_back((play, p));
        if self.frames.len() > 12 {
            self.frames.pop_front();
        }
    }

    pub fn sample(&mut self, now: Instant) -> Option<(Packet, bool)> {
        let (last, b) = self.frames.back()?;
        if now.saturating_duration_since(self.arrival?) > STALE {
            return None;
        }
        let when = now.checked_sub(DELAY)?;
        if b[5] == 0 || b[4] == 0 || when >= *last {
            return Some((*b, false));
        }
        while self.frames.len() > 2 && self.frames[1].0 <= when {
            self.frames.pop_front();
        }
        let (a, p) = self.frames.front()?;
        if self.frames.len() < 2 || *a >= when {
            return Some((*p, false));
        }
        let (b_ts, q) = &self.frames[1];
        let span = b_ts.saturating_duration_since(*a).as_secs_f32();
        if span < 0.00001 {
            return Some((*q, false));
        }
        Some((
            blend(
                p,
                q,
                when.saturating_duration_since(*a).as_secs_f32() / span,
            ),
            true,
        ))
    }
}

pub fn empty_fc01() -> Packet {
    let mut empty = [0u8; FC01_LEN];
    empty[..4].copy_from_slice(b"FC01");
    empty
}

fn send_fcs2(dst: &UdpSocket, session_token: [u8; 16], payload: Packet) -> io::Result<()> {
    let env = Fcs2UdpEnvelope {
        session_token,
        payload,
    };
    let wire = env
        .encode()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid fc01"))?;
    dst.send(&wire)?;
    Ok(())
}

fn hz_to_x10(hz: f32) -> u16 {
    if !hz.is_finite() || hz <= 0.0 {
        return 0;
    }
    (hz * 10.0).round().clamp(0.0, u16::MAX as f32) as u16
}

pub fn pump(
    rx: Receiver<PumpInput>,
    dst: UdpSocket,
    session_token: [u8; 16],
    stats_out: Arc<Mutex<InterpolatorStats>>,
    mut on_rates_line: Option<Box<dyn FnMut(String) + Send>>,
) -> io::Result<()> {
    let mut q = Queue::default();
    let mut timer = win_timer::HighResTimer::inactive();
    let mut next = Instant::now();
    let mut mark = next;
    let (mut reads, mut mixed, mut skipped, mut valid) = (0u32, 0u32, 0u32, 0u32);
    let mut intervals: VecDeque<(f32, u32, u32, u32, u32)> = VecDeque::with_capacity(4);
    let mut direct = false;
    let mut last_flags = 0u8;
    let mut paused = false;

    loop {
        let now = Instant::now();
        if now < next {
            thread::sleep(next - now);
        }
        let mut done = false;
        let mut just_paused = false;

        loop {
            match rx.try_recv() {
                Ok(PumpInput::Frame(ts, packet)) => {
                    if !paused {
                        direct = packet[6] != 0 || packet[7] != 0;
                        q.push(ts, *packet);
                        reads += 1;
                    }
                }
                Ok(PumpInput::Pause) => {
                    paused = true;
                    q.clear();
                    just_paused = true;
                    if let Ok(mut guard) = stats_out.lock() {
                        guard.paused_ack = true;
                        guard.hands_mask = 0;
                    }
                }
                Ok(PumpInput::Resume) => {
                    paused = false;
                    q.clear();
                    if let Ok(mut guard) = stats_out.lock() {
                        guard.paused_ack = false;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }

        let now = Instant::now();
        let output = if done || paused {
            None
        } else {
            q.sample(if now.saturating_duration_since(next) >= PERIOD {
                now
            } else {
                next.min(now)
            })
        };

        let flags = output.as_ref().map_or(0, |(p, _)| p[5]);
        timer.set_active(flags != 0);

        if just_paused {
            let _ = send_fcs2(&dst, session_token, empty_fc01());
        } else if let Some((packet, lerped)) =
            output.filter(|(p, _)| p[5] != 0 || (reads > 0 && last_flags != 0))
        {
            send_fcs2(&dst, session_token, packet)?;
            mixed += u32::from(lerped);
            valid += u32::from(packet[5] != 0);
        } else if last_flags != 0 {
            let _ = send_fcs2(&dst, session_token, empty_fc01());
        }

        let changed = last_flags != flags;
        let was_empty = last_flags == 0;
        last_flags = flags;

        if done {
            break;
        }

        next += PERIOD;
        if next <= now {
            let missed = now.duration_since(next).as_nanos() / PERIOD.as_nanos() + 1;
            skipped = skipped.saturating_add(missed.min(u32::MAX as u128) as u32);
            next = now + PERIOD;
        }

        if changed && (flags == 0 || was_empty) || just_paused {
            intervals.clear();
            mark = now;
            reads = 0;
            valid = 0;
            mixed = 0;
            skipped = 0;
        }

        if now.duration_since(mark) >= Duration::from_millis(250)
            || (changed && flags == 0)
            || just_paused
        {
            let secs = now.duration_since(mark).as_secs_f32();
            if intervals.len() == 4 {
                intervals.pop_front();
            }
            intervals.push_back((secs, reads, valid, mixed, skipped));
            let (period, input, count, blended, misses) = intervals
                .iter()
                .fold((0.0f32, 0u32, 0u32, 0u32, 0u32), |a, b| {
                    (a.0 + b.0, a.1 + b.1, a.2 + b.2, a.3 + b.3, a.4 + b.4)
                });
            let denom = period.max(0.001);
            let input_hz = input as f32 / denom;
            let output_hz = count as f32 / denom;

            if let Ok(mut guard) = stats_out.lock() {
                *guard = InterpolatorStats {
                    input_hz_x10: hz_to_x10(input_hz),
                    output_hz_x10: hz_to_x10(output_hz),
                    missed_window: misses,
                    direct_relay: direct,
                    hands_mask: flags,
                    paused_ack: paused,
                };
            }

            if let Some(cb) = on_rates_line.as_mut() {
                let line = format!(
                    "target_hz=100 input_hz={input_hz:.2} output_hz={output_hz:.2} valid_hz={output_hz:.2} interpolated={blended} missed={misses} hands={flags} buffer_ms={} direct={} paused={} pid={}\n",
                    DELAY.as_millis(),
                    u8::from(direct),
                    u8::from(paused),
                    std::process::id()
                );
                cb(line);
            }

            mark = now;
            reads = 0;
            valid = 0;
            mixed = 0;
            skipped = 0;
        }
    }
    Ok(())
}
