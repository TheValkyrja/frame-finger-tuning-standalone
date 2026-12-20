use frame_protocol::stream::{Fc01Header, FC01_LEN};
pub type Packet = [u8; FC01_LEN];
const TTL: u64 = 45_000_000;

#[derive(Default, Copy, Clone)]
pub struct Driver {
    pub pid: i32,
    pub mask: u8,
}
#[derive(Default)]
pub struct Frames {
    pid: i32,
    mode: u8,
    latest: u64,
    hands: [Option<(u64, [u8; 992])>; 2],
    sent: Option<u64>,
    last: u64,
    flags: u8,
}
impl Frames {
    pub fn driver(&mut self, pid: i32) {
        if self.pid != pid {
            *self = Self {
                pid,
                flags: self.flags,
                ..Self::default()
            };
        }
    }
    pub fn add(&mut self, packet: &[u8], now: u64, owner: u32, uid: u32, pid: i32) {
        if pid <= 0 || pid != self.pid || owner != uid || packet.len() != 1008 {
            return;
        }
        let Ok(bytes) = packet[..8].try_into() else {
            return;
        };
        let stamp = u64::from_le_bytes(bytes);
        let mode = packet[8];
        let side = packet[9] as usize;
        if side > 1 || !(1..=14).contains(&mode) || mode & 3 == 3 || !fresh(now, stamp) {
            return;
        }
        if self.mode != mode {
            if stamp < self.latest {
                return;
            }
            self.mode = mode;
            self.hands = [None, None];
        }
        if self.hands[side].is_some_and(|(s, _)| stamp <= s) {
            return;
        }
        let mut data = [0; 992];
        data.copy_from_slice(&packet[16..]);
        self.hands[side] = Some((stamp, data));
        self.latest = self.latest.max(stamp);
    }
    pub fn publish(&mut self, now: u64, mask: u8) -> Option<Packet> {
        let mut flags = 0;
        let mut out = [0; FC01_LEN];
        for (i, hand) in self.hands.iter_mut().enumerate() {
            if let Some((_, bones)) = hand
                .as_ref()
                .filter(|(stamp, _)| fresh(now, *stamp) && mask & (1 << i) != 0)
            {
                flags |= 1 << i;
                out[8 + i * 992..8 + (i + 1) * 992].copy_from_slice(bones);
            } else {
                *hand = None;
            }
        }
        if flags == self.flags
            && (if flags == 0 {
                now.saturating_sub(self.last) < 50_000_000
            } else {
                self.sent == Some(self.latest)
            })
        {
            return None;
        }
        let stamp = if flags == 0 { now } else { self.latest };
        let header = Fc01Header {
            mode: self.mode,
            flags,
            timestamp: Fc01Header::timestamp_from_ms(stamp / 1_000_000),
        };
        out[..8].copy_from_slice(&header.encode().ok()?);
        self.flags = flags;
        self.sent = Some(self.latest);
        self.last = now;
        Some(out)
    }
}
fn fresh(now: u64, stamp: u64) -> bool {
    now.checked_sub(stamp).is_some_and(|d| d < TTL)
}
