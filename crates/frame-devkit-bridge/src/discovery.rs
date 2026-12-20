use super::probe;
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

const SERVICE: &str = "_steamos-devkit._tcp.local";
fn query() -> Vec<u8> {
    let mut q = vec![0; 12];
    q[5] = 1;
    for label in SERVICE.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    // Legacy unicast reply requested from an ephemeral port.
    q.extend([0, 0, 12, 0x80, 1]);
    q
}
fn u16at(data: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]))
}
fn name(data: &[u8], cursor: &mut usize) -> Option<String> {
    let mut p = *cursor;
    let mut jump = false;
    let mut labels = Vec::new();
    let mut size = 0;
    for _ in 0..64 {
        let n = *data.get(p)? as usize;
        if n & 192 == 192 {
            if !jump {
                *cursor = p + 2;
                jump = true;
            }
            let ptr = (u16at(data, p)? & 0x3fff) as usize;
            if ptr >= p {
                return None;
            }
            p = ptr;
            continue;
        }
        if n > 63 {
            return None;
        }
        p += 1;
        if n == 0 {
            if !jump {
                *cursor = p;
            }
            return Some(labels.join("."));
        }
        size += n + 1;
        if size > 255 {
            return None;
        }
        let label = std::str::from_utf8(data.get(p..p + n)?).ok()?;
        if label.chars().any(char::is_control) {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        p += n;
    }
    None
}
fn advertised(data: &[u8]) -> Option<()> {
    if u16at(data, 2)? & 0x800f != 0x8000 {
        return None;
    }
    let mut p = 12;
    for _ in 0..u16at(data, 4)?.min(20) {
        name(data, &mut p)?;
        p += 4;
    }
    let count = u16at(data, 6)? as usize + u16at(data, 8)? as usize + u16at(data, 10)? as usize;
    for _ in 0..count.min(128) {
        let owner = name(data, &mut p)?;
        let ty = u16at(data, p)?;
        let class = u16at(data, p + 2)? & 0x7fff;
        let ttl = u16at(data, p + 4)? | u16at(data, p + 6)?;
        let n = u16at(data, p + 8)? as usize;
        p += 10;
        data.get(p..p + n)?;
        if ty == 12 && class == 1 && owner == SERVICE && ttl > 0 {
            let mut end = p;
            if name(data, &mut end)?.ends_with(&format!(".{SERVICE}")) && end == p + n {
                return Some(());
            }
        }
        p += n;
    }
    None
}
fn browse() -> io::Result<BTreeSet<Ipv4Addr>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    sock.set_multicast_ttl_v4(1)?;
    sock.send_to(&query(), (Ipv4Addr::new(224, 0, 0, 251), 5353))?;
    let deadline = Instant::now() + Duration::from_millis(1550);
    let mut results = BTreeSet::new();
    let mut packet = [0; 8192];
    while results.len() < 8 {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        sock.set_read_timeout(Some(left))?;
        match sock.recv_from(&mut packet) {
            Ok((n, SocketAddr::V4(src)))
                if src.port() == 5353
                    && frame_protocol::peer::is_valid_private_ipv4(*src.ip())
                    && advertised(&packet[..n]).is_some() =>
            {
                results.insert(*src.ip());
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(results)
}
pub fn discover() -> Vec<Ipv4Addr> {
    // Only probe the sender of a matching advertisement. Never trust arbitrary
    // address records as destinations or enumerate a subnet.
    let candidates = browse().unwrap_or_default();
    thread::scope(|scope| {
        let jobs: Vec<_> = candidates
            .into_iter()
            .map(|ip| scope.spawn(move || probe(ip).ok().map(|_| ip)))
            .collect();
        jobs.into_iter()
            .filter_map(|j| j.join().ok().flatten())
            .collect()
    })
}
#[test]
fn mdns_requires_a_real_service_ptr() {
    let mut q = query();
    q[2] = 0x84;
    q[7] = 1;
    q.extend([
        192, 12, 0, 12, 0, 1, 0, 0, 0, 30, 0, 8, 5, b'f', b'r', b'a', b'm', b'e', 192, 12,
    ]);
    assert!(advertised(&q).is_some());
    q.pop();
    assert!(advertised(&q).is_none());
    assert!(name(&[192, 0], &mut 0).is_none());
}
