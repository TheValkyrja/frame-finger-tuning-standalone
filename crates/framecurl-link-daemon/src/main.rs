#![cfg_attr(not(test), windows_subsystem = "windows")]

use framecurl_link_daemon::{
    discovery::{resolve_candidates, SystemDiscovery},
    session::{run_tls_session, SessionError},
    store::{default_link_dir, write_atomic_text, FilePeerStore, PeerStore},
    telemetry::{read_logged_steamvr_version, FileDriverStatusReader},
};
use std::{
    env,
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    sync::atomic::AtomicBool,
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

fn parse_session_token(hex_str: &str) -> Option<Zeroizing<[u8; 16]>> {
    let s = hex_str.trim();
    if s.len() != 32 || !s.is_ascii() {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 16]);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn write_status(root: &std::path::Path, msg: &str) {
    let line = format!("pid={} {msg}\n", std::process::id());
    write_atomic_text(root, "auto-status.txt", &line);
}

fn run_daemon() -> Result<(), &'static str> {
    let root = default_link_dir().map_err(|_| "missing_appdata")?;
    let udp_port: u16 = env::var("FRAMECURL_UDP_PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .filter(|&p| p >= 1024)
        .ok_or("missing_udp_port")?;
    let session_token = env::var("FRAMECURL_SESSION_TOKEN")
        .ok()
        .and_then(|s| parse_session_token(&s))
        .ok_or("missing_session_token")?;
    let expected_driver_pid = Some(
        env::var("FRAMECURL_DRIVER_PID")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|v| *v != 0)
            .ok_or("missing_driver_pid")?,
    );

    let store = FilePeerStore::new(&root);
    let status_reader = FileDriverStatusReader::new(&root);
    let discovery = SystemDiscovery::from_local_appdata().ok_or("missing_openvr")?;
    let steamvr_ver = read_logged_steamvr_version(discovery.openvr_log_dir().as_deref());
    let stop = AtomicBool::new(false);

    let (diagnostics, rx) = std::sync::mpsc::sync_channel::<String>(1);
    let root_rates = root.clone();
    thread::spawn(move || {
        while let Ok(line) = rx.recv() {
            write_atomic_text(&root_rates, "rates.txt", &line);
        }
    });
    let mut preferred: Option<SocketAddr> = None;
    let mut tries: usize = 0;

    loop {
        let peer = match store.load() {
            Ok(Some(p)) => p,
            Ok(None) => {
                write_status(&root, "waiting-for-pairing");
                thread::sleep(Duration::from_secs(2));
                continue;
            }
            Err(_) => {
                write_status(&root, "pairing-error");
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        let candidates = resolve_candidates(&peer, &discovery, preferred, tries.is_multiple_of(5));
        if candidates.is_empty() {
            write_status(&root, "waiting-for-headset-address");
            tries = tries.wrapping_add(1);
            thread::sleep(Duration::from_millis(1200));
            continue;
        }

        write_status(&root, "waiting-for-steam-link");
        let mut auth_error = false;
        for addr in candidates {
            let Ok(sock) = TcpStream::connect_timeout(&addr, Duration::from_millis(1000)) else {
                continue;
            };
            let Ok(udp_dst) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
                continue;
            };
            if udp_dst.connect((Ipv4Addr::LOCALHOST, udp_port)).is_err() {
                continue;
            }

            let sender = diagnostics.clone();
            let rates_cb: Box<dyn FnMut(String) + Send> = Box::new(move |line| {
                let _ = sender.try_send(line);
            });
            let root_status = root.clone();
            let mut authenticated = false;
            let res = run_tls_session(
                sock,
                &peer,
                *session_token,
                udp_dst,
                &status_reader,
                expected_driver_pid,
                &steamvr_ver,
                &stop,
                |msg| {
                    if msg == "authenticated" {
                        authenticated = true;
                        if let SocketAddr::V4(v4) = addr {
                            let _ = store.refresh(&peer, *v4.ip());
                        }
                    }
                    write_status(&root_status, msg);
                },
                Some(rates_cb),
            );
            if authenticated {
                preferred = Some(addr);
            }
            match res {
                Ok(()) => {
                    tries = 0;
                    break;
                }
                Err(SessionError::TlsOrCertRejected | SessionError::AuthRejected) => {
                    auth_error = true;
                    write_status(&root, "pairing-or-certificate-error");
                }
                Err(SessionError::ProtocolViolation | SessionError::Io) => {}
            }
        }

        tries = tries.wrapping_add(1);
        thread::sleep(Duration::from_millis(if auth_error { 2500 } else { 900 }));
    }
}

fn main() {
    if let Err(code) = run_daemon() {
        if let Ok(root) = default_link_dir() {
            write_status(&root, code);
        }
    }
}
