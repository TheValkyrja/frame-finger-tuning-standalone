use crate::devices::valid_usb_serial;
use crate::error::{AdbError, Result};
use crate::exec::AdbExecutor;
use crate::probe::{probe_bound, usb_transport};
use frame_protocol::peer::{valid_peer_id, PairedVia, PeerConfigV2, ProtocolHint};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const MAX_PAIR_RESPONSE_BYTES: usize = 20_000;
const REMOTE_PAIR_CMD: &str =
    "exec \"$HOME/.local/share/frame-finger-release/manager/current/frame-tuning-relay\" direct-pair-usb";

#[derive(Serialize)]
struct DirectPairRequest<'a> {
    pc_name: &'a str,
    peer_id: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectPairResponse {
    id: String,
    key: [u8; 32],
    cert_der: Vec<u8>,
    port: u16,
    hostname: Option<String>,
}

impl Drop for DirectPairResponse {
    fn drop(&mut self) {
        self.id.zeroize();
        self.key.zeroize();
        self.cert_der.zeroize();
        self.hostname.zeroize();
        self.port = 0;
    }
}

fn valid_pc_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.chars().any(char::is_control)
}

fn generate_peer_id() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *bytes)
        .map_err(|_| AdbError::RandomFailed)?;
    let mut out = Zeroizing::new(String::with_capacity(32));
    for b in bytes.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Perform zero-SAS physical USB direct pairing over the explicitly selected USB serial.
///
/// Parameters are passed via single-line JSON on stdin (avoiding remote shell word splitting
/// or injection for PC names containing spaces/quotes), and the key material is read strictly
/// in memory over `adb shell -T` into a `Zeroizing<PeerConfigV2>`.
pub fn direct_pair_usb(
    exec: &dyn AdbExecutor,
    serial: &str,
    pc_name: &str,
    existing_peer_id: Option<&str>,
) -> Result<Zeroizing<PeerConfigV2>> {
    if !valid_usb_serial(serial) {
        return Err(AdbError::InvalidSerial);
    }
    if !valid_pc_name(pc_name) {
        return Err(AdbError::InvalidInput("pc_name"));
    }

    let peer_id = match existing_peer_id {
        Some(id) => {
            if !valid_peer_id(id) {
                return Err(AdbError::InvalidInput("peer_id"));
            }
            Zeroizing::new(id.to_owned())
        }
        None => generate_peer_id()?,
    };

    // Re-verify target is an authorized native Steam Frame Linux ARM64 host.
    let id = usb_transport(exec, serial)?;
    let _host = probe_bound(exec, &id)?;

    let req = DirectPairRequest {
        pc_name,
        peer_id: &peer_id,
    };
    let mut stdin_json = Zeroizing::new(
        serde_json::to_vec(&req).map_err(|_| AdbError::InvalidInput("pair_request_json"))?,
    );
    stdin_json.push(b'\n');

    let out = exec.run_capture(
        &["-t", &id, "shell", "-T", REMOTE_PAIR_CMD],
        Some(&stdin_json),
        MAX_PAIR_RESPONSE_BYTES,
    )?;
    if out.exit_code != Some(0) {
        return Err(AdbError::CommandFailed {
            step: "direct_pair_usb",
            code: out.exit_code,
        });
    }

    parse_reply(&out.stdout, &peer_id, PairedVia::UsbAdb)
}

const PAIR:&str="exec \"$HOME/.local/share/frame-finger-release/manager/current/frame-tuning-relay\" direct-pair-local";
const REVOKE:&str="exec \"$HOME/.local/share/frame-finger-release/manager/current/frame-tuning-relay\" revoke-local";
pub fn pair_local(
    exec: &dyn crate::Remote,
    id: &str,
    name: &str,
) -> Result<Zeroizing<PeerConfigV2>> {
    if !valid_peer_id(id) || !valid_pc_name(name) {
        return Err(AdbError::InvalidInput("peer"));
    }
    let via = exec.via();
    let request = Zeroizing::new(format!(
        "{}\n",
        serde_json::json!({"peer_id":id,"pc_name":name,"paired_via":via})
    ));
    let out = exec.run(PAIR, Some(request.as_bytes()), MAX_PAIR_RESPONSE_BYTES)?;
    if out.exit_code != Some(0) {
        return Err(AdbError::CommandFailed {
            step: "pair",
            code: out.exit_code,
        });
    }
    parse_reply(&out.stdout, id, via)
}
pub fn revoke_local(exec: &dyn crate::Remote, id: &str) -> Result<()> {
    if !valid_peer_id(id) {
        return Err(AdbError::InvalidInput("peer"));
    }
    let request = format!("{}\n", serde_json::json!({"peer_id":id}));
    let out = exec.run(REVOKE, Some(request.as_bytes()), 128)?;
    if out.exit_code == Some(0) && out.stdout.as_slice() == b"{\"revoked\":true}\n" {
        Ok(())
    } else {
        Err(AdbError::InvalidPairingResponse)
    }
}
fn parse_reply(bytes: &[u8], peer_id: &str, via: PairedVia) -> Result<Zeroizing<PeerConfigV2>> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|_| AdbError::InvalidPairingResponse)?
        .trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(AdbError::InvalidPairingResponse);
    }

    let mut resp: DirectPairResponse =
        serde_json::from_str(trimmed).map_err(|_| AdbError::InvalidPairingResponse)?;
    if resp.id != peer_id {
        return Err(AdbError::InvalidPairingResponse);
    }

    let peer = Zeroizing::new(PeerConfigV2 {
        version: 2,
        id: std::mem::take(&mut resp.id),
        key: resp.key,
        cert_der: std::mem::take(&mut resp.cert_der),
        port: resp.port,
        hostname: resp.hostname.take().filter(|h| !h.is_empty()),
        host_cache: None,
        protocol_hint: ProtocolHint::Fca2,
        paired_via: via,
    });
    peer.validate()?;
    Ok(peer)
}
