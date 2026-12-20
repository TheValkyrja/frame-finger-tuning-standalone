use crate::{probe, AdbError, AdbExecutor, CommandOutput, NativeHostInfo, Result};
use frame_protocol::peer::{PairedVia, PeerConfigV2};
use sha2::{Digest, Sha256};
use std::path::Path;

/// A single authenticated transport. Never reselect a device between steps.
pub trait Remote {
    fn bind_machine(&self, _machine: &str) -> Result<()> {
        Ok(())
    }
    fn run(&self, script: &str, input: Option<&[u8]>, limit: usize) -> Result<CommandOutput>;
    fn upload(&self, local: &Path, dest: &str) -> Result<()>;
    fn via(&self) -> PairedVia;
    fn run_install(&self, script: &str, on_line: &mut dyn FnMut(&str)) -> Result<Option<i32>> {
        let out = self.run(script, None, 65536)?;
        for line in std::str::from_utf8(&out.stdout)
            .map_err(|_| AdbError::InvalidInput("receipt"))?
            .lines()
        {
            on_line(line)
        }
        Ok(out.exit_code)
    }
}
pub struct Usb<'a> {
    exec: &'a dyn AdbExecutor,
    id: String,
}
impl<'a> Usb<'a> {
    pub fn bind(exec: &'a dyn AdbExecutor, serial: &str) -> Result<Self> {
        Ok(Self {
            exec,
            id: probe::usb_transport(exec, serial)?,
        })
    }
}
// Non-interactive shells may lack the login environment even when the
// per-user bus is up. Bind to the current UID, never to caller input.
fn user_shell(script: &str) -> String {
    format!("export XDG_RUNTIME_DIR=/run/user/$(id -u); export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus; {script}")
}
impl Remote for Usb<'_> {
    fn run(&self, script: &str, input: Option<&[u8]>, limit: usize) -> Result<CommandOutput> {
        self.exec.run_capture(
            &["-t", &self.id, "shell", "-T", &user_shell(script)],
            input,
            limit,
        )
    }
    fn upload(&self, local: &Path, dest: &str) -> Result<()> {
        self.exec.push_file(&self.id, local, dest)
    }
    fn via(&self) -> PairedVia {
        PairedVia::UsbAdb
    }
    fn run_install(&self, script: &str, on_line: &mut dyn FnMut(&str)) -> Result<Option<i32>> {
        self.exec.run_streaming(
            &["-t", &self.id, "shell", "-T", &user_shell(script)],
            on_line,
        )
    }
}
pub(crate) fn native(exec: &dyn Remote) -> Result<NativeHostInfo> {
    let out = exec.run(probe::PROBE_SCRIPT, None, 8192)?;
    if out.exit_code != Some(0) {
        return Err(AdbError::InvalidInput("probe"));
    }
    probe::parse_probe_output(
        std::str::from_utf8(&out.stdout).map_err(|_| AdbError::InvalidInput("host"))?,
    )
}
pub struct Target {
    pub machine: String,
    pub owns_peer: bool,
    pub installed: Option<String>,
    pub driver_release_id: Option<String>,
    pub driver_present: bool,
    pub driver_registered: bool,
    pub streaming: bool,
}
const IDENTITY: &str = r#"python3 -B -c '
import base64, hashlib, json, os, pathlib, subprocess, sys
if os.getuid()==0 or subprocess.run(["systemctl","--user","show-environment"],stdout=subprocess.DEVNULL).returncode:
    sys.exit(2)
home=pathlib.Path.home()
root=home/".local/share/framecurl-auto"
rel=home/".local/share/frame-finger-release"
machine=pathlib.Path("/etc/machine-id").read_text().strip()
if len(machine)!=32 or not all(c in "0123456789abcdef" for c in machine):
    sys.exit(3)
result={
    "machine":hashlib.sha256(("frame-device-v1:"+machine).encode()).hexdigest(),
    "driver_present":(rel/"frame_finger_correction/bin/linuxarm64/driver_frame_finger_correction.so").is_file(),
    "driver_registered":False,
    "streaming":False,
}
try:
    result["driver_registered"]=subprocess.run(["/opt/steamvr/bin/linuxarm64/vrpathreg","finddriver","frame_finger_correction"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
except OSError:
    pass
try:
    result["streaming"]=subprocess.run(["pgrep","-u",str(os.getuid()),"-x","vrlinkrunthread"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
except OSError:
    pass
peer=json.loads(sys.stdin.readline())["peer"]
if peer and len(peer)==32 and all(c in "0123456789abcdef" for c in peer):
    cert=root/"leaf.pem"
    key=root/"pairs"/peer
    if cert.is_file() and key.is_file() and not cert.is_symlink() and not key.is_symlink() and key.stat().st_size==32:
        der=base64.b64decode("".join(l for l in cert.read_text().splitlines() if not l.startswith("-----")),validate=True)
        result["cert"]=hashlib.sha256(der).hexdigest()
        result["binding"]=hashlib.sha256(key.read_bytes()).hexdigest()
manifest=rel/"manager/current/bundle-manifest.json"
if manifest.is_file():
    raw=manifest.read_bytes()
    result["installed"]=hashlib.sha256(raw).hexdigest()
    try:
        rid=json.loads(raw).get("driver_release_id")
        if isinstance(rid,str) and len(rid)==64:
            result["driver_release_id"]=rid
    except Exception:
        pass
print(json.dumps(result))
'"#;
pub fn inspect(exec: &dyn Remote, existing: Option<&PeerConfigV2>) -> Result<Target> {
    if !native(exec)?.user_bus_ready {
        return Err(AdbError::InvalidInput("user_bus"));
    }
    let input = format!("{}\n", serde_json::json!({"peer":existing.map(|p|&p.id)}));
    let out = exec.run(IDENTITY, Some(input.as_bytes()), 2048)?;
    let bad = || AdbError::InvalidInput("identity");
    if out.exit_code != Some(0) {
        return Err(bad());
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|_| bad())?;
    let machine = v["machine"]
        .as_str()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(bad)?;
    exec.bind_machine(machine)?;
    let owns_peer = existing.is_some_and(|p| {
        v["cert"] == format!("{:x}", Sha256::digest(&p.cert_der))
            && v["binding"] == format!("{:x}", Sha256::digest(p.key))
    });
    Ok(Target {
        machine: machine.into(),
        owns_peer,
        installed: v["installed"].as_str().map(str::to_owned),
        driver_release_id: v["driver_release_id"]
            .as_str()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_owned),
        driver_present: v["driver_present"].as_bool().unwrap_or(false),
        driver_registered: v["driver_registered"].as_bool().unwrap_or(false),
        streaming: v["streaming"].as_bool().unwrap_or(false),
    })
}
