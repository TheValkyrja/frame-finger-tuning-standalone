use super::*;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, UnixTime},
    ServerConfig,
};
use std::fs::OpenOptions;
use subtle::ConstantTimeEq;

pub struct Device {
    _lease: Option<File>,
    pub tls: Arc<ServerConfig>,
    pub der: Vec<u8>,
    pub port: u16,
    pub hostname: String,
}
pub struct Store(PathBuf);
#[allow(deprecated)] // The workspace pins rustls' ring provider.
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
fn good_tomorrow(cert: &CertificateDer<'_>) -> Result<bool> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert.clone().into_owned())
        .map_err(|_| invalid())?;
    let parsed = rustls::server::ParsedCertificate::try_from(cert).map_err(|_| invalid())?;
    let tomorrow =
        UnixTime::since_unix_epoch(Duration::from_millis(clock_ms()) + Duration::from_secs(86400));
    match rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &roots,
        &[],
        tomorrow,
        provider().signature_verification_algorithms.all,
    ) {
        Ok(()) => Ok(true),
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. },
        )) => Ok(false),
        Err(_) => Err(invalid()),
    }
}
fn private(p: &Path, mode: u32) -> Result<()> {
    let meta = p.symlink_metadata()?;
    if !(if mode == 0o700 {
        meta.is_dir()
    } else {
        meta.is_file()
    }) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::getuid() } || meta.nlink() > 1 && meta.is_file() {
            return Err(invalid());
        }
        if meta.mode() & 0o777 != mode {
            fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}
fn sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
fn options() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    o
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or_else(invalid)?;
    let temp = path.with_extension(format!(
        "{}.tmp",
        path.extension().unwrap_or_default().to_string_lossy()
    ));
    if temp.try_exists()? {
        fs::remove_file(&temp)?;
    }
    let mut file = options().create_new(true).open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)?;
    sync(dir)
}
fn erase(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
impl Store {
    pub fn open(home: &Path) -> Result<Self> {
        if !home.is_absolute() {
            return Err(invalid());
        }
        let root = home.join(".local/share/framecurl-auto");
        for dir in [&root, &root.join("pairs")] {
            fs::create_dir_all(dir)?;
            private(dir, 0o700)?;
        }
        Ok(Self(root))
    }
    fn lock(&self) -> Result<File> {
        let f = options()
            .create(true)
            .truncate(false)
            .open(self.0.join(".relay.lock"))?;
        f.lock()?;
        self.recover()?;
        Ok(f)
    }
    // All readers, including the USB process, take the same lock. A journal
    // contains only a validated id and old metadata, never the pairing secret.
    fn recover(&self) -> Result<()> {
        let journal = self.0.join(".pending");
        if journal.try_exists()? {
            let (id, had_key, old): (String, bool, Vec<HeadsetPeerEntry>) =
                serde_json::from_slice(&fs::read(&journal)?)?;
            if !valid_peer_id(&id) {
                return Err(invalid());
            }
            let p = self.0.join("pairs").join(id);
            if had_key {
                let backup = self.0.join(".old-key");
                private(&backup, 0o600)?;
                write(&p, &Zeroizing::new(fs::read(backup)?))?;
            } else {
                erase(&p)?;
            }
            write(&self.0.join("peers.json"), &serde_json::to_vec(&old)?)?;
            erase(&journal)?;
            sync(&self.0)?;
        }
        erase(&self.0.join(".old-key"))
    }
    fn list(&self) -> Result<Vec<HeadsetPeerEntry>> {
        let p = self.0.join("peers.json");
        let mut items: Vec<HeadsetPeerEntry> = if p.try_exists()? {
            private(&p, 0o600)?;
            serde_json::from_slice(&fs::read(p)?)?
        } else {
            Vec::new()
        };
        if items.iter().any(|x| !valid_peer_id(&x.peer_id)) {
            return Err(invalid());
        }
        items.retain(|e| self.0.join("pairs").join(&e.peer_id).is_file());
        for entry in fs::read_dir(self.0.join("pairs"))? {
            let e = entry?;
            let id = e.file_name().to_string_lossy().into_owned();
            if valid_peer_id(&id)
                && e.file_type()?.is_file()
                && !items.iter().any(|p| p.peer_id == id)
            {
                items.push(HeadsetPeerEntry {
                    peer_id: id,
                    pc_name: "Legacy PC".into(),
                    paired_via: PairedVia::LegacySsh,
                    created_unix_ms: 0,
                    protocol_ver: 1,
                });
            }
        }
        Ok(items)
    }
    pub fn peers(&self) -> Result<Vec<HeadsetPeerEntry>> {
        let _lock = self.lock()?;
        self.list()
    }
    pub fn authenticated(&self, id: &str, key: &[u8; 32]) -> Result<String> {
        if !valid_peer_id(id) {
            return Err(invalid());
        }
        let _lock = self.lock()?;
        let p = self.0.join("pairs").join(id);
        private(&p, 0o600)?;
        let mut file = File::open(p)?;
        let mut actual = Zeroizing::new([0; 32]);
        file.read_exact(&mut *actual)?;
        if file.read(&mut [0; 1])? != 0 || !bool::from(actual.ct_eq(key)) {
            return Err(invalid());
        }
        self.list()?
            .into_iter()
            .find(|v| v.peer_id == id)
            .map(|e| e.pc_name)
            .ok_or_else(invalid)
    }
    pub fn revoke(&self, id: &str) -> Result<()> {
        self.change(id, None, true)
    }
    // Keep lookup and creation under the same store lock. A retry may
    // recover this operation only, never replace a different peer.
    pub fn issue(&self, id: &str, name: &str, key: &mut [u8; 32], via: PairedVia) -> Result<()> {
        if !valid_peer_id(id) {
            return Err(invalid());
        }
        let _lock = self.lock()?;
        let path = self.0.join("pairs").join(id);
        if path.try_exists()? {
            private(&path, 0o600)?;
            if !self.list()?.iter().any(|e| {
                e.peer_id == id && e.pc_name == name && e.paired_via == via && e.protocol_ver == 2
            }) {
                return Err(invalid());
            }
            let mut f = File::open(path)?;
            f.read_exact(key)?;
            if f.read(&mut [0; 1])? != 0 {
                return Err(invalid());
            }
            return Ok(());
        }
        self.change_locked(
            id,
            Some((
                HeadsetPeerEntry {
                    peer_id: id.into(),
                    pc_name: name.into(),
                    paired_via: via,
                    created_unix_ms: clock_ms(),
                    protocol_ver: 2,
                },
                key,
            )),
            false,
        )
    }
    #[cfg(test)]
    pub fn commit(
        &self,
        id: &str,
        name: &str,
        key: &[u8; 32],
        via: PairedVia,
        replace: bool,
    ) -> Result<()> {
        self.change(
            id,
            Some((
                HeadsetPeerEntry {
                    peer_id: id.into(),
                    pc_name: name.into(),
                    paired_via: via,
                    created_unix_ms: clock_ms(),
                    protocol_ver: 2,
                },
                key,
            )),
            replace,
        )
    }
    fn change(
        &self,
        id: &str,
        new: Option<(HeadsetPeerEntry, &[u8; 32])>,
        replace: bool,
    ) -> Result<()> {
        if !valid_peer_id(id) {
            return Err(invalid());
        }
        let _lock = self.lock()?;
        self.change_locked(id, new, replace)
    }
    fn change_locked(
        &self,
        id: &str,
        new: Option<(HeadsetPeerEntry, &[u8; 32])>,
        replace: bool,
    ) -> Result<()> {
        let path = self.0.join("pairs").join(id);
        let journal = self.0.join(".pending");
        let backup = self.0.join(".old-key");
        let mut items = self.list()?;
        let had = path.try_exists()?;
        if had {
            if !replace {
                return Err(invalid());
            }
            private(&path, 0o600)?;
            write(&backup, &Zeroizing::new(fs::read(&path)?))?;
        }
        write(&journal, &serde_json::to_vec(&(id, had, &items))?)?;
        items.retain(|v| v.peer_id != id);
        let result = (|| {
            if let Some((entry, key)) = new {
                items.push(entry);
                Response::Peers {
                    peers: items.clone(),
                }
                .encode_line()
                .map_err(|_| invalid())?;
                write(&path, key)?;
            } else {
                erase(&path)?;
                sync(&self.0.join("pairs"))?;
            }
            write(&self.0.join("peers.json"), &serde_json::to_vec(&items)?)?;
            erase(&journal)
        })();
        if result.is_err() {
            self.recover()?;
        } else {
            sync(&self.0)?;
            erase(&backup)?;
        }
        result
    }
    pub fn device(&self) -> Result<Device> {
        self.open_device(false)
    }
    pub fn open_device(&self, serving: bool) -> Result<Device> {
        let _lock = self.lock()?;
        // Serialize startup with offline USB. A running relay owns the lease
        // until its last stream/window has gone away, even across a crash of the CLI.
        let lease = options()
            .create(true)
            .truncate(false)
            .open(self.0.join(".identity.lock"))?;
        let live = match lease.try_lock() {
            Ok(()) => false,
            Err(std::fs::TryLockError::WouldBlock) if !serving => true,
            Err(e) => return Err(e.into()),
        };
        let binding = self.0.join(".live-identity");
        let cert = self.0.join("leaf.pem");
        let key = self.0.join("leaf.key");
        let port_path = self.0.join("port");
        let port = if port_path.try_exists()? {
            private(&port_path, 0o600)?;
            fs::read_to_string(&port_path)?
                .trim()
                .parse::<u16>()
                .map_err(|_| invalid())?
        } else {
            if live {
                return Err(invalid());
            }
            let p = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?
                .local_addr()?
                .port();
            write(&port_path, p.to_string().as_bytes())?;
            p
        };
        if !valid_port(port) {
            return Err(invalid());
        }
        let renew = if cert.try_exists()? && key.try_exists()? {
            private(&cert, 0o600)?;
            private(&key, 0o600)?;
            !good_tomorrow(&CertificateDer::from_pem_file(&cert).map_err(|_| invalid())?)?
        } else {
            true
        };
        if renew && live {
            return Err(invalid());
        }
        if renew {
            use rcgen::{
                CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
                KeyPair, PKCS_ECDSA_P256_SHA256,
            };
            let mut params =
                CertificateParams::new(vec!["framecurl.local".into()]).map_err(|_| invalid())?;
            params.distinguished_name = DistinguishedName::new();
            params
                .distinguished_name
                .push(DnType::CommonName, "framecurl.local");
            params.is_ca = IsCa::ExplicitNoCa;
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.not_after = (SystemTime::now() + Duration::from_secs(1825 * 86400)).into();
            let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| invalid())?;
            let leaf = params.self_signed(&kp).map_err(|_| invalid())?;
            let pem = Zeroizing::new(kp.serialize_pem());
            write(&key, pem.as_bytes())?;
            write(&cert, leaf.pem().as_bytes())?;
        }
        let leaf = CertificateDer::from_pem_file(cert).map_err(|_| invalid())?;
        let key = PrivateKeyDer::from_pem_file(key).map_err(|_| invalid())?;
        let der = leaf.to_vec();
        let mut tls = ServerConfig::builder_with_provider(provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .map_err(|_| invalid())?;
        tls.send_tls13_tickets = 0;
        let hostname = fs::read_to_string("/etc/hostname")
            .ok()
            .and_then(|s| s.trim().split('.').next().map(|x| format!("{x}.local")))
            .filter(|h| valid_local_hostname(h))
            .unwrap_or_else(|| "frame.local".into());
        let hash = ring::digest::digest(&ring::digest::SHA256, &der);
        let tag = format!("{port} {}", hex(hash.as_ref()));
        if serving {
            write(&binding, tag.as_bytes())?;
        } else if live && fs::read_to_string(binding)? != tag {
            return Err(invalid());
        }
        Ok(Device {
            _lease: serving.then_some(lease),
            tls: tls.into(),
            der,
            port,
            hostname,
        })
    }
}
