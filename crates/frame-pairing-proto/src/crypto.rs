use super::*;
use ring::{
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
type Secret<const N: usize> = Zeroizing<[u8; N]>;
pub fn random<const N: usize>() -> PairResult<Secret<N>> {
    let mut bytes = Zeroizing::new([0; N]);
    SystemRandom::new()
        .fill(&mut *bytes)
        .map_err(|_| "random")?;
    Ok(bytes)
}
pub fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * bytes.len());
    for b in bytes {
        s.push(TABLE[(b >> 4) as usize] as char);
        s.push(TABLE[(b & 15) as usize] as char);
    }
    s
}
pub fn parse<const N: usize>(s: &str) -> PairResult<Secret<N>> {
    if !s.is_ascii() || s.len() != 2 * N {
        return Err("protocol");
    }
    let mut out = Zeroizing::new([0; N]);
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "protocol")?;
    }
    Ok(out)
}
struct Size(usize);
impl hkdf::KeyType for Size {
    fn len(&self) -> usize {
        self.0
    }
}
fn expand<const N: usize>(prk: &hkdf::Prk, label: &[u8]) -> PairResult<Secret<N>> {
    let mut out = Zeroizing::new([0; N]);
    prk.expand(&[label], Size(N))
        .map_err(|_| "hkdf")?
        .fill(&mut *out)
        .map_err(|_| "hkdf")?;
    Ok(out)
}
pub struct Keys {
    pub sas: Zeroizing<String>,
    kc: Secret<32>,
    digest: [u8; 32],
}
impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys [redacted]")
    }
}
impl Keys {
    pub fn derive(conn: &rustls::Connection, digest: [u8; 32]) -> PairResult<Self> {
        let mut ekm = Zeroizing::new([0; 32]);
        conn.export_keying_material(&mut *ekm, EXPORTER_LABEL, Some(&digest))
            .map_err(|_| "exporter")?;
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &digest).extract(&*ekm);
        Ok(Self {
            sas: Zeroizing::new(format_sas_from_bytes(*expand(&prk, SAS_LABEL)?)),
            kc: expand(&prk, KC_LABEL)?,
            digest,
        })
    }
    fn input(&self, label: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(
            label.len() + 32 + parts.iter().map(|p| p.len()).sum::<usize>(),
        ));
        v.extend(label);
        v.extend(self.digest);
        for p in parts {
            v.extend(*p)
        }
        v
    }
    fn key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &*self.kc)
    }
    pub fn sign(&self, label: &[u8], parts: &[&[u8]]) -> String {
        hex(hmac::sign(&self.key(), &self.input(label, parts)).as_ref())
    }
    pub fn verify(&self, label: &[u8], parts: &[&[u8]], tag: &str) -> PairResult<()> {
        hmac::verify(&self.key(), &self.input(label, parts), &*parse::<32>(tag)?)
            .map_err(|_| "bad_mac")
    }
}
