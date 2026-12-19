use crate::{lowercase_hex, ProtocolError as Error, Result};
use serde::{
    de::{self, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, marker::PhantomData};

pub const PROJECT: &str = "TheValkyrja/frame-finger-tuning-standalone";
/// Identifiers only. The installer must verify the signature over the original bytes.
pub const TRUSTED_KEY_IDS: &[&str] = &["release-2026-primary", "release-2026-secondary"];
pub const SIGNATURE_LEN: usize = 64;
pub const MAX_ARCHIVE_BYTES: u64 = 64 << 20;
pub const MAX_TOTAL_BYTES: u64 = 128 << 20;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_FILE_BYTES: u64 = 48 << 20;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleFileEntry {
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema_ver: u32,
    pub project: String,
    pub release_ver: String,
    pub release_seq: u64,
    pub arch: String,
    pub driver_release_id: String,
    pub total_bytes: u64,
    pub key_id: String,
    #[serde(deserialize_with = "read_files")]
    pub files: BTreeMap<String, BundleFileEntry>,
}

// A normal map deserializer silently replaces duplicate keys, including escaped aliases.
fn read_files<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, V>, D::Error> {
    struct Files<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Files<T> {
        type Value = BTreeMap<String, T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("unique file map")
        }
        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut files = BTreeMap::new();
            while let Some(path) = map.next_key::<String>()? {
                if files.len() >= MAX_ENTRIES || files.insert(path, map.next_value()?).is_some() {
                    return Err(de::Error::custom("duplicate path or too many files"));
                }
            }
            Ok(files)
        }
    }
    d.deserialize_map(Files(PhantomData))
}

pub fn validate_path(path: &str) -> Result<()> {
    if path.contains(['\\', '\0', ':'])
        || path.contains("..")
        || path.split('/').any(|s| s.is_empty() || s == ".")
    {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

pub fn validate_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for p in paths {
        validate_path(p)?;
        if !seen.insert(p) {
            return Err(Error::DuplicatePath);
        }
        if seen.len() > MAX_ENTRIES {
            return Err(Error::InvalidLength);
        }
    }
    Ok(())
}

impl BundleManifest {
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let m: Self = serde_json::from_slice(bytes)?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<()> {
        let version = &self.release_ver;
        if self.schema_ver != 1
            || self.arch != "aarch64"
            || self.project != PROJECT
            || version.split('.').count() != 3
            || !version.split('.').all(|part| {
                !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_digit())
                    && part.parse::<u64>().is_ok()
            })
        {
            return Err(Error::UnsupportedVersion);
        }
        if !TRUSTED_KEY_IDS.contains(&self.key_id.as_str())
            || !lowercase_hex(&self.driver_release_id, 64)
        {
            return Err(Error::InvalidField);
        }
        if self.files.is_empty() || self.files.len() + 2 > MAX_ENTRIES {
            return Err(Error::InvalidLength);
        }
        let mut total = 0;
        for (path, entry) in &self.files {
            validate_path(path)?;
            if !path.starts_with("driver/") && !path.starts_with("manager/") {
                return Err(Error::InvalidPath);
            }
            if !lowercase_hex(&entry.sha256, 64) || entry.mode > 0o777 {
                return Err(Error::InvalidField);
            }
            if entry.size > MAX_FILE_BYTES {
                return Err(Error::InvalidLength);
            }
            total += entry.size;
        }
        if total > MAX_TOTAL_BYTES || total != self.total_bytes {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }
}

// The legacy driver payload is a flat filename -> digest map. Python json.dumps
// uses ASCII escaping and spaces after both separators, unlike compact JSON.
pub fn canonical_driver_release_id(payload_json: &[u8]) -> Result<String> {
    fn quoted(s: &str) -> Result<String> {
        use std::fmt::Write;
        let mut out = String::new();
        for unit in serde_json::to_string(s)?.encode_utf16() {
            if unit < 127 {
                out.push(unit as u8 as char);
            } else {
                write!(out, "\\u{unit:04x}").map_err(|_| Error::InvalidJson)?;
            }
        }
        Ok(out)
    }
    let mut decoder = serde_json::Deserializer::from_slice(payload_json);
    let files: BTreeMap<String, String> = read_files(&mut decoder)?;
    decoder.end()?;
    let mut h = Sha256::new();
    h.update(b"{");
    for (i, (name, digest)) in files.iter().enumerate() {
        if i > 0 {
            h.update(b", ");
        }
        h.update(quoted(name)?);
        h.update(b": ");
        h.update(quoted(digest)?);
    }
    h.update(b"}");
    Ok(format!("{:x}", h.finalize()))
}
