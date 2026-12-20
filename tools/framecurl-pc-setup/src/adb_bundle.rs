//! Embedded official Android Platform-Tools (`adb.exe` + WinUSB DLLs) extractor and verifier.
use flate2::read::GzDecoder;
use ring::rand::SecureRandom;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const ALLOWED_FILES: &[&str] = &["adb.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll", "NOTICE.txt"];
const REQUIRED_FILES: &[&str] = &["adb.exe", "AdbWinApi.dll", "AdbWinUsbApi.dll"];
const MAX_ARCHIVE_BYTES: usize = 16 << 20;
const MAX_ENTRY_BYTES: u64 = 24 << 20;

#[cfg(feature = "embedded-adb")]
static ADB_ARCHIVE: &[u8] = include_bytes!(env!("FRAME_PC_ADB"));
#[cfg(not(feature = "embedded-adb"))]
static ADB_ARCHIVE: &[u8] = &[];

pub fn has_embedded_adb() -> bool {
    ADB_ARCHIVE.len() > 16 && ADB_ARCHIVE.len() <= MAX_ARCHIVE_BYTES && ADB_ARCHIVE.starts_with(&[0x1f, 0x8b])
}

fn valid_pe(data: &[u8], dll: bool) -> bool {
    if !data.starts_with(b"MZ") || data.len() < 64 {
        return false;
    }
    let offset = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
    let Some(pe) = data.get(offset..).and_then(|tail| tail.get(..26)) else {
        return false;
    };
    if !pe.starts_with(b"PE\0\0") {
        return false;
    }
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    let opt = u16::from_le_bytes([pe[24], pe[25]]);
    let arch_ok = (machine == 0x014c && opt == 0x010b) || (machine == 0x8664 && opt == 0x020b);
    arch_ok && (flags & 0x0002 != 0) && ((flags & 0x2000 != 0) == dll)
}

fn checked(p: &Path, dir: bool) -> io::Result<bool> {
    match p.symlink_metadata() {
        Ok(m) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes() & 0x400 != 0 {
                    return Err(io::Error::other("unsafe_reparse_point"));
                }
            }
            if m.is_symlink() || if dir { !m.is_dir() } else { !m.is_file() } {
                return Err(io::Error::other("unsafe_path_type"));
            }
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn verify_archive(bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_ARCHIVE_BYTES || !bytes.starts_with(&[0x1f, 0x8b]) {
        return Err(io::Error::other("invalid_adb_archive"));
    }
    let mut tar = tar::Archive::new(GzDecoder::new(bytes));
    let mut seen = BTreeSet::new();
    for item in tar.entries()? {
        let mut entry = item?;
        if !entry.header().entry_type().is_file() {
            return Err(io::Error::other("invalid_adb_entry_type"));
        }
        let name = {
            let raw_path = entry.path_bytes();
            let s = std::str::from_utf8(&raw_path).map_err(|_| io::Error::other("invalid_utf8"))?;
            s.strip_prefix("./").unwrap_or(s).to_owned()
        };
        if !ALLOWED_FILES.contains(&name.as_str()) || !seen.insert(name.clone()) {
            return Err(io::Error::other("unexpected_adb_entry"));
        }
        let size = entry.size();
        if size == 0 || size > MAX_ENTRY_BYTES {
            return Err(io::Error::other("invalid_adb_entry_size"));
        }
        let mut buf = Vec::with_capacity(size.min(1 << 20) as usize);
        entry.by_ref().take(MAX_ENTRY_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 != size {
            return Err(io::Error::other("truncated_adb_entry"));
        }
        match name.as_str() {
            "adb.exe" if !valid_pe(&buf, false) => {
                return Err(io::Error::other("invalid_adb_exe"));
            }
            "AdbWinApi.dll" | "AdbWinUsbApi.dll" if !valid_pe(&buf, true) => {
                return Err(io::Error::other("invalid_adb_dll"));
            }
            _ => {}
        }
    }
    if REQUIRED_FILES.iter().any(|req| !seen.contains(*req)) {
        return Err(io::Error::other("missing_required_adb_file"));
    }
    Ok(())
}

pub fn verify_embedded_adb() -> bool {
    if cfg!(feature = "embedded-adb") {
        verify_archive(ADB_ARCHIVE).is_ok()
    } else {
        true
    }
}

fn extract_archive(base: &Path, archive: &[u8]) -> io::Result<PathBuf> {
    if !base.is_absolute() {
        return Err(io::Error::other("non_absolute_base"));
    }
    verify_archive(archive)?;
    let digest = format!("{:x}", Sha256::digest(archive));
    let link = base.join("FrameCurlLink");
    let tools = link.join("tools");
    let target = tools.join(format!("adb-{}", &digest[..12]));
    checked(&link, true)?;
    fs::create_dir_all(&link)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(link.join("adb-extract.lock"))?;
    lock.lock()?;

    checked(&tools, true)?;
    fs::create_dir_all(&tools)?;

    let ready_marker = target.join(".ready");
    if checked(&target, true)?
        && checked(&ready_marker, false)?
        && fs::read_to_string(&ready_marker).ok().as_deref() == Some(digest.as_str())
        && REQUIRED_FILES
            .iter()
            .all(|f| matches!(checked(&target.join(f), false), Ok(true)))
    {
        return Ok(target.join("adb.exe"));
    }

    let mut rng = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut rng)
        .map_err(|_| io::Error::other("rng_failed"))?;
    let stage = tools.join(format!("stage-{:032x}", u128::from_be_bytes(rng)));
    fs::create_dir(&stage)?;

    let write_res = (|| -> io::Result<()> {
        let mut staged = Vec::new();
        let mut tar = tar::Archive::new(GzDecoder::new(archive));
        for (i, item) in tar.entries()?.enumerate() {
            let entry = item?;
            let name = {
                let raw_path = entry.path_bytes();
                let s = std::str::from_utf8(&raw_path).map_err(|_| io::Error::other("utf8"))?;
                s.strip_prefix("./").unwrap_or(s).to_owned()
            };
            if !ALLOWED_FILES.contains(&name.as_str()) {
                return Err(io::Error::other("unexpected_entry"));
            }
            let tmp_file = stage.join(i.to_string());
            let mut out = File::create_new(&tmp_file)?;
            io::copy(&mut entry.take(MAX_ENTRY_BYTES), &mut out)?;
            out.sync_all()?;
            staged.push((tmp_file, name));
        }
        checked(&target, true)?;
        fs::create_dir_all(&target)?;
        if checked(&ready_marker, false)? {
            let _ = fs::remove_file(&ready_marker);
        }
        for (tmp_file, name) in &staged {
            let dest = target.join(name);
            if checked(&dest, false)? {
                fs::remove_file(&dest)?;
            }
            fs::rename(tmp_file, &dest)?;
        }
        let marker_tmp = stage.join("ready");
        let mut marker = File::create_new(&marker_tmp)?;
        marker.write_all(digest.as_bytes())?;
        marker.sync_all()?;
        drop(marker);
        fs::rename(&marker_tmp, &ready_marker)?;
        Ok(())
    })();

    for i in 0..ALLOWED_FILES.len() {
        let _ = fs::remove_file(stage.join(i.to_string()));
    }
    let _ = fs::remove_file(stage.join("ready"));
    let _ = fs::remove_dir(&stage);
    write_res?;
    Ok(target.join("adb.exe"))
}

pub fn resolve_adb(base: &Path, user_override: &str) -> Result<PathBuf, &'static str> {
    let trimmed = user_override.trim();
    if !trimmed.is_empty() {
        let p = PathBuf::from(trimmed);
        if !p.is_absolute() || !matches!(checked(&p, false), Ok(true)) {
            return Err("自定义的 adb.exe 路径无效，请填写可信文件的完整路径或留空使用内置 ADB。");
        }
        return Ok(p);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let companion = dir.join("adb").join("adb.exe");
            if matches!(checked(&companion, false), Ok(true)) {
                return Ok(companion);
            }
        }
    }
    if has_embedded_adb() {
        return extract_archive(base, ADB_ARCHIVE)
            .map_err(|_| "内置 ADB 解压或校验失败，请确认磁盘空间充足或改用自定义 adb.exe。");
    }
    Err("当前构建未内置 ADB，请填写可信 adb.exe 的完整路径。")
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};

    fn fake_pe(dll: bool, x64: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&128u32.to_le_bytes());
        buf[128..132].copy_from_slice(b"PE\0\0");
        let (machine, opt) = if x64 { (0x8664u16, 0x020bu16) } else { (0x014cu16, 0x010bu16) };
        buf[132..134].copy_from_slice(&machine.to_le_bytes());
        let flags: u16 = 0x0002 | if dll { 0x2000 } else { 0 };
        buf[150..152].copy_from_slice(&flags.to_le_bytes());
        buf[152..154].copy_from_slice(&opt.to_le_bytes());
        buf
    }

    fn build_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::fast());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in files {
            let mut hdr = tar::Header::new_ustar();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder.append_data(&mut hdr, *name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn extracts_and_caches_valid_adb_bundle_and_rejects_bad_entries() {
        let exe = fake_pe(false, false);
        let dll = fake_pe(true, false);
        let good = build_tar_gz(&[
            ("adb.exe", &exe),
            ("AdbWinApi.dll", &dll),
            ("AdbWinUsbApi.dll", &dll),
            ("NOTICE.txt", b"Apache 2.0"),
        ]);
        verify_archive(&good).unwrap();

        let base = env::temp_dir().join(format!(
            "frame-adb-bundle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&base).unwrap();
        let path1 = extract_archive(&base, &good).unwrap();
        assert!(path1.is_file());
        assert!(path1.parent().unwrap().join("AdbWinApi.dll").is_file());
        assert!(path1.parent().unwrap().join("AdbWinUsbApi.dll").is_file());
        let path2 = extract_archive(&base, &good).unwrap();
        assert_eq!(path1, path2);
        fs::remove_dir_all(&base).unwrap();

        // Swapped DLL/EXE role must fail.
        let swapped = build_tar_gz(&[
            ("adb.exe", &dll),
            ("AdbWinApi.dll", &dll),
            ("AdbWinUsbApi.dll", &dll),
        ]);
        assert!(verify_archive(&swapped).is_err());

        // Unexpected file must fail.
        let extra = build_tar_gz(&[
            ("adb.exe", &exe),
            ("AdbWinApi.dll", &dll),
            ("AdbWinUsbApi.dll", &dll),
            ("evil.exe", &exe),
        ]);
        assert!(verify_archive(&extra).is_err());

        #[cfg(feature = "embedded-adb")]
        assert!(verify_embedded_adb());
    }
}
