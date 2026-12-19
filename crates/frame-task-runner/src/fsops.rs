use super::*;
use ring::rand::{SecureRandom, SystemRandom};
use std::io::Write;
pub fn unique() -> Result<String> {
    let mut buf = [0u8; 16];
    SystemRandom::new().fill(&mut buf).map_err(|_| err("rng"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(buf)))
}
pub fn valid(id: &str, n: usize) -> bool {
    id.len() == n
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
pub fn parent(p: &Path) -> Result<&Path> {
    p.parent().ok_or_else(|| err("path"))
}
pub fn safe(p: &Path) -> Result<()> {
    require(
        p.is_absolute() && !p.components().any(|c| c == std::path::Component::ParentDir),
        "path",
    )?;
    for component in p.ancestors() {
        match component.symlink_metadata() {
            Ok(m) => require(m.is_file() || m.is_dir(), "unsafe")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
pub fn limited(p: &Path, n: u64) -> Result<Vec<u8>> {
    safe(p)?;
    let m = fs::metadata(p)?;
    require(m.is_file() && m.len() <= n, "size")?;
    fs::read(p)
}
pub fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&limited(p, 1024 * 1024)?)?)
}
pub fn sync(p: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(p)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}
pub fn mode(p: &Path, m: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(m))?;
    }
    #[cfg(not(unix))]
    let _ = (p, m);
    Ok(())
}
pub fn write(p: &Path, data: &[u8]) -> Result<()> {
    safe(p)?;
    let dir = parent(p)?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".tmp-{}", unique()?));
    let mut f = File::create_new(&tmp)?;
    f.write_all(data)?;
    #[cfg(unix)]
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, p)?;
    sync(dir)
}
pub fn save(p: &Path, data: &impl serde::Serialize) -> Result<()> {
    write(p, &serde_json::to_vec_pretty(data)?)
}
pub fn remove(p: &Path) -> Result<()> {
    safe(p)?;
    if p.is_dir() {
        fs::remove_dir_all(p)?
    } else if p.try_exists()? {
        fs::remove_file(p)?
    } else {
        return Ok(());
    }
    sync(parent(p)?)
}
pub fn copy(src: &Path, dst: &Path) -> Result<()> {
    safe(src)?;
    safe(dst)?;
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            copy(&e.path(), &dst.join(e.file_name()))?;
        }
        sync(dst)
    } else {
        let dir = parent(dst)?;
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".copy-{}", unique()?));
        let mut out = File::create_new(&tmp)?;
        std::io::copy(&mut File::open(src)?, &mut out)?;
        out.set_permissions(src.metadata()?.permissions())?;
        #[cfg(unix)]
        out.sync_all()?;
        drop(out);
        fs::rename(tmp, dst)?;
        sync(dir)
    }
}
