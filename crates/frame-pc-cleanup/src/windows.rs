use super::*;
use std::ffi::{c_char, c_void, CString};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
    System::Diagnostics::ToolHelp::*,
};

pub fn running() -> io::Result<bool> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snapshot, &mut entry);
        let result = loop {
            if ok == 0 {
                let err = io::Error::last_os_error();
                break if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    Ok(false)
                } else {
                    Err(err)
                };
            }
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            if String::from_utf16_lossy(&entry.szExeFile[..end])
                .eq_ignore_ascii_case("vrserver.exe")
            {
                break Ok(true);
            }
            ok = Process32NextW(snapshot, &mut entry);
        };
        CloseHandle(snapshot);
        result
    }
}

type S = *const c_char;
type E = i32;
#[repr(C)]
struct Apps {
    add: unsafe extern "system" fn(S, bool) -> E,
    remove: unsafe extern "system" fn(S) -> E,
    installed: unsafe extern "system" fn(S) -> bool,
    _skip: [usize; 6],
    launch: unsafe extern "system" fn(S) -> E,
    _skip2: [usize; 7],
    set: unsafe extern "system" fn(S, bool) -> E,
    get: unsafe extern "system" fn(S) -> bool,
}
const KEY: &std::ffi::CStr = c"frame.finger.tuning.autosync";
fn fail(s: &str, code: i32) -> io::Error {
    io::Error::other(format!("{s} (SteamVR {code})"))
}
struct Vr(unsafe extern "C" fn());
impl Drop for Vr {
    fn drop(&mut self) {
        unsafe { (self.0)() }
    }
}

pub(super) fn unregister(libpath: &Path, path: &Path) -> io::Result<()> {
    if !libpath.is_absolute() || !libpath.is_file() || libpath.is_symlink() {
        return Err(invalid());
    }
    let file = CString::new(path.to_string_lossy().as_bytes()).map_err(io::Error::other)?;
    let k = KEY.as_ptr();
    unsafe {
        let lib = libloading::Library::new(libpath).map_err(io::Error::other)?;
        let init = lib
            .get::<unsafe extern "C" fn(*mut i32, i32) -> u32>(b"VR_InitInternal\0")
            .map_err(io::Error::other)?;
        let shutdown = lib
            .get::<unsafe extern "C" fn()>(b"VR_ShutdownInternal\0")
            .map_err(io::Error::other)?;
        let get = lib
            .get::<unsafe extern "C" fn(S, *mut i32) -> *const c_void>(b"VR_GetGenericInterface\0")
            .map_err(io::Error::other)?;
        let mut e = 0;
        init(&mut e, 3);
        if e != 0 {
            return Err(fail("VR_InitInternal", e));
        }
        let _vr = Vr(*shutdown);
        // 007 and 008 have the same first 19 methods, including GetApplicationAutoLaunch.
        let mut t = std::ptr::null::<Apps>();
        for name in [
            c"FnTable:IVRApplications_008",
            c"FnTable:IVRApplications_007",
        ] {
            e = 0;
            let candidate = get(name.as_ptr(), &mut e) as *const Apps;
            if !candidate.is_null() && e == 0 {
                t = candidate;
                break;
            }
        }
        if t.is_null() || e != 0 {
            return Err(fail("无法连接应用管理接口", e));
        }
        let a = &*t;
        {
            if (a.installed)(k) {
                let code = (a.set)(k, false);
                if code != 0 {
                    return Err(fail("关闭自动启动失败", code));
                }
                let code = (a.remove)(file.as_ptr());
                if code != 0 {
                    return Err(fail("取消自动启动注册失败", code));
                }
            }
        }
    }
    Ok(())
}
