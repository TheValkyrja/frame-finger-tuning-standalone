#[cfg(target_os = "linux")]
fn run() -> std::io::Result<serde_json::Value> {
    use frame_protocol::task::TaskAction::*;
    use frame_task_runner::{linux::Linux, Options, Runner, RELEASE_KEYS};
    use std::{env, io::Error, path::PathBuf};
    // SAFETY: the CLI is still single-threaded.
    unsafe {
        libc::umask(0o077);
    }
    let home = PathBuf::from(env::var_os("HOME").ok_or_else(|| Error::other("home"))?);
    let runner = Runner::new(&home, Linux::new(&home)?, RELEASE_KEYS);
    let mut args = env::args().skip(1);
    let invalid = || Error::other("usage");
    let action = match args.next().as_deref() {
        Some("install") => Install,
        Some("enable") => Enable,
        Some("disable") => Disable,
        Some("rollback") => Rollback,
        Some("repair") => Repair,
        Some("uninstall") => Uninstall,
        Some("resume") => Resume,
        Some("status") => {
            let id = match args.next().as_deref() {
                None => None,
                Some("--task-id") => Some(args.next().ok_or_else(invalid)?),
                _ => return Err(invalid()),
            };
            if args.next().is_some() {
                return Err(invalid());
            }
            return runner.status(id.as_deref());
        }
        _ => return Err(invalid()),
    };
    let mut opt = Options::default();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--bundle" if action == Install && opt.bundle.is_none() => {
                opt.bundle = Some(PathBuf::from(args.next().ok_or_else(invalid)?))
            }
            "--allow-stream-interrupt" if action != Resume => opt.allow_stream_interrupt = true,
            "--strict-seq" if !opt.strict_seq => opt.strict_seq = true,
            "--expected-ver" if opt.expected_ver.is_none() => {
                opt.expected_ver = Some(args.next().ok_or_else(invalid)?)
            }
            "--expected-bundle" if opt.expected_bundle.is_none() => {
                opt.expected_bundle = Some(args.next().ok_or_else(invalid)?)
            }
            "--from-generation" if opt.from_generation.is_none() => {
                opt.from_generation = Some(args.next().ok_or_else(invalid)?)
            }
            "--allow-downgrade" if action == Install => opt.allow_downgrade = true,
            "--no-restart" if action == Install => opt.no_restart = true,
            _ => return Err(invalid()),
        }
    }
    if action == Install && opt.bundle.is_none() {
        return Err(invalid());
    }
    Ok(serde_json::to_value(runner.execute(action, opt)?)?)
}
#[cfg(not(target_os = "linux"))]
fn run() -> std::io::Result<serde_json::Value> {
    Err(std::io::Error::other("unsupported_platform"))
}
fn main() {
    match run() {
        Ok(v) => println!("{v}"),
        Err(e) => {
            let code = e.to_string();
            let safe = if code.len() <= 48
                && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                &code
            } else {
                "io"
            };
            eprintln!("{}", serde_json::json!({"error":safe}));
            std::process::exit(1)
        }
    }
}
