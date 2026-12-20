use std::{env, io, path::PathBuf};
fn run() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let home = PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("home"))?);
    match (args.next(), args.next()) {
        (None, None) => frame_tuning_relay::serve(&home),
        (Some(cmd), None) if cmd == "direct-pair-usb" || cmd == "direct-pair-local" => {
            frame_tuning_relay::direct_pair(&home, io::stdin().lock(), io::stdout().lock())
        }
        (Some(cmd), None) if cmd == "revoke-local" => {
            frame_tuning_relay::revoke_local(&home, io::stdin().lock(), io::stdout().lock())
        }
        _ => Err(io::Error::other("usage")),
    }
}
fn main() {
    if run().is_err() {
        std::process::exit(1)
    }
}
