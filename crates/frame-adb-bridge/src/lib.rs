//! Safe physical USB ADB device enumeration, native Steam Frame host verification,
//! pre-push Ed25519 bundle verification, and zero-disk USB direct pairing.
#![forbid(unsafe_code)]

mod deploy;
mod devices;
mod error;
mod exec;
mod pair;
mod probe;

pub use deploy::{deploy_bundle, DeployOptions, DeployResult, VerifiedBundle};
pub use devices::{
    enumerate_devices, is_network_or_emulator_serial, parse_devices_output, valid_usb_serial,
    DeviceInventory, RejectReason, RejectedDevice, UsbAdbCandidate,
};
pub use error::{AdbError, Result};
pub use exec::{AdbExecutor, CommandOutput, ProcessAdbExecutor};
pub use pair::{direct_pair_usb, pair_local, revoke_local};
pub use probe::{parse_probe_output, probe_native_frame_host, NativeHostInfo};

mod remote;
#[cfg(test)]
mod tests;
pub use remote::{inspect, Remote, Target, Usb};
