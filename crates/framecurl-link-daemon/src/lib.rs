//! PC sidecar daemon library for Frame Finger Tuning v2.0.
pub mod discovery;
pub mod interpolate;
pub mod session;
pub mod store;
pub mod telemetry;
pub mod tls;

#[cfg(test)]
mod tests;
