//! Steam Frame standalone 2D management center (`frame-app`).
#![forbid(unsafe_code)]

pub mod backend;
pub mod state;
#[cfg(windows)]
pub mod ui;

#[cfg(test)]
mod tests;
