#![allow(dead_code)]
//! Shared integration test harness helpers for `ord-tui`.

use std::sync::Mutex;

/// Process-wide lock serializing tests that mutate process environment variables
/// (`std::env::set_var` / `std::env::remove_var`) inside the consolidated
/// integration test binary.
pub static ENV_LOCK: Mutex<()> = Mutex::new(());

pub mod client;
pub mod input;
pub mod process;
pub mod render;
