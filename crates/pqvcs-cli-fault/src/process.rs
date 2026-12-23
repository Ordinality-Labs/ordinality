//! Process-level faults for harnesses that drive the `ord-fault` binary
//! (Experiment 2), so a crash lands at the same code boundary on every
//! platform without wrapping Git.
//!
//! `ORD_TEST_FAULT=<point>` exits the process at the first hit of `<point>`
//! with [`FAULT_EXIT`], skipping every destructor as a crash would;
//! `<point>:pause` instead waits there until `<point>.release` exists. Either
//! way `<point>.reached` is written to `ORD_TEST_FAULT_DIR` first.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_git::git::sync::fault::{install_process_hook, ExportFaultHook, Point};
use pqvcs_kernel::KernelError;

/// Names the point and action.
pub const FAULT_ENV: &str = "ORD_TEST_FAULT";
/// The directory for the `.reached` and `.release` files.
pub const FAULT_DIR_ENV: &str = "ORD_TEST_FAULT_DIR";
/// The exit status of an injected exit.
pub const FAULT_EXIT: i32 = 86;
/// How long a pause waits for its release file.
pub const PAUSE_LIMIT: Duration = Duration::from_secs(120);

/// What to do at the point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Exit the process.
    Exit,
    /// Wait for the release file, then continue.
    Pause,
}

/// Parses a [`FAULT_ENV`] value.
pub fn parse(spec: &str) -> Option<(Point, Action)> {
    let (name, action) = match spec.split_once(':') {
        None => (spec, Action::Exit),
        Some((name, "pause")) => (name, Action::Pause),
        Some((name, "exit")) => (name, Action::Exit),
        Some(_) => return None,
    };
    Point::from_name(name).map(|point| (point, action))
}

static FIRED: AtomicBool = AtomicBool::new(false);

fn invalid(reason: &'static str) -> CliError {
    CliError::Kernel(KernelError::InvalidParams(reason))
}

fn io(path: &Path, source: std::io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Process-level [`ExportFaultHook`] driven by `ORD_TEST_FAULT` and
/// `ORD_TEST_FAULT_DIR`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessExportFaultHook;

static PROCESS_HOOK: ProcessExportFaultHook = ProcessExportFaultHook;

/// Installs [`ProcessExportFaultHook`] as the active export fault hook for
/// this process (called by `ord-fault`).
pub fn install() -> Result<(), &'static str> {
    install_process_hook(&PROCESS_HOOK)
}

impl ExportFaultHook for ProcessExportFaultHook {
    fn hit(&self, point: Point) -> Result<(), CliError> {
        let Some(spec) = std::env::var_os(FAULT_ENV) else {
            return Ok(());
        };
        let (target, action) = spec
            .to_str()
            .and_then(parse)
            .ok_or_else(|| invalid("ORD_TEST_FAULT names no export fault point"))?;
        if target != point || FIRED.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let dir = std::env::var_os(FAULT_DIR_ENV)
            .map(PathBuf::from)
            .ok_or_else(|| invalid("ORD_TEST_FAULT needs ORD_TEST_FAULT_DIR"))?;
        let reached = dir.join(format!("{}.reached", point.name()));
        File::create(&reached)
            .and_then(|file| file.sync_all())
            .map_err(|source| io(&reached, source))?;
        match action {
            Action::Exit => {
                eprintln!("ord: test fault: exiting at {}", point.name());
                std::process::exit(FAULT_EXIT);
            }
            Action::Pause => {
                let release = dir.join(format!("{}.release", point.name()));
                let start = Instant::now();
                while !release.exists() {
                    if start.elapsed() > PAUSE_LIMIT {
                        return Err(invalid("ORD_TEST_FAULT pause was never released"));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(())
            }
        }
    }

    fn split_refs_and_head(&self) -> bool {
        std::env::var_os(FAULT_ENV).is_some()
    }
}
