//! Shared per-trial scratch directory guard and timing helpers for benchmark suites.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use pqvcs_kernel::error::KernelError;

use crate::stats::Summary;

/// Unique suffix counter for per-trial temporary directories.
static TRIAL_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn next_trial_seq() -> u64 {
    TRIAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Removes a per-trial temporary directory when dropped, even on error.
pub(crate) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// Creates a unique subdirectory under `parent` with the given `prefix`.
    pub(crate) fn new(parent: &Path, prefix: &str) -> Result<Self, KernelError> {
        let seq = TRIAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("{prefix}-{}-{seq}", std::process::id()));
        let guard = Self { path };
        fs::create_dir_all(&guard.path)?;
        Ok(guard)
    }

    /// Returns the path of the temporary directory.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Returns elapsed wall-clock nanoseconds since `start`, saturating at `u64::MAX`.
pub(crate) fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Returns the median of `samples` via [`Summary`], or `0` if empty.
pub(crate) fn median_ns(samples: &[u64]) -> u64 {
    Summary::of(samples).map_or(0, |s| s.median)
}

/// Computes throughput in MiB/s (`0.0` when `elapsed_ns == 0`).
pub(crate) fn throughput_mib_s(bytes: u64, elapsed_ns: u64) -> f64 {
    if elapsed_ns == 0 {
        0.0
    } else {
        let mib = bytes as f64 / (1u64 << 20) as f64;
        let secs = elapsed_ns as f64 / 1_000_000_000.0;
        mib / secs
    }
}

/// Computes `part / whole` as a ratio (`1.0` when `whole == 0`).
pub(crate) fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        1.0
    } else {
        part as f64 / whole as f64
    }
}
