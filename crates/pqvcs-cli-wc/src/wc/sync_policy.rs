//! Fault-injection-aware working-copy sync policy helpers.

use std::fs::File;
use std::io;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
use pqvcs_cli_core::error::CliError;

/// Returns `true` when working-copy OS flush calls may be skipped.
///
/// Compiled out completely in release builds and under `feature = "fault-injection"`.
#[cfg(all(debug_assertions, not(feature = "fault-injection")))]
#[inline]
pub(crate) fn wc_skip_os_fsync() -> bool {
    pqvcs_kernel::sync_policy::skip_os_fsync()
}

/// Always returns `false` in release builds and under `feature = "fault-injection"`.
#[cfg(not(all(debug_assertions, not(feature = "fault-injection"))))]
#[inline]
pub(crate) const fn wc_skip_os_fsync() -> bool {
    false
}

/// Flushes `file` with [`File::sync_all`] unless the debug-only test sync
/// bypass is active (and `feature = "fault-injection"` is disabled).
#[inline]
pub(crate) fn wc_sync_file_all(file: &File) -> io::Result<()> {
    if wc_skip_os_fsync() {
        return Ok(());
    }
    file.sync_all()
}

#[cfg(unix)]
pub(crate) fn wc_flush_dir_raw(dir: &Path) -> Result<(), CliError> {
    #[cfg(feature = "fault-injection")]
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    pqvcs_cli_core::repo::flush_dir_raw(dir)
}

#[cfg(all(debug_assertions, not(feature = "fault-injection")))]
#[inline]
pub(crate) fn capture_force_real_fsync() -> bool {
    pqvcs_kernel::sync_policy::is_force_real_fsync_active()
}

#[cfg(not(all(debug_assertions, not(feature = "fault-injection"))))]
#[inline]
pub(crate) const fn capture_force_real_fsync() -> bool {
    false
}

#[cfg(all(debug_assertions, not(feature = "fault-injection")))]
#[inline]
pub(crate) fn restore_force_real_fsync(
    active: bool,
) -> Option<pqvcs_kernel::sync_policy::ForceRealFsyncGuard> {
    active.then(pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter)
}

#[cfg(not(all(debug_assertions, not(feature = "fault-injection"))))]
#[inline]
pub(crate) const fn restore_force_real_fsync(_active: bool) -> Option<()> {
    None
}
