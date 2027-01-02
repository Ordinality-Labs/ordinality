//! Centralized debug-only OS flush policy for non-durability test shards.
//!
//! In release builds (`#[cfg(not(debug_assertions))]`), every helper in this
//! module compiles down to unconditional OS flush calls and [`skip_os_fsync`]
//! is a `const fn` returning `false`, so `ORD_TEST_NO_FSYNC` is never read and
//! production binaries never skip OS flushes.
//!
//! In debug builds (`#[cfg(debug_assertions)]`), setting `ORD_TEST_NO_FSYNC=1`
//! skips per-file and directory OS flushes unless [`ForceRealFsyncGuard`] is
//! active on the current thread (or propagated to a sync worker) or
//! [`disable_test_fsync_bypass_permanently`] has been called (for example under
//! `feature = "fault-injection"`).

use std::fs::File;
use std::io;

/// Environment variable that opts debug test binaries into skipping OS flushes.
///
/// Only effective when `ORD_TEST_NO_FSYNC=1` and `cfg!(debug_assertions)` is
/// true, and overridden by [`ForceRealFsyncGuard`] and
/// [`disable_test_fsync_bypass_permanently`].
pub const TEST_NO_FSYNC_ENV: &str = "ORD_TEST_NO_FSYNC";

#[cfg(debug_assertions)]
mod imp {
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    use super::TEST_NO_FSYNC_ENV;

    static ENV_BYPASS_ENABLED: OnceLock<bool> = OnceLock::new();
    static FORCE_REAL_FSYNC_GLOBAL: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static FORCE_REAL_FSYNC_DEPTH: Cell<usize> = const { Cell::new(0) };
    }

    #[inline]
    fn env_bypass_enabled() -> bool {
        *ENV_BYPASS_ENABLED
            .get_or_init(|| std::env::var_os(TEST_NO_FSYNC_ENV).as_deref() == Some(OsStr::new("1")))
    }

    /// Returns `true` when OS flush calls should be skipped in this debug build.
    #[inline]
    pub fn skip_os_fsync() -> bool {
        if FORCE_REAL_FSYNC_GLOBAL.load(Ordering::Acquire) {
            return false;
        }
        if is_force_real_fsync_active() {
            return false;
        }
        env_bypass_enabled()
    }

    /// Returns `true` when a [`ForceRealFsyncGuard`] is active on the current
    /// thread or the bypass has been permanently disabled process-wide.
    #[inline]
    pub fn is_force_real_fsync_active() -> bool {
        FORCE_REAL_FSYNC_GLOBAL.load(Ordering::Acquire)
            || FORCE_REAL_FSYNC_DEPTH.with(|depth| depth.get() > 0)
    }

    /// Permanently disables the debug test fsync bypass for the remainder of
    /// this process (used by `fault-injection` builds and harnesses).
    pub fn disable_test_fsync_bypass_permanently() {
        FORCE_REAL_FSYNC_GLOBAL.store(true, Ordering::Release);
    }

    /// Scoped guard that forces real OS flushes on the current thread even when
    /// `ORD_TEST_NO_FSYNC=1` is set in the process environment.
    #[derive(Debug)]
    pub struct ForceRealFsyncGuard {
        _not_send: std::marker::PhantomData<*const ()>,
    }

    impl ForceRealFsyncGuard {
        /// Enters a scope where OS flushes are always executed on this thread.
        #[must_use]
        pub fn enter() -> Self {
            FORCE_REAL_FSYNC_DEPTH.with(|depth| {
                depth.set(depth.get().saturating_add(1));
            });
            Self {
                _not_send: std::marker::PhantomData,
            }
        }
    }

    impl Drop for ForceRealFsyncGuard {
        fn drop(&mut self) {
            FORCE_REAL_FSYNC_DEPTH.with(|depth| {
                depth.set(depth.get().saturating_sub(1));
            });
        }
    }
}

#[cfg(not(debug_assertions))]
mod imp {
    /// Always returns `false` in release builds so `ORD_TEST_NO_FSYNC` is
    /// compiled out completely.
    #[inline]
    pub const fn skip_os_fsync() -> bool {
        false
    }

    const _: () = assert!(!skip_os_fsync());

    /// Always returns `false` in release builds (real OS flushes are always
    /// executed regardless).
    #[inline]
    pub const fn is_force_real_fsync_active() -> bool {
        false
    }

    /// No-op in release builds where the bypass is already compiled out.
    #[inline]
    pub const fn disable_test_fsync_bypass_permanently() {}

    /// Zero-cost no-op guard in release builds where real OS flushes are always
    /// executed.
    #[derive(Debug)]
    pub struct ForceRealFsyncGuard {
        _private: (),
    }

    impl ForceRealFsyncGuard {
        /// Enters a no-op guard in release builds.
        #[must_use]
        #[inline]
        pub const fn enter() -> Self {
            Self { _private: () }
        }
    }
}

pub use imp::{
    disable_test_fsync_bypass_permanently, is_force_real_fsync_active, skip_os_fsync,
    ForceRealFsyncGuard,
};

/// Flushes file data and metadata via [`File::sync_all`] unless the debug-only
/// test sync bypass is active.
#[inline]
pub fn sync_file_all(file: &File) -> io::Result<()> {
    if skip_os_fsync() {
        return Ok(());
    }
    file.sync_all()
}

/// Flushes file data via [`File::sync_data`] unless the debug-only test sync
/// bypass is active.
#[inline]
pub fn sync_file_data(file: &File) -> io::Result<()> {
    if skip_os_fsync() {
        return Ok(());
    }
    file.sync_data()
}
