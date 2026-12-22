//! Fault-injection hooks for Git sync crash-recovery testing.

#[cfg(any(test, feature = "fault-injection"))]
mod imp {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// The export marker was written and flushed.
        MarkerWritten,
        /// The Managed_Ref transaction is about to start.
        BeforeRefsTransaction,
        /// The Managed_Ref transaction committed in Git, before its durability barrier.
        BeforeRefsBarrier,
        /// The Managed_Ref transaction committed, before `HEAD` was written.
        RefsWritten,
        /// `HEAD` was written in Git, before its durability barrier.
        BeforeHeadBarrier,
        /// `HEAD` was written, before the index update.
        HeadWritten,
        /// An index rescue Operation was appended.
        RescueRecorded,
        /// The staged tree was captured, before the index reset.
        IndexCaptured,
        /// The replacement index was written and flushed, before the lock.
        IndexReplacementStaged,
        /// The owned index lock was acquired, before the compare-and-swap.
        IndexLockAcquired,
        /// The replacement index was renamed over `.git/index`, before the
        /// owned lock was removed.
        IndexRenamed,
        /// The index update finished, before the export Operation.
        IndexDone,
        /// The export Operation was appended, before marker removal.
        OperationRecorded,
    }

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` for this thread. It returns `true` to stop the command
    /// at that point with an error.
    pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Removes this thread's hook.
    pub fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(crate) fn hit(point: Point) -> Result<(), CliError> {
        let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
        if stop {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "fault injected",
            )));
        }
        #[cfg(feature = "fault-injection")]
        process::hit(&point)?;
        Ok(())
    }

    pub(crate) fn split_refs_and_head() -> bool {
        let hook_active = HOOK.with(|h| h.borrow().is_some());
        #[cfg(feature = "fault-injection")]
        {
            hook_active || crate::env::var_os(process::FAULT_ENV).is_some()
        }
        #[cfg(not(feature = "fault-injection"))]
        {
            hook_active
        }
    }

    impl Point {
        /// The point's name in [`process::FAULT_ENV`].
        pub fn name(&self) -> &'static str {
            match self {
                Self::MarkerWritten => "marker-written",
                Self::BeforeRefsTransaction => "before-refs-transaction",
                Self::BeforeRefsBarrier => "before-refs-barrier",
                Self::RefsWritten => "refs-written",
                Self::BeforeHeadBarrier => "before-head-barrier",
                Self::HeadWritten => "head-written",
                Self::RescueRecorded => "rescue-recorded",
                Self::IndexCaptured => "index-captured",
                Self::IndexReplacementStaged => "index-replacement-staged",
                Self::IndexLockAcquired => "index-lock-acquired",
                Self::IndexRenamed => "index-renamed",
                Self::IndexDone => "index-done",
                Self::OperationRecorded => "operation-recorded",
            }
        }

        /// The point named `name`, if there is one.
        pub fn from_name(name: &str) -> Option<Self> {
            [
                Self::MarkerWritten,
                Self::BeforeRefsTransaction,
                Self::BeforeRefsBarrier,
                Self::RefsWritten,
                Self::BeforeHeadBarrier,
                Self::HeadWritten,
                Self::RescueRecorded,
                Self::IndexCaptured,
                Self::IndexReplacementStaged,
                Self::IndexLockAcquired,
                Self::IndexRenamed,
                Self::IndexDone,
                Self::OperationRecorded,
            ]
            .into_iter()
            .find(|point| point.name() == name)
        }
    }

    /// Process-level faults for harnesses that drive the `ord` binary
    /// (Experiment 2), so a crash lands at the same code boundary on every
    /// platform without wrapping Git. `ORD_TEST_FAULT=<point>` exits the
    /// process at the first hit of `<point>` with [`FAULT_EXIT`], skipping
    /// every destructor as a crash would; `<point>:pause` instead waits there
    /// until `<point>.release` exists. Either way `<point>.reached` is written
    /// to `ORD_TEST_FAULT_DIR` first.
    #[cfg(feature = "fault-injection")]
    pub mod process {
        use std::fs::File;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        use pqvcs_kernel::KernelError;

        use super::Point;
        use crate::error::CliError;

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

        pub(in crate::git::sync) fn hit(point: &Point) -> Result<(), CliError> {
            let Some(spec) = crate::env::var_os(FAULT_ENV) else {
                return Ok(());
            };
            let (target, action) = spec
                .to_str()
                .and_then(parse)
                .ok_or_else(|| invalid("ORD_TEST_FAULT names no export fault point"))?;
            if target != *point || FIRED.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let dir = crate::env::var_os(FAULT_DIR_ENV)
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
    }
}

#[cfg(any(test, feature = "fault-injection"))]
pub use imp::*;

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
mod noop {
    use crate::error::CliError;

    #[allow(dead_code)]
    pub(crate) enum Point {
        MarkerWritten,
        BeforeRefsTransaction,
        BeforeRefsBarrier,
        RefsWritten,
        BeforeHeadBarrier,
        HeadWritten,
        RescueRecorded,
        IndexCaptured,
        IndexReplacementStaged,
        IndexLockAcquired,
        IndexRenamed,
        IndexDone,
        OperationRecorded,
    }

    pub(crate) fn hit(_point: Point) -> Result<(), CliError> {
        Ok(())
    }

    pub(crate) const fn split_refs_and_head() -> bool {
        false
    }
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) use noop::*;
