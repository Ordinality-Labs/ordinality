//! Dev-only fault-injection helpers for `pqvcs-keystore` and `pqvcs-sign` tests.
//!
//! Never add this crate as a normal or build dependency of any production crate;
//! `pqvcs-build-firewall` enforces that boundary and release builds refuse to
//! compile it.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-keystore-test-support is dev-only and must not be compiled in release builds"
);

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pqvcs_keystore::file::{create_private, KeyStoreOps};
use pqvcs_keystore::KeyStoreError;

/// Which half of a directory synchronization fails in a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirSyncFault {
    /// Opening the directory fails.
    Open,
    /// Flushing an opened directory fails.
    Flush,
}

/// Fault-injecting [`KeyStoreOps`] implementation for tests.
///
/// These are simulated operating-system failures in disposable fixtures, not
/// physical power-loss evidence.
#[derive(Debug, Clone, Default)]
pub struct FaultingKeyStoreOps {
    no_hard_links: bool,
    rival: Option<Arc<[u8]>>,
    dir_sync_faults: Arc<Mutex<VecDeque<(PathBuf, DirSyncFault)>>>,
}

impl FaultingKeyStoreOps {
    /// Creates an operations double that behaves like the OS until faults are configured.
    pub fn new() -> Self {
        Self::default()
    }

    /// Acts as if the filesystem had no hard links, forcing the no-replace rename fallback.
    pub fn without_hard_links(mut self) -> Self {
        self.no_hard_links = true;
        self
    }

    /// Just before the fallback publish, creates the entry holding `bytes` as a rival tool would.
    pub fn with_rival_before_publish(mut self, bytes: &[u8]) -> Self {
        self.rival = Some(bytes.into());
        self
    }

    /// Schedules the next synchronization of exactly `dir` to fail at `fault`.
    pub fn fail_next_dir_sync(&self, dir: impl Into<PathBuf>, fault: DirSyncFault) {
        let mut faults = self
            .dir_sync_faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        faults.push_back((dir.into(), fault));
    }

    #[cfg(unix)]
    fn take_dir_sync_fault(&self, dir: &Path) -> Option<DirSyncFault> {
        let mut faults = self
            .dir_sync_faults
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = faults.iter().position(|(target, _)| target == dir)?;
        faults.remove(index).map(|(_, fault)| fault)
    }
}

impl KeyStoreOps for FaultingKeyStoreOps {
    fn hard_link(&self, tmp: &Path, path: &Path) -> io::Result<()> {
        if self.no_hard_links {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "hard links turned off by a test",
            ));
        }
        fs::hard_link(tmp, path)
    }

    fn before_no_replace_publish(&self, path: &Path) -> Result<(), KeyStoreError> {
        if let Some(bytes) = &self.rival {
            let mut file = create_private(path).map_err(|source| KeyStoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|source| KeyStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        }
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let fault = self.take_dir_sync_fault(dir);
            if fault == Some(DirSyncFault::Open) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected directory open failure",
                ));
            }
            let dir_file = fs::File::open(dir)?;
            if fault == Some(DirSyncFault::Flush) {
                return Err(io::Error::other("injected directory flush failure"));
            }
            dir_file.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }
}
