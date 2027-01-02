//! Staging guards for batched checkout writes.

use std::collections::VecDeque;
use std::path::PathBuf;

use crate::wc::state::PathState;
#[cfg(any(unix, windows))]
use crate::wc::state::WcFingerprint;

use super::{remove_entry, Ctx, PendingSync};
use crate::wc::state::Entry;
use pqvcs_cli_core::error::CliError;

#[cfg(any(unix, windows))]
pub(super) type RecordMetadata = (u64, u64, Option<WcFingerprint>);
#[cfg(windows)]
pub(super) type WindowsRecordMetadata = RecordMetadata;

pub(super) enum Staged {
    Temp {
        temp: PathBuf,
        dir_link: bool,
        state: PathState,
    },
    Absent {
        state: PathState,
    },
}

impl Staged {
    pub(super) fn cleanup(&self) {
        if let Self::Temp { temp, dir_link, .. } = self {
            let _ = remove_entry(temp, *dir_link);
        }
    }
}

pub(super) struct StagedGuard(pub(super) Option<Staged>);

impl StagedGuard {
    pub(super) fn cleanup(&mut self) {
        if let Some(staged) = self.0.take() {
            staged.cleanup();
        }
    }
}

impl Drop for StagedGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub(super) enum PreparedWrite {
    Skip,
    Leave,
    Unmat(Vec<u8>),
    Pending(&'static [u8]),
    Staged {
        abs: PathBuf,
        staged: Staged,
        pending_sync: PendingSync,
    },
}

impl PreparedWrite {
    pub(super) fn cleanup(&mut self) {
        if let Self::Staged {
            staged,
            pending_sync,
            ..
        } = self
        {
            drop(std::mem::take(pending_sync));
            staged.cleanup();
        }
    }
}

pub(super) struct TrackedWriter<'a> {
    pub(super) file: &'a mut std::fs::File,
    pub(super) written: usize,
    pub(super) write_err: Option<std::io::Error>,
}

impl std::io::Write for TrackedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.file.write(buf) {
            Ok(n) => {
                self.written = self.written.saturating_add(n);
                Ok(n)
            }
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                self.write_err = Some(e);
                Err(std::io::Error::new(kind, msg))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

pub(super) struct BatchGuard(pub(super) VecDeque<PreparedWrite>);

impl Drop for BatchGuard {
    fn drop(&mut self) {
        for item in &mut self.0 {
            item.cleanup();
        }
    }
}

impl<'a> Ctx<'a> {
    /// Writes the target entry `e` at `path` (design.md, "CLI: checkout",
    /// step 4).
    pub(super) fn write(&mut self, path: &[u8], e: &Entry) -> Result<(), CliError> {
        let mut prepared = self.stage_write(path, e)?;
        #[cfg(windows)]
        let mut captured_metadata = None;
        if let PreparedWrite::Staged {
            abs,
            staged,
            pending_sync,
        } = &mut prepared
            && let PendingSync::File(file) = std::mem::take(pending_sync)
        {
            let res = crate::wc::sync_policy::wc_sync_file_all(&file);
            #[cfg(windows)]
            let captured = if res.is_ok() {
                pqvcs_cli_core::windows_file_info::query_record_metadata(&file).ok()
            } else {
                None
            };
            drop(file);
            if let Err(err) = res {
                staged.cleanup();
                return Err(CliError::io(abs.as_path(), err));
            }
            #[cfg(windows)]
            {
                captured_metadata = captured;
            }
        }
        self.commit_prepared_write(
            path,
            e,
            prepared,
            #[cfg(windows)]
            captured_metadata,
        )
    }
}
