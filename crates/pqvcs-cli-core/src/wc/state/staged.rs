//! Staged persistence for [`WcState`] and `.ord/wc-state.journal`, modeled on
//! [`crate::head::StagedHead`].
//!
//! Writes a temporary base or new-journal file without syncing or renaming it
//! yet so callers can coalesce its file data flush into a surrounding Linux
//! `syncfs(2)` barrier, or explicitly sync via [`StagedWcState::sync_file`] on
//! fallback / non-Linux paths before renaming via
//! [`StagedWcState::commit_nosync`] and sharing one `flush_dir`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;

use crate::error::CliError;
use crate::repo::{flush_dir, Repo};
use crate::temp_name;

use super::framing::encode_wc_state_bytes;
use super::journal::{
    encode_frame, encode_header, resolve_base_crc32c, JournalMeta, WcStateDelta, JOURNAL_FILE_NAME,
    JOURNAL_HEADER_LEN,
};
use super::{WcState, FILE_NAME};

/// Debug/test hook for observing [`StagedWcState::sync_file`] calls and their
/// ordering relative to [`StagedWcState::commit_nosync`] and `flush_dir`.
#[cfg(any(test, debug_assertions))]
pub mod staged_sync_hook {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    type Callback = Box<dyn FnMut(&Path)>;

    thread_local! {
        static CALLS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        static ON_CALL: RefCell<Option<Callback>> = RefCell::new(None);
    }

    /// Clears recorded `sync_file` calls and any installed callback on this thread.
    pub fn reset() {
        CALLS.with(|c| c.borrow_mut().clear());
        ON_CALL.with(|cb| *cb.borrow_mut() = None);
    }

    /// Installs a callback invoked with the target path whenever
    /// [`super::StagedWcState::sync_file`] runs on this thread.
    pub fn set_on_call(f: impl FnMut(&Path) + 'static) {
        ON_CALL.with(|cb| *cb.borrow_mut() = Some(Box::new(f)));
    }

    /// Returns and clears all target paths recorded by `sync_file` on this thread.
    pub fn take_calls() -> Vec<PathBuf> {
        CALLS.with(|c| std::mem::take(&mut *c.borrow_mut()))
    }

    pub(super) fn before_sync(target: &Path) {
        CALLS.with(|c| c.borrow_mut().push(target.to_path_buf()));
        ON_CALL.with(|cb| {
            if let Some(f) = cb.borrow_mut().as_mut() {
                f(target);
            }
        });
    }
}

/// A staged temporary `.ord/wc-state` or new `.ord/wc-state.journal` file
/// ready to be synced (or covered by a coalesced `syncfs(2)` barrier) and
/// atomically renamed into place.
///
/// Dropping a [`StagedWcState`] without calling
/// [`commit_nosync`](Self::commit_nosync) removes the temporary file.
#[derive(Debug)]
pub struct StagedWcState {
    pub(super) temp: PathBuf,
    target: PathBuf,
    remove_journal: Option<PathBuf>,
    next_meta: JournalMeta,
    committed: bool,
}

impl StagedWcState {
    /// Flushes the staged temporary file's contents via `sync_all()` on
    /// non-Linux platforms or the Linux `syncfs` fallback path.
    pub fn sync_file(&self) -> Result<(), CliError> {
        #[cfg(any(test, debug_assertions))]
        staged_sync_hook::before_sync(&self.target);

        if pqvcs_kernel::sync_policy::skip_os_fsync() {
            return Ok(());
        }

        // Windows' `FlushFileBuffers` requires write access (`GENERIC_WRITE`),
        // whereas `File::open` opens read-only and fails with `ERROR_ACCESS_DENIED`.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.temp)
            .map_err(|source| CliError::io(&self.temp, source))?;
        file.sync_all()
            .map_err(|source| CliError::io(&self.temp, source))
    }

    /// Atomically renames the staged temporary file to its target
    /// (`.ord/wc-state` or `.ord/wc-state.journal`), removes any superseded
    /// journal on base replacement, and updates `state`'s [`JournalMeta`]
    /// without flushing the parent directory.
    ///
    /// Callers must ensure directory durability afterward via a shared
    /// [`crate::repo::flush_dir`].
    pub fn commit_nosync(mut self, state: &mut WcState) -> Result<(), CliError> {
        if let Err(source) =
            pqvcs_kernel::atomic_rename::rename_with_retry(&self.temp, &self.target)
        {
            let _ = fs::remove_file(&self.temp);
            self.committed = true;
            return Err(CliError::io(&self.target, source));
        }
        self.committed = true;
        if let Some(ref jpath) = self.remove_journal {
            match fs::remove_file(jpath) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(CliError::io(jpath, e)),
            }
        }
        state.journal_meta = Some(self.next_meta);
        Ok(())
    }
}

impl Drop for StagedWcState {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

impl WcState {
    /// Stages a temporary `.ord/wc-state` or new `.ord/wc-state.journal` file
    /// in `repo.workspace_dir()` without syncing or renaming it yet.
    ///
    /// Returns `Ok(None)` when `self` should append in place to an existing
    /// `.ord/wc-state.journal` (callers should perform that append via
    /// [`save_with_delta`](Self::save_with_delta) only after the surrounding
    /// transaction barrier succeeds).
    pub fn stage_with_delta(
        &self,
        repo: &Repo,
        delta: Option<&WcStateDelta>,
    ) -> Result<Option<StagedWcState>, CliError> {
        self.stage_with_delta_to(repo.workspace_dir(), delta)
    }

    /// [`stage_with_delta`](Self::stage_with_delta) into the directory `dir`.
    pub fn stage_with_delta_to(
        &self,
        dir: &Path,
        delta: Option<&WcStateDelta>,
    ) -> Result<Option<StagedWcState>, CliError> {
        let (Some(delta), Some(meta)) = (delta, self.journal_meta) else {
            return Ok(Some(self.stage_base_to(dir)?));
        };
        let frame = encode_frame(delta)?;
        if meta.should_compact(frame.len()) {
            return Ok(Some(self.stage_base_to(dir)?));
        }
        let jpath = dir.join(JOURNAL_FILE_NAME);
        if meta.journal_exists {
            match fs::metadata(&jpath) {
                Ok(_) => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Journal vanished externally; stage an atomic base compaction.
                    return Ok(Some(self.stage_base_to(dir)?));
                }
                Err(e) => return Err(CliError::io(jpath, e)),
            }
        }
        let Some(base_crc32c) = resolve_base_crc32c(&dir.join(FILE_NAME), meta)? else {
            return Ok(Some(self.stage_base_to(dir)?));
        };
        let header = encode_header(meta.base_len, meta.base_written_ms, base_crc32c);
        let (temp, mut file) =
            temp_name::create_prefixed_temp_file(dir, temp_name::WC_STATE_JOURNAL_TEMP_PREFIX)
                .map_err(|(path, source)| CliError::io(path, source))?;
        let written = file
            .write_all(&header)
            .and_then(|()| file.write_all(&frame));
        drop(file);
        if let Err(e) = written {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(jpath, e));
        }
        Ok(Some(StagedWcState {
            temp,
            target: jpath,
            remove_journal: None,
            next_meta: JournalMeta {
                base_crc32c: Some(base_crc32c),
                journal_exists: true,
                journal_len: (JOURNAL_HEADER_LEN as u64).saturating_add(frame.len() as u64),
                journal_frames: 1,
                ..meta
            },
            committed: false,
        }))
    }

    pub(super) fn save_base_to(&self, dir: &Path) -> Result<JournalMeta, CliError> {
        let canonical = self.encode()?;
        let base_uncompressed_len = canonical.len() as u64;
        let disk_bytes = encode_wc_state_bytes(&canonical);
        let base_len = disk_bytes.len() as u64;
        let target = dir.join(FILE_NAME);
        let (temp, mut file) =
            temp_name::create_prefixed_temp_file(dir, temp_name::WC_STATE_TEMP_PREFIX)
                .map_err(|(path, source)| CliError::io(path, source))?;
        let written = file
            .write_all(&disk_bytes)
            .and_then(|()| pqvcs_kernel::sync_policy::sync_file_all(&file));
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(e) = renamed {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(target, e));
        }
        let jpath = dir.join(JOURNAL_FILE_NAME);
        match fs::remove_file(&jpath) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(jpath, e)),
        }
        flush_dir(dir)?;
        Ok(JournalMeta {
            base_len,
            base_uncompressed_len,
            base_written_ms: self.written_ms,
            base_crc32c: None,
            journal_exists: false,
            journal_len: 0,
            journal_frames: 0,
            needs_compaction: false,
        })
    }

    fn stage_base_to(&self, dir: &Path) -> Result<StagedWcState, CliError> {
        let canonical = self.encode()?;
        let base_uncompressed_len = canonical.len() as u64;
        let disk_bytes = encode_wc_state_bytes(&canonical);
        let base_len = disk_bytes.len() as u64;
        let target = dir.join(FILE_NAME);
        let (temp, mut file) =
            temp_name::create_prefixed_temp_file(dir, temp_name::WC_STATE_TEMP_PREFIX)
                .map_err(|(path, source)| CliError::io(path, source))?;
        let written = file.write_all(&disk_bytes);
        drop(file);
        if let Err(e) = written {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(target, e));
        }
        Ok(StagedWcState {
            temp,
            target,
            remove_journal: Some(dir.join(JOURNAL_FILE_NAME)),
            next_meta: JournalMeta {
                base_len,
                base_uncompressed_len,
                base_written_ms: self.written_ms,
                base_crc32c: None,
                journal_exists: false,
                journal_len: 0,
                journal_frames: 0,
                needs_compaction: false,
            },
            committed: false,
        })
    }
}
