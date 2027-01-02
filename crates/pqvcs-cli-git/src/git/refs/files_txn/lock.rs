use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::atomic_rename::rename_with_retry;

pub(super) struct LockFile {
    lock_path: PathBuf,
    pub(super) target_path: PathBuf,
    prune_root: Option<PathBuf>,
    file: Option<File>,
    armed: bool,
}

impl LockFile {
    pub(super) fn acquire(
        target_path: PathBuf,
        prune_root: Option<PathBuf>,
    ) -> Result<Result<Self, io::ErrorKind>, CliError> {
        let mut lock_os = target_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(file) => Ok(Ok(Self {
                lock_path,
                target_path,
                prune_root,
                file: Some(file),
                armed: true,
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::IsADirectory
                ) =>
            {
                Ok(Err(e.kind()))
            }
            Err(e) => Err(CliError::io(&lock_path, e)),
        }
    }

    pub(super) fn write_and_close(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        let Some(mut file) = self.file.take() else {
            return Err(CliError::GitData("ref lock file already closed"));
        };
        file.write_all(bytes)
            .map_err(|e| CliError::io(&self.lock_path, e))?;
        drop(file);
        Ok(())
    }

    pub(super) fn write_with_and_close<T>(
        &mut self,
        f: impl FnOnce(&mut BufWriter<&mut File>) -> Result<io::Result<T>, CliError>,
    ) -> Result<T, CliError> {
        let Some(mut file) = self.file.take() else {
            return Err(CliError::GitData("ref lock file already closed"));
        };
        let mut writer = BufWriter::new(&mut file);
        let res = f(&mut writer)?.map_err(|e| CliError::io(&self.lock_path, e))?;
        writer
            .flush()
            .map_err(|e| CliError::io(&self.lock_path, e))?;
        Ok(res)
    }

    pub(super) fn commit(mut self) -> Result<(), CliError> {
        drop(self.file.take());
        rename_with_retry(&self.lock_path, &self.target_path)
            .map_err(|e| CliError::io(&self.target_path, e))?;
        self.armed = false;
        Ok(())
    }

    fn cleanup(&mut self) {
        drop(self.file.take());
        if self.armed {
            let _ = fs::remove_file(&self.lock_path);
            self.armed = false;
            if let Some(prune_root) = self.prune_root.as_deref() {
                prune_empty_ref_dirs(prune_root, &self.target_path);
            }
        }
    }

    pub(super) fn release(mut self) {
        self.cleanup();
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Removes empty ancestor directories of `leaf_path` under `base_dir` using
/// non-recursive `fs::remove_dir`, stopping strictly before the top-level
/// namespace roots (`base_dir`, `refs`, `refs/heads`, `refs/tags`,
/// `refs/remotes`).
pub(super) fn prune_empty_ref_dirs(base_dir: &Path, leaf_path: &Path) {
    let refs_dir = base_dir.join("refs");
    let heads_dir = refs_dir.join("heads");
    let tags_dir = refs_dir.join("tags");
    let remotes_dir = refs_dir.join("remotes");

    let mut current = leaf_path.parent();
    while let Some(dir) = current {
        if !dir.starts_with(base_dir)
            || dir == base_dir
            || dir == refs_dir
            || dir == heads_dir
            || dir == tags_dir
            || dir == remotes_dir
        {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => break,
        }
        current = dir.parent();
    }
}
