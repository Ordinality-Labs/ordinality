//! Linux RAII guard for staged `.ord/checkout-pending` temporary files.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::{flush_dir, Repo};

use crate::wc::checkout::{format_marker, marker_path, Marker};

/// RAII guard for a staged `.ord/checkout-pending` temporary file.
pub(super) struct StagedMarker {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
}

impl StagedMarker {
    pub(super) fn stage(repo: &Repo, marker: &Marker) -> Result<Self, CliError> {
        let text = format_marker(marker);
        let dir = repo.workspace_dir();
        let target = marker_path(repo);
        let (temp, mut f) = pqvcs_cli_core::temp_name::create_prefixed_temp_file(
            dir,
            pqvcs_cli_core::temp_name::CHECKOUT_PENDING_TEMP_PREFIX,
        )
        .map_err(|(path, e)| CliError::io(path, e))?;
        if let Err(e) = f.write_all(text.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), e));
        }
        drop(f);
        Ok(Self {
            temp,
            target,
            published: false,
        })
    }

    pub(super) fn publish_nosync(&mut self) -> Result<(), CliError> {
        if let Err(e) = pqvcs_kernel::atomic_rename::rename_with_retry(&self.temp, &self.target) {
            let _ = fs::remove_file(&self.temp);
            self.published = true;
            return Err(CliError::io(self.target.as_path(), e));
        }
        self.published = true;
        Ok(())
    }

    pub(super) fn sync_and_publish(mut self, repo: &Repo) -> Result<(), CliError> {
        let file = File::open(&self.temp).map_err(|e| CliError::io(self.temp.as_path(), e))?;
        let sync_res = file.sync_all();
        drop(file);
        if let Err(e) = sync_res {
            let _ = fs::remove_file(&self.temp);
            self.published = true;
            return Err(CliError::io(self.temp.as_path(), e));
        }
        self.publish_nosync()?;
        flush_dir(repo.workspace_dir())
    }
}

impl Drop for StagedMarker {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.temp);
        }
    }
}
