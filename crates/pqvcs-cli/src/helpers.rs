//! Crate-private shared helpers for `pqvcs-cli` modules.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;

/// Loads one [`View`] object from `store`.
pub(crate) fn load_view(store: &dyn ObjectStore, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Loads one [`Change`] object from `store`.
pub(crate) fn load_change_from_store(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Change, CliError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Reads at most `max` bytes of `path`; a longer file is `InvalidData`.
pub(crate) fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too long"));
    }
    Ok(bytes)
}

/// Constructs a [`KernelError::Corrupt`] error at log `position`.
pub(crate) fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

/// Writes a warning line to standard error (best-effort).
pub(crate) fn write_warning(text: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "ord: warning: {text}");
}
