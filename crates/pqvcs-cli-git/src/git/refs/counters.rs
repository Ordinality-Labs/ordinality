use super::{read_files_state_with_mapping, FastRead};
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::ObjectFormat;
use std::path::Path;

std::thread_local! {
    static FILES_STATE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static READ_STATE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn record_files_state_scan() {
    FILES_STATE_SCANS.with(|count| count.set(count.get().saturating_add(1)));
}

pub(super) fn record_read_state_call() {
    READ_STATE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[doc(hidden)]
pub fn reset_files_state_scan_count() {
    FILES_STATE_SCANS.with(|count| count.set(0));
}

#[doc(hidden)]
pub fn files_state_scan_count() -> usize {
    FILES_STATE_SCANS.with(std::cell::Cell::get)
}

#[doc(hidden)]
pub fn reset_read_state_count() {
    READ_STATE_CALLS.with(|count| count.set(0));
}

#[doc(hidden)]
pub fn read_state_count() -> usize {
    READ_STATE_CALLS.with(std::cell::Cell::get)
}

#[doc(hidden)]
pub fn read_files_state(
    git_dir: &Path,
    format: ObjectFormat,
    folding: NameFolding,
) -> Result<FastRead, CliError> {
    read_files_state_with_mapping(git_dir, git_dir, format, folding, None, None)
}
