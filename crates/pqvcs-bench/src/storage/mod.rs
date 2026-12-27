//! Modular storage benchmark suites: object-store reads, packfiles,
//! small-object `FsStoreBatch`, and `crc32c` + `FileLogStorage::open`.

pub(crate) mod crc32c;
pub(crate) mod fs_batch;
pub(crate) mod packfile;
pub(crate) mod read;

use std::path::Path;

use crate::runner::BenchError;
use crate::suites::Suite;

pub(crate) use self::crc32c::Crc32cBenchReport;
pub(crate) use self::fs_batch::FsBatchBenchReport;
pub(crate) use self::packfile::PackfileBenchReport;
pub(crate) use self::read::ReadBenchReport;

/// Aggregated results from whichever storage suites were enabled for a run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StorageReports {
    /// Object-store read suite results (`read:*`).
    pub(crate) read: Vec<ReadBenchReport>,
    /// Packfile creation and consolidation results (`pack:*`).
    pub(crate) packfile: Vec<PackfileBenchReport>,
    /// Small-object `FsStoreBatch` results (`fs-batch:*`).
    pub(crate) fs_batch: Vec<FsBatchBenchReport>,
    /// Standalone `crc32c` and `FileLogStorage::open` scan results (`crc32c:*`).
    pub(crate) crc32c: Vec<Crc32cBenchReport>,
}

impl StorageReports {
    /// Runs every enabled storage suite in `suites` deterministically from `seed`.
    pub fn run_selected(
        suites: &[Suite],
        seed: u64,
        scratch: &Path,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Self, BenchError> {
        let mut reports = Self::default();
        if suites.contains(&Suite::Read) {
            progress("storage suite: read");
            reports.read = read::run_read_suite(seed, scratch)?;
        }
        if suites.contains(&Suite::Packfile) {
            progress("storage suite: packfile");
            reports.packfile = packfile::run_packfile_suite(seed, scratch)?;
        }
        if suites.contains(&Suite::FsBatch) {
            progress("storage suite: fs-batch");
            reports.fs_batch = fs_batch::run_fs_batch_suite(seed, scratch)?;
        }
        if suites.contains(&Suite::Crc32c) {
            progress("storage suite: crc32c");
            reports.crc32c = crc32c::run_crc32c_suite(seed, scratch)?;
        }
        Ok(reports)
    }
}
