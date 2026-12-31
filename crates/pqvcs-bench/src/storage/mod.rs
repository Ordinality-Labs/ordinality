//! Modular storage benchmark suites: object-store reads, packfiles,
//! small-object `FsStoreBatch`, and `crc32c` + `FileLogStorage::open`.

pub(crate) mod crc32c;
pub(crate) mod fs_batch;
pub(crate) mod packfile;
pub(crate) mod read;

use std::path::Path;

use clap::builder::PossibleValue;
use clap::ValueEnum;

use crate::runner::BenchError;
use crate::suites::Suite;

pub(crate) use self::crc32c::Crc32cBenchReport;
pub(crate) use self::fs_batch::FsBatchBenchReport;
pub(crate) use self::packfile::PackfileBenchReport;
pub(crate) use self::read::ReadBenchReport;

/// Workload scale preset for the storage benchmark suites (`--storage-scale`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StorageScale {
    /// Production-scale storage benchmark workloads (default).
    #[default]
    Standard,
    /// Reduced-scale storage benchmark workloads for fast integration checks.
    Small,
}

impl ValueEnum for StorageScale {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Standard, Self::Small]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(match self {
            Self::Standard => PossibleValue::new("standard")
                .help("Production-scale storage benchmark workloads (default)"),
            Self::Small => PossibleValue::new("small")
                .help("Reduced-scale storage benchmark workloads for fast integration checks"),
        })
    }
}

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
    /// Runs every enabled storage suite in `suites` deterministically from `seed`
    /// using the selected workload `scale`.
    pub fn run_selected(
        suites: &[Suite],
        seed: u64,
        scale: StorageScale,
        scratch: &Path,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Self, BenchError> {
        let mut reports = Self::default();
        if suites.contains(&Suite::Read) {
            progress("storage suite: read");
            let config = match scale {
                StorageScale::Standard => read::ReadSuiteConfig::standard(seed),
                StorageScale::Small => read::ReadSuiteConfig::small(seed),
            };
            reports.read = read::run_read_suite_with_config(&config, scratch)?;
        }
        if suites.contains(&Suite::Packfile) {
            progress("storage suite: packfile");
            let config = match scale {
                StorageScale::Standard => packfile::PackfileSuiteConfig::standard(seed),
                StorageScale::Small => packfile::PackfileSuiteConfig::small(seed),
            };
            reports.packfile = packfile::run_packfile_suite_with_config(&config, scratch)?;
        }
        if suites.contains(&Suite::FsBatch) {
            progress("storage suite: fs-batch");
            let config = match scale {
                StorageScale::Standard => fs_batch::FsBatchSuiteConfig::standard(seed),
                StorageScale::Small => fs_batch::FsBatchSuiteConfig::small(seed),
            };
            reports.fs_batch = fs_batch::run_fs_batch_suite_with_config(&config, scratch)?;
        }
        if suites.contains(&Suite::Crc32c) {
            progress("storage suite: crc32c");
            let config = match scale {
                StorageScale::Standard => crc32c::Crc32cSuiteConfig::standard(seed),
                StorageScale::Small => crc32c::Crc32cSuiteConfig::small(seed),
            };
            reports.crc32c = crc32c::run_crc32c_suite_with_config(&config, scratch)?;
        }
        Ok(reports)
    }
}
