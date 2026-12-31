//! Benchmark suite selection for `pqvcs-bench --suites`.

use clap::builder::PossibleValue;
use clap::ValueEnum;

/// An individual benchmark suite supported by `pqvcs-bench`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    /// ActionLog signing, verification, append, checkpoint, and full-log verify.
    ActionLog,
    /// Large-file FastCDC chunking and `FsStoreBatch` streaming write report.
    Chunking,
    /// Object-store read latencies (loose, packed base/delta, `get_batch`, chunked `read_file`).
    Read,
    /// Packfile creation (`pack_objects`) and multi-pack consolidation (`consolidate_packs`).
    Packfile,
    /// Small-object `FsStoreBatch` ingest and commit across `LINUX_SYNCFS_THRESHOLD`.
    FsBatch,
    /// Standalone `crc32c` throughput and `FileLogStorage::open` full-log frame scan latency.
    Crc32c,
}

impl Suite {
    /// All six benchmark suites in canonical execution and report order.
    pub const ALL: [Self; 6] = [
        Self::ActionLog,
        Self::Chunking,
        Self::Read,
        Self::Packfile,
        Self::FsBatch,
        Self::Crc32c,
    ];

    /// The canonical CLI and `environment.json` name of this suite.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::ActionLog => "action-log",
            Self::Chunking => "chunking",
            Self::Read => "read",
            Self::Packfile => "packfile",
            Self::FsBatch => "fs-batch",
            Self::Crc32c => "crc32c",
        }
    }

    /// Resolves CLI `--suites` arguments into a deduplicated list in canonical order.
    ///
    /// If `args` is empty or contains [`SuiteArg::All`], all six suites are returned.
    #[must_use]
    pub fn resolve(args: &[SuiteArg]) -> Vec<Self> {
        if args.is_empty() || args.contains(&SuiteArg::All) {
            return Self::ALL.to_vec();
        }
        let mut enabled = Vec::with_capacity(Self::ALL.len());
        for suite in Self::ALL {
            let matching = match suite {
                Self::ActionLog => SuiteArg::ActionLog,
                Self::Chunking => SuiteArg::Chunking,
                Self::Read => SuiteArg::Read,
                Self::Packfile => SuiteArg::Packfile,
                Self::FsBatch => SuiteArg::FsBatch,
                Self::Crc32c => SuiteArg::Crc32c,
            };
            if args.contains(&matching) {
                enabled.push(suite);
            }
        }
        enabled
    }
}

/// CLI argument values accepted by `--suites`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteArg {
    /// ActionLog signing, append, checkpoint, and full-log verification suite.
    ActionLog,
    /// Large-file FastCDC chunking suite.
    Chunking,
    /// Object-store read suite.
    Read,
    /// Packfile creation and consolidation suite.
    Packfile,
    /// Small-object `FsStoreBatch` suite.
    FsBatch,
    /// Standalone CRC32C throughput and `FileLogStorage::open` scan suite.
    Crc32c,
    /// Run all six suites.
    All,
}

impl ValueEnum for SuiteArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::ActionLog,
            Self::Chunking,
            Self::Read,
            Self::Packfile,
            Self::FsBatch,
            Self::Crc32c,
            Self::All,
        ]
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(match self {
            Self::ActionLog => PossibleValue::new("action-log")
                .help("ActionLog signing, append, checkpoint, and full-log verification suite"),
            Self::Chunking => {
                PossibleValue::new("chunking").help("Large-file FastCDC chunking suite")
            }
            Self::Read => PossibleValue::new("read").help("Object-store read suite"),
            Self::Packfile => {
                PossibleValue::new("packfile").help("Packfile creation and consolidation suite")
            }
            Self::FsBatch => {
                PossibleValue::new("fs-batch").help("Small-object `FsStoreBatch` suite")
            }
            Self::Crc32c => PossibleValue::new("crc32c")
                .help("Standalone CRC32C throughput and `FileLogStorage::open` scan suite"),
            Self::All => PossibleValue::new("all").help("Run all six suites"),
        })
    }
}

#[cfg(test)]
mod tests;
