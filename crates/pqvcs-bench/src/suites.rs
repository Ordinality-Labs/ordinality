//! Benchmark suite selection for `pqvcs-bench --suites`.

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SuiteArg {
    /// ActionLog signing, append, checkpoint, and full-log verification suite.
    #[value(name = "action-log")]
    ActionLog,
    /// Large-file FastCDC chunking suite.
    #[value(name = "chunking")]
    Chunking,
    /// Object-store read suite.
    #[value(name = "read")]
    Read,
    /// Packfile creation and consolidation suite.
    #[value(name = "packfile")]
    Packfile,
    /// Small-object `FsStoreBatch` suite.
    #[value(name = "fs-batch")]
    FsBatch,
    /// Standalone CRC32C throughput and `FileLogStorage::open` scan suite.
    #[value(name = "crc32c")]
    Crc32c,
    /// Run all six suites.
    #[value(name = "all")]
    All,
}

#[cfg(test)]
mod tests;
