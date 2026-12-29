//! Small-object `FsStoreBatch` benchmark suite (`fs-batch:*`).
//!
//! Writes batches of 1, 500, and 2000 small blobs (512 B to 4 KiB) to exercise
//! both sides of `LINUX_SYNCFS_THRESHOLD`, reporting ingest, `FsStoreBatch::finish`
//! commit, and total latency.

use std::path::Path;
use std::time::Instant;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use crate::prng::BenchRng;
use crate::runner::BenchError;
use crate::scratch::{elapsed_ns, throughput_mib_s, TempDirGuard};
use crate::stats::Summary;
use crate::workload::{below, random_bytes};

const FS_BATCH_STREAM: u64 = 0x4653_4241;
const HASH: HashAlgorithm = HashAlgorithm::Sha384;
const DEFAULT_WARMUP_TRIALS: usize = 1;
const DEFAULT_TRIALS: usize = 3;

/// Default batch sizes exercising both sides of `LINUX_SYNCFS_THRESHOLD` (= 2 on Linux).
pub(crate) const DEFAULT_BATCH_COUNTS: [usize; 3] = [1, 500, 2000];

/// Small-scale batch sizes exercising both sides of `LINUX_SYNCFS_THRESHOLD` (= 2 on Linux).
pub(crate) const SMALL_BATCH_COUNTS: [usize; 3] = [1, 16, 64];

const MIN_BLOB_LEN: usize = 512;
const MAX_BLOB_LEN: usize = 4096;

/// Configuration for the small-object `FsStoreBatch` suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FsBatchSuiteConfig {
    pub(crate) seed: u64,
    pub(crate) warmup_trials: usize,
    pub(crate) trials: usize,
    pub(crate) batch_counts: Vec<usize>,
}

impl FsBatchSuiteConfig {
    pub(crate) fn standard(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: DEFAULT_WARMUP_TRIALS,
            trials: DEFAULT_TRIALS,
            batch_counts: DEFAULT_BATCH_COUNTS.to_vec(),
        }
    }

    pub(crate) fn small(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: 0,
            trials: 1,
            batch_counts: SMALL_BATCH_COUNTS.to_vec(),
        }
    }
}

/// Measurements for one small-object `FsStoreBatch` batch size.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FsBatchBenchReport {
    /// Number of small blobs written in this batch.
    pub(crate) object_count: usize,
    /// Total encoded bytes across all blobs in the batch.
    pub(crate) total_bytes: u64,
    /// `FsStoreBatch::put` ingestion latency summary, in nanoseconds.
    pub(crate) ingest_ns: Summary,
    /// `FsStoreBatch::finish` commit latency summary, in nanoseconds.
    pub(crate) commit_ns: Summary,
    /// End-to-end (`ingest + commit`) latency summary, in nanoseconds.
    pub(crate) total_ns: Summary,
    /// Effective end-to-end throughput in MiB/s based on median total latency.
    pub(crate) throughput_mib_s: f64,
}

impl FsBatchBenchReport {
    /// CSV algorithm cell (e.g. `"fs-batch:500-objects"`).
    pub(crate) fn algorithm_name(&self) -> String {
        format!("fs-batch:{}-objects", self.object_count)
    }
}

fn generate_small_blobs(seed: u64, count: usize) -> Result<Vec<Vec<u8>>, KernelError> {
    let mut rng = BenchRng::seed_from_u64(seed);
    rng.set_stream(FS_BATCH_STREAM.wrapping_add(u64::try_from(count).unwrap_or(u64::MAX)));
    let span =
        u64::try_from(MAX_BLOB_LEN.saturating_sub(MIN_BLOB_LEN).saturating_add(1)).unwrap_or(1);
    let mut blobs = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = usize::try_from(below(&mut rng, span)).unwrap_or(0);
        let len = MIN_BLOB_LEN.saturating_add(offset);
        let encoded = Blob {
            content: random_bytes(&mut rng, len),
        }
        .encode()?;
        blobs.push(encoded);
    }
    Ok(blobs)
}

fn summarize(samples: &[u64]) -> Result<Summary, BenchError> {
    Summary::of(samples).ok_or(BenchError::Thread("fs-batch suite produced no samples"))
}

fn measure_batch_count(
    seed: u64,
    count: usize,
    scratch: &Path,
    warmup: usize,
    trials: usize,
) -> Result<FsBatchBenchReport, BenchError> {
    let blobs = generate_small_blobs(seed, count)?;
    let total_bytes = blobs.iter().fold(0u64, |acc, b| {
        acc.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX))
    });

    let total_runs = warmup.saturating_add(trials);
    let mut ingest_samples = Vec::with_capacity(trials);
    let mut commit_samples = Vec::with_capacity(trials);
    let mut total_samples = Vec::with_capacity(trials);

    for run in 0..total_runs {
        let trial_dir = TempDirGuard::new(scratch, "fs-batch")?;
        let store = FsStore::new(trial_dir.path(), HASH);
        let batch = store.batch();

        let t0 = Instant::now();
        for encoded in &blobs {
            batch.put(encoded)?;
        }
        let ingest_ns = elapsed_ns(t0);

        let t1 = Instant::now();
        batch.finish()?;
        let commit_ns = elapsed_ns(t1);

        if run >= warmup {
            ingest_samples.push(ingest_ns);
            commit_samples.push(commit_ns);
            total_samples.push(ingest_ns.saturating_add(commit_ns));
        }
    }

    let ingest_ns = summarize(&ingest_samples)?;
    let commit_ns = summarize(&commit_samples)?;
    let total_ns = summarize(&total_samples)?;
    Ok(FsBatchBenchReport {
        object_count: count,
        total_bytes,
        ingest_ns,
        commit_ns,
        total_ns,
        throughput_mib_s: throughput_mib_s(total_bytes, total_ns.median),
    })
}

/// Runs the small-object `FsStoreBatch` suite with an explicit configuration.
pub(crate) fn run_fs_batch_suite_with_config(
    config: &FsBatchSuiteConfig,
    scratch: &Path,
) -> Result<Vec<FsBatchBenchReport>, BenchError> {
    let trials = config.trials.max(1);
    let warmup = config.warmup_trials;
    let mut reports = Vec::with_capacity(config.batch_counts.len());
    for &count in &config.batch_counts {
        reports.push(measure_batch_count(
            config.seed,
            count,
            scratch,
            warmup,
            trials,
        )?);
    }
    Ok(reports)
}

#[cfg(test)]
mod tests;
