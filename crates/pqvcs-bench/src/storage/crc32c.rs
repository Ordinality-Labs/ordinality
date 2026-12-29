//! CRC32C throughput and `FileLogStorage::open` full-log scan suite (`crc32c:*`).
//!
//! Measures standalone `pqvcs_kernel::crc32c` throughput on 4 KiB, 64 KiB, and
//! 1 MiB buffers plus `FileLogStorage::open` full-log frame scan latency.

use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use pqvcs_kernel::crc32c;
use pqvcs_kernel::crypto::{default_composite_algorithm, Signature};
use pqvcs_kernel::log::{FileLogStorage, LogStorage, StoredEntry};

use crate::prng::BenchRng;
use crate::runner::BenchError;
use crate::scratch::{elapsed_ns, throughput_mib_s, TempDirGuard};
use crate::stats::Summary;
use crate::workload::random_bytes;

const CRC32C_STREAM: u64 = 0x4352_4333;
const DEFAULT_WARMUP_TRIALS: usize = 1;
const DEFAULT_TRIALS: usize = 5;

/// Target bytes hashed per timed trial so even hardware-accelerated 4 KiB loops
/// yield stable, non-zero timings.
const BYTES_PER_BUFFER_TRIAL: usize = 16 << 20;
const SMALL_BYTES_PER_BUFFER_TRIAL: usize = 2 << 20;

/// Buffer sizes measured for standalone `pqvcs_kernel::crc32c`.
const BUFFER_CASES: [(&str, usize); 3] =
    [("4kib", 4 << 10), ("64kib", 64 << 10), ("1mib", 1 << 20)];

const DEFAULT_LOG_ENTRIES: usize = 256;
const LOG_PAYLOAD_LEN: usize = 2048;

/// Configuration for the `crc32c` suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Crc32cSuiteConfig {
    pub(crate) seed: u64,
    pub(crate) warmup_trials: usize,
    pub(crate) trials: usize,
    pub(crate) bytes_per_buffer_trial: usize,
    pub(crate) log_entries: usize,
}

impl Crc32cSuiteConfig {
    pub(crate) fn standard(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: DEFAULT_WARMUP_TRIALS,
            trials: DEFAULT_TRIALS,
            bytes_per_buffer_trial: BYTES_PER_BUFFER_TRIAL,
            log_entries: DEFAULT_LOG_ENTRIES,
        }
    }

    pub(crate) fn small(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: 0,
            trials: 1,
            bytes_per_buffer_trial: SMALL_BYTES_PER_BUFFER_TRIAL,
            log_entries: 32,
        }
    }
}

/// Measurements for one `crc32c` benchmark case.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Crc32cBenchReport {
    /// Scenario label suffix (e.g. `"4kib"`, `"64kib"`, `"1mib"`, `"file-log-open"`).
    pub(crate) label: &'static str,
    /// Size of the input buffer or log file in bytes.
    pub(crate) input_bytes: u64,
    /// Number of iterations per trial (for standalone buffers) or frames scanned (for log open).
    pub(crate) count: usize,
    /// Latency summary in nanoseconds (per buffer call for standalone, or per `open` call).
    pub(crate) latency_ns: Summary,
    /// Effective throughput in MiB/s based on median trial duration.
    pub(crate) throughput_mib_s: f64,
}

fn summarize(samples: &[u64]) -> Result<Summary, BenchError> {
    Summary::of(samples).ok_or(BenchError::Thread("crc32c suite produced no samples"))
}

fn generate_buffer(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = BenchRng::seed_from_u64(seed);
    rng.set_stream(CRC32C_STREAM.wrapping_add(u64::try_from(len).unwrap_or(u64::MAX)));
    random_bytes(&mut rng, len)
}

fn generate_log_entries(seed: u64, count: usize) -> Vec<StoredEntry> {
    let mut rng = BenchRng::seed_from_u64(seed);
    rng.set_stream(CRC32C_STREAM.wrapping_add(0x1000_0001));
    let alg = default_composite_algorithm();
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let envelope = random_bytes(&mut rng, 128);
        let payload = random_bytes(&mut rng, LOG_PAYLOAD_LEN);
        let sig_bytes = random_bytes(&mut rng, 512);
        let signature = Signature::new(alg, sig_bytes);
        entries.push(StoredEntry {
            envelope,
            payload,
            signature,
        });
    }
    entries
}

fn measure_buffer_crc32c(
    seed: u64,
    label: &'static str,
    buf_len: usize,
    bytes_per_trial: usize,
    warmup: usize,
    trials: usize,
) -> Result<Crc32cBenchReport, BenchError> {
    let buf = generate_buffer(seed, buf_len);
    let iters = bytes_per_trial.checked_div(buf_len).unwrap_or(1).max(1);
    let iters_u64 = u64::try_from(iters).unwrap_or(u64::MAX);
    let total_bytes_per_trial = u64::try_from(buf_len)
        .unwrap_or(u64::MAX)
        .saturating_mul(iters_u64);

    let total_runs = warmup.saturating_add(trials);
    let mut per_call_samples = Vec::with_capacity(trials);
    let mut trial_samples = Vec::with_capacity(trials);

    for run in 0..total_runs {
        let start = Instant::now();
        let mut acc: u32 = 0;
        for _ in 0..iters {
            acc ^= crc32c(black_box(&buf));
        }
        black_box(acc);
        let trial_ns = elapsed_ns(start);
        if run >= warmup {
            trial_samples.push(trial_ns);
            let per_call = trial_ns.checked_div(iters_u64).unwrap_or(0).max(1);
            per_call_samples.push(per_call);
        }
    }

    let latency_ns = summarize(&per_call_samples)?;
    let trial_summary = summarize(&trial_samples)?;
    Ok(Crc32cBenchReport {
        label,
        input_bytes: u64::try_from(buf_len).unwrap_or(u64::MAX),
        count: iters,
        latency_ns,
        throughput_mib_s: throughput_mib_s(total_bytes_per_trial, trial_summary.median),
    })
}

fn measure_file_log_open(
    seed: u64,
    entry_count: usize,
    scratch: &Path,
    warmup: usize,
    trials: usize,
) -> Result<Crc32cBenchReport, BenchError> {
    let entries = generate_log_entries(seed, entry_count);
    let trial_dir = TempDirGuard::new(scratch, "crc32c-log")?;
    let log_path = trial_dir.path().join("scan.log");

    {
        let (mut storage, _) = FileLogStorage::open(&log_path)?;
        storage.append_batch(&entries)?;
    }

    let file_bytes = std::fs::metadata(&log_path)?.len();
    let expected_len = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials);

    for run in 0..total_runs {
        let start = Instant::now();
        let (storage, report) = FileLogStorage::open(&log_path)?;
        let ns = elapsed_ns(start);
        if storage.len() != expected_len || report.discarded_tail_bytes != 0 {
            return Err(BenchError::Verification(
                "FileLogStorage::open did not recover all expected frames".to_string(),
            ));
        }
        drop(storage);
        if run >= warmup {
            samples.push(ns);
        }
    }

    let latency_ns = summarize(&samples)?;
    Ok(Crc32cBenchReport {
        label: "file-log-open",
        input_bytes: file_bytes,
        count: entries.len(),
        latency_ns,
        throughput_mib_s: throughput_mib_s(file_bytes, latency_ns.median),
    })
}

/// Runs the `crc32c` suite with an explicit configuration.
pub(crate) fn run_crc32c_suite_with_config(
    config: &Crc32cSuiteConfig,
    scratch: &Path,
) -> Result<Vec<Crc32cBenchReport>, BenchError> {
    let trials = config.trials.max(1);
    let warmup = config.warmup_trials;
    let mut reports = Vec::with_capacity(BUFFER_CASES.len().saturating_add(1));

    for (label, buf_len) in BUFFER_CASES {
        reports.push(measure_buffer_crc32c(
            config.seed,
            label,
            buf_len,
            config.bytes_per_buffer_trial,
            warmup,
            trials,
        )?);
    }

    reports.push(measure_file_log_open(
        config.seed,
        config.log_entries,
        scratch,
        warmup,
        trials,
    )?);

    Ok(reports)
}

#[cfg(test)]
mod tests;
