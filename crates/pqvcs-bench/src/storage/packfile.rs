//! Packfile benchmark suite (`pack:*`).
//!
//! Measures `FsStore::pack_objects` on seeded loose objects and
//! `FsStore::consolidate_packs` across multiple packs, reporting latency and
//! compression ratio.

use std::fmt::Write as _;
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
use crate::scratch::{elapsed_ns, ratio, throughput_mib_s, TempDirGuard};
use crate::stats::Summary;
use crate::workload::below;

const PACKFILE_STREAM: u64 = 0x5041_434B;
const HASH: HashAlgorithm = HashAlgorithm::Sha384;
const DEFAULT_WARMUP_TRIALS: usize = 1;
const DEFAULT_TRIALS: usize = 3;

const DEFAULT_PACK_GROUPS: usize = 4;
const DEFAULT_OBJECTS_PER_GROUP: usize = 32;
const LINES_PER_BLOB: usize = 96;

/// Configuration for the packfile suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PackfileSuiteConfig {
    pub(crate) seed: u64,
    pub(crate) warmup_trials: usize,
    pub(crate) trials: usize,
    pub(crate) pack_groups: usize,
    pub(crate) objects_per_group: usize,
}

impl PackfileSuiteConfig {
    pub(crate) fn standard(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: DEFAULT_WARMUP_TRIALS,
            trials: DEFAULT_TRIALS,
            pack_groups: DEFAULT_PACK_GROUPS,
            objects_per_group: DEFAULT_OBJECTS_PER_GROUP,
        }
    }
}

/// Measurements for one packfile benchmark operation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PackfileBenchReport {
    /// Operation label suffix (e.g. `"pack-objects"` -> CSV algorithm `"pack:pack-objects"`).
    pub(crate) label: &'static str,
    /// Number of objects packed.
    pub(crate) object_count: u64,
    /// Total uncompressed bytes of packed objects.
    pub(crate) uncompressed_bytes: u64,
    /// Final `.pack` file size in bytes.
    pub(crate) pack_bytes: u64,
    /// Compression ratio (`pack_bytes / uncompressed_bytes`).
    pub(crate) compression_ratio: f64,
    /// Latency summary across timed trials, in nanoseconds.
    pub(crate) latency_ns: Summary,
    /// Effective input throughput in MiB/s based on median latency.
    pub(crate) throughput_mib_s: f64,
}

/// Generates `groups` groups of `per_group` structured, revision-like blobs.
///
/// Each object index `j` across groups shares a common base document with
/// per-group edits, exercising both LZ4 compression and cross-pack delta
/// encoding during consolidation.
fn generate_pack_groups(config: &PackfileSuiteConfig) -> Result<Vec<Vec<Vec<u8>>>, KernelError> {
    let mut rng = BenchRng::seed_from_u64(config.seed);
    rng.set_stream(PACKFILE_STREAM);

    // Build one base text template per slot so revisions across groups share structure.
    let mut templates = Vec::with_capacity(config.objects_per_group);
    for slot in 0..config.objects_per_group {
        let mut lines = Vec::with_capacity(LINES_PER_BLOB);
        for line in 0..LINES_PER_BLOB {
            let mut s = String::new();
            let _ = writeln!(
                s,
                "module_{slot:03} record_{line:03} token_{:016x}",
                rng.next_u64()
            );
            lines.push(s);
        }
        templates.push(lines);
    }

    let mut groups = Vec::with_capacity(config.pack_groups);
    for group_idx in 0..config.pack_groups {
        let mut blobs = Vec::with_capacity(config.objects_per_group);
        for (slot, template) in templates.iter().enumerate() {
            let mut doc = String::new();
            let edit_line =
                usize::try_from(below(&mut rng, u64::try_from(LINES_PER_BLOB).unwrap_or(1)))
                    .unwrap_or(0);
            for (line_idx, line) in template.iter().enumerate() {
                if line_idx == edit_line {
                    let _ = writeln!(
                        doc,
                        "module_{slot:03} rev_{group_idx:02} edit_{line_idx:03} {:016x}",
                        rng.next_u64()
                    );
                } else {
                    doc.push_str(line);
                }
            }
            blobs.push(
                Blob {
                    content: doc.into_bytes(),
                }
                .encode()?,
            );
        }
        groups.push(blobs);
    }
    Ok(groups)
}

fn summarize(samples: &[u64]) -> Result<Summary, BenchError> {
    Summary::of(samples).ok_or(BenchError::Thread("packfile suite produced no samples"))
}

fn measure_pack_objects(
    groups: &[Vec<Vec<u8>>],
    scratch: &Path,
    warmup: usize,
    trials: usize,
) -> Result<PackfileBenchReport, BenchError> {
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials);
    let mut stats: Option<(u64, u64, u64)> = None;

    for run in 0..total_runs {
        let trial_dir = TempDirGuard::new(scratch, "pack-objects")?;
        let store = FsStore::new(trial_dir.path(), HASH);
        let ids = {
            let batch = store.batch();
            let mut ids = Vec::new();
            for group in groups {
                for encoded in group {
                    ids.push(batch.put(encoded)?);
                }
            }
            batch.finish()?;
            ids
        };

        let start = Instant::now();
        let summary = store.pack_objects(&ids)?;
        let ns = elapsed_ns(start);

        if stats.is_none() {
            stats = Some((
                summary.object_count,
                summary.uncompressed_bytes,
                summary.pack_bytes,
            ));
        }
        if run >= warmup {
            samples.push(ns);
        }
    }

    let (object_count, uncompressed_bytes, pack_bytes) =
        stats.ok_or(BenchError::Thread("pack_objects produced no summary"))?;
    let latency_ns = summarize(&samples)?;
    Ok(PackfileBenchReport {
        label: "pack-objects",
        object_count,
        uncompressed_bytes,
        pack_bytes,
        compression_ratio: ratio(pack_bytes, uncompressed_bytes),
        latency_ns,
        throughput_mib_s: throughput_mib_s(uncompressed_bytes, latency_ns.median),
    })
}

fn measure_consolidate_packs(
    groups: &[Vec<Vec<u8>>],
    scratch: &Path,
    warmup: usize,
    trials: usize,
) -> Result<PackfileBenchReport, BenchError> {
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials);
    let mut stats: Option<(u64, u64, u64)> = None;

    for run in 0..total_runs {
        let trial_dir = TempDirGuard::new(scratch, "pack-consolidate")?;
        let store = FsStore::new(trial_dir.path(), HASH);
        let mut all_ids = Vec::new();
        for group in groups {
            let batch = store.batch();
            let mut group_ids = Vec::with_capacity(group.len());
            for encoded in group {
                group_ids.push(batch.put(encoded)?);
            }
            batch.finish()?;
            store.pack_objects(&group_ids)?;
            store.remove_loose_objects(&group_ids)?;
            all_ids.extend(group_ids);
        }

        let start = Instant::now();
        let consolidated = store.consolidate_packs(Vec::new(), &all_ids)?;
        let ns = elapsed_ns(start);

        if consolidated.packs_removed == 0 {
            return Err(BenchError::Verification(
                "consolidate_packs did not supersede existing packs".to_string(),
            ));
        }
        if stats.is_none() {
            stats = Some((
                consolidated.pack.object_count,
                consolidated.pack.uncompressed_bytes,
                consolidated.pack.pack_bytes,
            ));
        }
        if run >= warmup {
            samples.push(ns);
        }
    }

    let (object_count, uncompressed_bytes, pack_bytes) =
        stats.ok_or(BenchError::Thread("consolidate_packs produced no summary"))?;
    let latency_ns = summarize(&samples)?;
    Ok(PackfileBenchReport {
        label: "consolidate-packs",
        object_count,
        uncompressed_bytes,
        pack_bytes,
        compression_ratio: ratio(pack_bytes, uncompressed_bytes),
        latency_ns,
        throughput_mib_s: throughput_mib_s(uncompressed_bytes, latency_ns.median),
    })
}

/// Runs the packfile suite with standard parameters.
pub(crate) fn run_packfile_suite(
    seed: u64,
    scratch: &Path,
) -> Result<Vec<PackfileBenchReport>, BenchError> {
    run_packfile_suite_with_config(&PackfileSuiteConfig::standard(seed), scratch)
}

/// Runs the packfile suite with an explicit configuration.
pub(crate) fn run_packfile_suite_with_config(
    config: &PackfileSuiteConfig,
    scratch: &Path,
) -> Result<Vec<PackfileBenchReport>, BenchError> {
    let trials = config.trials.max(1);
    let warmup = config.warmup_trials;
    let groups = generate_pack_groups(config)?;

    Ok(vec![
        measure_pack_objects(&groups, scratch, warmup, trials)?,
        measure_consolidate_packs(&groups, scratch, warmup, trials)?,
    ])
}

#[cfg(test)]
mod tests;
