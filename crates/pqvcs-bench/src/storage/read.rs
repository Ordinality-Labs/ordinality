//! Object-store read benchmark suite (`read:*`).
//!
//! Measures loose `FsStore::get`, packed base `FsStore::get`, packed delta
//! `FsStore::get`, parallel `ObjectStore::get_batch`, and chunked `read_file`
//! over deterministic seeded fixtures.

use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use crate::prng::BenchRng;
use crate::runner::BenchError;
use crate::scratch::{elapsed_ns, throughput_mib_s, TempDirGuard};
use crate::stats::Summary;
use crate::workload::random_bytes;

const READ_STREAM: u64 = 0x5245_4144;
const HASH: HashAlgorithm = HashAlgorithm::Sha384;
const DEFAULT_WARMUP_TRIALS: usize = 1;
const DEFAULT_TRIALS: usize = 5;

const LOOSE_COUNT: usize = 64;
const LOOSE_BLOB_LEN: usize = 4 << 10;
const PACKED_BASE_COUNT: usize = 16;
const PACKED_BASE_LEN: usize = 8 << 10;
const PACKED_DELTA_VARIANTS: usize = 16;
const PACKED_DELTA_LEN: usize = 16 << 10;
const DELTA_PATCH_LEN: usize = 32;
const CHUNKED_FILE_LEN: usize = 4 << 20;
const SMALL_CHUNKED_FILE_LEN: usize = 2 << 20;

/// Configuration for the object-store read suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadSuiteConfig {
    pub(crate) seed: u64,
    pub(crate) warmup_trials: usize,
    pub(crate) trials: usize,
    pub(crate) loose_count: usize,
    pub(crate) packed_base_count: usize,
    pub(crate) packed_delta_variants: usize,
    pub(crate) chunked_file_len: usize,
}

impl ReadSuiteConfig {
    pub(crate) fn standard(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: DEFAULT_WARMUP_TRIALS,
            trials: DEFAULT_TRIALS,
            loose_count: LOOSE_COUNT,
            packed_base_count: PACKED_BASE_COUNT,
            packed_delta_variants: PACKED_DELTA_VARIANTS,
            chunked_file_len: CHUNKED_FILE_LEN,
        }
    }

    pub(crate) fn small(seed: u64) -> Self {
        Self {
            seed,
            warmup_trials: 0,
            trials: 1,
            loose_count: 8,
            packed_base_count: 4,
            packed_delta_variants: 4,
            chunked_file_len: SMALL_CHUNKED_FILE_LEN,
        }
    }
}

/// Measurements for one read benchmark scenario.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReadBenchReport {
    /// Scenario label suffix (e.g. `"loose-get"` -> CSV algorithm `"read:loose-get"`).
    pub(crate) label: &'static str,
    /// Number of operations (or objects) per trial.
    pub(crate) operations: usize,
    /// Total decoded/read payload bytes per operation or batch.
    pub(crate) payload_bytes: u64,
    /// Latency summary in nanoseconds.
    pub(crate) latency_ns: Summary,
    /// Effective throughput in MiB/s based on median latency.
    pub(crate) throughput_mib_s: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReadFixtures {
    loose_blobs: Vec<Vec<u8>>,
    packed_base_blobs: Vec<Vec<u8>>,
    packed_delta_blobs: Vec<Vec<u8>>,
    chunked_file: Vec<u8>,
}

fn generate_fixtures(config: &ReadSuiteConfig) -> Result<ReadFixtures, KernelError> {
    let mut rng = BenchRng::seed_from_u64(config.seed);
    rng.set_stream(READ_STREAM);

    let mut loose_blobs = Vec::with_capacity(config.loose_count);
    for _ in 0..config.loose_count {
        let blob = Blob {
            content: random_bytes(&mut rng, LOOSE_BLOB_LEN),
        };
        loose_blobs.push(blob.encode()?);
    }

    let mut packed_base_blobs = Vec::with_capacity(config.packed_base_count);
    for _ in 0..config.packed_base_count {
        let blob = Blob {
            content: random_bytes(&mut rng, PACKED_BASE_LEN),
        };
        packed_base_blobs.push(blob.encode()?);
    }

    // One shared base template plus near-identical variants so the v2 pack writer
    // encodes the variants as intra-pack OFS_DELTA entries.
    let template = random_bytes(&mut rng, PACKED_DELTA_LEN);
    let total_delta_group = config.packed_delta_variants.saturating_add(1);
    let mut packed_delta_blobs = Vec::with_capacity(total_delta_group);
    packed_delta_blobs.push(
        Blob {
            content: template.clone(),
        }
        .encode()?,
    );
    let stride = PACKED_DELTA_LEN
        .saturating_sub(DELTA_PATCH_LEN)
        .checked_div(config.packed_delta_variants.max(1))
        .unwrap_or(64)
        .max(1);
    for i in 0..config.packed_delta_variants {
        let mut variant = template.clone();
        let offset = i
            .saturating_mul(stride)
            .min(PACKED_DELTA_LEN.saturating_sub(DELTA_PATCH_LEN));
        let patch = random_bytes(&mut rng, DELTA_PATCH_LEN);
        if let Some(slice) = variant.get_mut(offset..offset.saturating_add(DELTA_PATCH_LEN)) {
            slice.copy_from_slice(&patch);
        }
        packed_delta_blobs.push(Blob { content: variant }.encode()?);
    }

    let chunked_file = random_bytes(&mut rng, config.chunked_file_len);
    Ok(ReadFixtures {
        loose_blobs,
        packed_base_blobs,
        packed_delta_blobs,
        chunked_file,
    })
}

fn summarize_samples(samples: &[u64]) -> Result<Summary, BenchError> {
    Summary::of(samples).ok_or(BenchError::Thread("read suite produced no samples"))
}

fn measure_single_gets(
    store: &FsStore,
    ids: &[ObjectId],
    label: &'static str,
    warmup: usize,
    trials: usize,
) -> Result<ReadBenchReport, BenchError> {
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials.saturating_mul(ids.len()));
    let mut bytes_per_call: u64 = 0;

    for run in 0..total_runs {
        for id in ids {
            let start = Instant::now();
            let bytes = store.get(id)?;
            let ns = elapsed_ns(start);
            let len = u64::try_from(black_box(bytes).len()).unwrap_or(u64::MAX);
            if bytes_per_call == 0 {
                bytes_per_call = len;
            }
            if run >= warmup {
                samples.push(ns);
            }
        }
    }

    let latency_ns = summarize_samples(&samples)?;
    Ok(ReadBenchReport {
        label,
        operations: ids.len(),
        payload_bytes: bytes_per_call,
        latency_ns,
        throughput_mib_s: throughput_mib_s(bytes_per_call, latency_ns.median),
    })
}

fn measure_get_batch(
    store: &FsStore,
    ids: &[ObjectId],
    warmup: usize,
    trials: usize,
) -> Result<ReadBenchReport, BenchError> {
    let id_refs: Vec<&ObjectId> = ids.iter().collect();
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials);
    let mut batch_bytes: u64 = 0;

    for run in 0..total_runs {
        let start = Instant::now();
        let fetched = store.get_batch(&id_refs)?;
        let ns = elapsed_ns(start);
        if batch_bytes == 0 {
            batch_bytes = fetched.iter().fold(0u64, |acc, b| {
                acc.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX))
            });
        }
        black_box(fetched);
        if run >= warmup {
            samples.push(ns);
        }
    }

    let latency_ns = summarize_samples(&samples)?;
    Ok(ReadBenchReport {
        label: "get-batch",
        operations: ids.len(),
        payload_bytes: batch_bytes,
        latency_ns,
        throughput_mib_s: throughput_mib_s(batch_bytes, latency_ns.median),
    })
}

fn measure_chunked_read_file(
    store: &FsStore,
    manifest_id: &ObjectId,
    expected: &[u8],
    warmup: usize,
    trials: usize,
) -> Result<ReadBenchReport, BenchError> {
    let total_runs = warmup.saturating_add(trials);
    let mut samples = Vec::with_capacity(trials);
    let mut verified = false;

    for run in 0..total_runs {
        let start = Instant::now();
        let data = read_file(store, manifest_id)?;
        let ns = elapsed_ns(start);
        if !verified {
            if data != expected {
                return Err(BenchError::Verification(
                    "chunked read_file returned unexpected bytes".to_string(),
                ));
            }
            verified = true;
        }
        black_box(data);
        if run >= warmup {
            samples.push(ns);
        }
    }

    let file_bytes = u64::try_from(expected.len()).unwrap_or(u64::MAX);
    let latency_ns = summarize_samples(&samples)?;
    Ok(ReadBenchReport {
        label: "chunked-file",
        operations: 1,
        payload_bytes: file_bytes,
        latency_ns,
        throughput_mib_s: throughput_mib_s(file_bytes, latency_ns.median),
    })
}

/// Runs the object-store read suite with an explicit configuration.
pub(crate) fn run_read_suite_with_config(
    config: &ReadSuiteConfig,
    scratch: &Path,
) -> Result<Vec<ReadBenchReport>, BenchError> {
    let trials = config.trials.max(1);
    let warmup = config.warmup_trials;
    let fixtures = generate_fixtures(config)?;

    let trial_dir = TempDirGuard::new(scratch, "read-fs")?;
    let store = FsStore::new(trial_dir.path(), HASH);

    // 1. Seed loose objects.
    let loose_ids = {
        let batch = store.batch();
        let mut ids = Vec::with_capacity(fixtures.loose_blobs.len());
        for encoded in &fixtures.loose_blobs {
            ids.push(batch.put(encoded)?);
        }
        batch.finish()?;
        ids
    };

    // 2. Seed packed base objects in their own packfile and remove loose copies.
    let packed_base_ids = {
        let batch = store.batch();
        let mut ids = Vec::with_capacity(fixtures.packed_base_blobs.len());
        for encoded in &fixtures.packed_base_blobs {
            ids.push(batch.put(encoded)?);
        }
        batch.finish()?;
        store.pack_objects(&ids)?;
        store.remove_loose_objects(&ids)?;
        ids
    };

    // 3. Seed packed delta group in a second packfile and remove loose copies.
    // `pack_objects` sorts IDs by digest; the first entry becomes the base and
    // subsequent near-identical entries are delta-encoded against it.
    let packed_delta_ids = {
        let batch = store.batch();
        let mut ids = Vec::with_capacity(fixtures.packed_delta_blobs.len());
        for encoded in &fixtures.packed_delta_blobs {
            ids.push(batch.put(encoded)?);
        }
        batch.finish()?;
        store.pack_objects(&ids)?;
        store.remove_loose_objects(&ids)?;
        ids.sort_by(|a, b| a.digest().cmp(b.digest()));
        if ids.len() > 1 {
            ids.split_off(1)
        } else {
            ids
        }
    };

    // 4. Seed a chunked file manifest + chunks.
    let manifest_id = {
        let batch = store.batch();
        let id = store_file(
            &batch,
            HASH,
            &fixtures.chunked_file,
            &ChunkerParams::default(),
        )?;
        batch.finish()?;
        id
    };

    let reports = vec![
        measure_single_gets(&store, &loose_ids, "loose-get", warmup, trials)?,
        measure_single_gets(&store, &packed_base_ids, "packed-base-get", warmup, trials)?,
        measure_single_gets(
            &store,
            &packed_delta_ids,
            "packed-delta-get",
            warmup,
            trials,
        )?,
        measure_get_batch(&store, &loose_ids, warmup, trials)?,
        measure_chunked_read_file(&store, &manifest_id, &fixtures.chunked_file, warmup, trials)?,
    ];
    Ok(reports)
}

#[cfg(test)]
mod tests;
