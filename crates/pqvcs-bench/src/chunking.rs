//! The large-file chunking report (Requirement 15.9).
//!
//! A seeded file and an edited copy (seeded inserts, deletes and overwrites)
//! are stored through the kernel's [`store_file`], [`store_file_reader`] on
//! [`MemoryStore`], and [`store_file_reader`] plus `FsStoreBatch::finish()` on
//! [`FsStore`] (when a scratch directory is configured), once per chunker
//! parameter set across warmup and timed trials. The report gives each
//! version's chunk count, deduplication ratio, and median latency/throughput.
use std::collections::HashSet;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use pqvcs_kernel::chunk::{store_file, store_file_reader, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{FsStore, MemoryStore, ObjectStore};

use crate::prng::BenchRng;
use crate::runner::BenchError;
use crate::stats::Summary;
use crate::workload::{below, random_bytes};

/// The report's file size: 64 MiB.
pub const DEFAULT_FILE_LEN: usize = 64 << 20;

/// The number of edits applied to the original file by default.
pub const DEFAULT_EDITS: usize = 16;

/// Default number of untimed warmup trials before timed measurements.
pub(crate) const DEFAULT_WARMUP_TRIALS: usize = 1;

/// Default number of timed trials used to compute median durations.
pub(crate) const DEFAULT_TRIALS: usize = 3;

/// The largest single edit, in bytes.
const MAX_EDIT_LEN: u64 = 4096;

/// Unique suffix counter for per-trial temporary `FsStore` directories.
static TRIAL_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A chunker parameter set and its report label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedParams {
    /// A label such as `default 64K/256K/1M`.
    pub label: String,
    /// The parameters.
    pub params: ChunkerParams,
}

/// The default parameters and two alternatives: 16/64/256 KiB and
/// 256 KiB/1 MiB/4 MiB. The alternatives use normalization level 1, like the default.
pub fn default_param_sets() -> Vec<NamedParams> {
    let set = |label: &str, min: u32, avg: u32, max: u32| NamedParams {
        label: label.to_owned(),
        params: ChunkerParams {
            min,
            avg,
            max,
            normalization: 1,
        },
    };
    vec![
        NamedParams {
            label: "default 64K/256K/1M".to_owned(),
            params: ChunkerParams::default(),
        },
        set("16K/64K/256K", 16 << 10, 64 << 10, 256 << 10),
        set("256K/1M/4M", 256 << 10, 1 << 20, 4 << 20),
    ]
}

/// Everything the report depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkingConfig {
    /// The `--seed` value.
    pub seed: u64,
    /// The original file's length in bytes.
    pub file_len: usize,
    /// How many seeded edits make the edited version. Zero gives an identical copy.
    pub edits: usize,
    /// The hash algorithm of the object store.
    pub alg: HashAlgorithm,
    /// The parameter sets to report on.
    pub param_sets: Vec<NamedParams>,
    /// Number of untimed warmup trials before timed measurements.
    pub warmup_trials: usize,
    /// Number of timed trials used to compute median durations (clamped to at least 1).
    pub trials: usize,
    /// Optional scratch directory for `FsStoreBatch` trials.
    ///
    /// When `None`, `FsStoreBatch` trials are skipped and `VersionReport::fs_batch` is `None`.
    pub scratch_dir: Option<PathBuf>,
}

impl ChunkingConfig {
    /// The Requirement 15.9 report: 64 MiB, 16 edits, SHA-384 and
    /// [`default_param_sets`].
    pub fn standard(seed: u64) -> Self {
        Self {
            seed,
            file_len: DEFAULT_FILE_LEN,
            edits: DEFAULT_EDITS,
            alg: HashAlgorithm::default(),
            param_sets: default_param_sets(),
            warmup_trials: DEFAULT_WARMUP_TRIALS,
            trials: DEFAULT_TRIALS,
            scratch_dir: None,
        }
    }
}

/// Median timings for streaming a file through `store_file_reader` into an
/// `FsStoreBatch` and committing it with `FsStoreBatch::finish`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FsBatchTiming {
    /// Median wall-clock time of `store_file_reader` into `FsStoreBatch`, in nanoseconds.
    pub(crate) ingest_ns: u64,
    /// Median wall-clock time of `FsStoreBatch::finish`, in nanoseconds.
    pub(crate) finish_ns: u64,
    /// Median end-to-end wall-clock time (`ingest_ns + finish_ns`), in nanoseconds.
    pub(crate) total_ns: u64,
    /// Effective end-to-end throughput in MiB/s (`0.0` when `total_ns == 0`).
    pub(crate) throughput_mib_s: f64,
}

/// What chunking one version of the file produced.
#[derive(Debug, Clone, PartialEq)]
pub struct VersionReport {
    /// The file's length in bytes.
    pub file_len: u64,
    /// The number of chunks in the manifest.
    pub chunk_count: usize,
    /// The sum of the manifest's chunk lengths. Equals `file_len`.
    pub chunk_bytes: u64,
    /// Median elapsed wall-clock time of `store_file` on `MemoryStore`, in nanoseconds.
    pub store_ns: u64,
    /// Effective `store_file` throughput in MiB/s (`0.0` when `store_ns == 0`).
    pub throughput_mib_s: f64,
    /// Median elapsed wall-clock time of `store_file_reader` on `MemoryStore`, in nanoseconds.
    pub reader_store_ns: u64,
    /// Effective `store_file_reader` throughput on `MemoryStore` in MiB/s
    /// (`0.0` when `reader_store_ns == 0`).
    pub reader_throughput_mib_s: f64,
    /// Median `FsStoreBatch` ingestion and commit timings, when a scratch directory is configured.
    pub(crate) fs_batch: Option<FsBatchTiming>,
}

/// The report for one parameter set.
#[derive(Debug, Clone, PartialEq)]
pub struct ChunkingReport {
    /// The parameter set's label.
    pub label: String,
    /// The parameters.
    pub params: ChunkerParams,
    /// The original file.
    pub original: VersionReport,
    /// The edited file.
    pub edited: VersionReport,
    /// Chunks of the edited version whose Object_ID is also a chunk of the original.
    pub shared_chunks: usize,
    /// The total length of those chunks.
    pub shared_bytes: u64,
    /// `shared_chunks` over the edited version's chunk count (1.0 when there are none).
    pub shared_chunk_ratio: f64,
    /// `shared_bytes` over the edited version's length (1.0 when it is empty).
    pub shared_byte_ratio: f64,
}

/// Runs the Requirement 15.9 report at `file_mib` MiB: [`ChunkingConfig::standard`]
/// with a different file length and optional scratch directory for `FsStoreBatch` trials.
pub fn run_chunking(
    seed: u64,
    file_mib: usize,
    scratch_dir: Option<&Path>,
) -> Result<Vec<ChunkingReport>, BenchError> {
    let file_len = file_mib
        .checked_mul(1 << 20)
        .filter(|&n| n > 0)
        .ok_or(BenchError::Config(
            "chunking file size must be at least 1 MiB",
        ))?;
    let config = ChunkingConfig {
        file_len,
        scratch_dir: scratch_dir.map(Path::to_path_buf),
        ..ChunkingConfig::standard(seed)
    };
    Ok(chunking_report(&config)?)
}

/// The seeded original file, and the version with `edits` edits applied.
///
/// Edits cycle through insert, delete and overwrite. Each picks a random
/// offset in the current file and a length of 1 to 4096 bytes; an overwrite
/// replaces the bytes in place with random ones.
pub fn generate_files(config: &ChunkingConfig) -> (Vec<u8>, Vec<u8>) {
    let mut rng = BenchRng::seed_from_u64(config.seed);
    let original = random_bytes(&mut rng, config.file_len);
    let mut edited = original.clone();
    for n in 0..config.edits {
        let len = usize::try_from(below(&mut rng, MAX_EDIT_LEN).saturating_add(1)).unwrap_or(1);
        let file_len = u64::try_from(edited.len()).unwrap_or(u64::MAX);
        let at = usize::try_from(below(&mut rng, file_len)).unwrap_or(0);
        let end = at.saturating_add(len).min(edited.len());
        match n.checked_rem(3).unwrap_or(0) {
            0 => {
                let insert = random_bytes(&mut rng, len);
                edited.splice(at..at, insert);
            }
            1 => {
                let threshold = usize::try_from(CHUNK_THRESHOLD).unwrap_or(usize::MAX);
                let delete_end = if config.file_len >= threshold {
                    let max_delete = edited.len().saturating_sub(threshold);
                    at.saturating_add(len.min(max_delete)).min(edited.len())
                } else {
                    end
                };
                edited.drain(at..delete_end);
            }
            _ => {
                let replacement = random_bytes(&mut rng, end.saturating_sub(at));
                edited.splice(at..end, replacement);
            }
        }
    }
    (original, edited)
}

/// Removes a per-trial temporary `FsStore` directory when dropped, even on error.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(parent: &Path) -> Result<Self, KernelError> {
        let seq = TRIAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("chunking-fs-{}-{seq}", std::process::id()));
        let guard = Self { path };
        fs::create_dir_all(&guard.path)?;
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn median_ns(samples: &[u64]) -> u64 {
    Summary::of(samples).map_or(0, |s| s.median)
}

fn decode_manifest(store: &impl ObjectStore, id: &ObjectId) -> Result<FileManifest, KernelError> {
    FileManifest::decode(&store.get(id)?).map_err(|_| {
        KernelError::InvalidParams("file is under the chunking threshold, so it has no chunks")
    })
}

/// Times `store_file` on fresh `MemoryStore` instances across warmup and timed trials.
fn measure_memory_store_file(
    alg: HashAlgorithm,
    original: &[u8],
    edited: &[u8],
    params: &ChunkerParams,
    warmup: usize,
    trials: usize,
) -> Result<(FileManifest, u64, FileManifest, u64), KernelError> {
    let total_runs = warmup.saturating_add(trials);
    let mut orig_samples = Vec::with_capacity(trials);
    let mut edit_samples = Vec::with_capacity(trials);
    let mut manifests: Option<(FileManifest, FileManifest)> = None;

    for run in 0..total_runs {
        let store = MemoryStore::new(alg);
        let t0 = Instant::now();
        let orig_id = store_file(&store, alg, original, params)?;
        let orig_ns = elapsed_ns(t0);

        let t1 = Instant::now();
        let edit_id = store_file(&store, alg, edited, params)?;
        let edit_ns = elapsed_ns(t1);

        if manifests.is_none() {
            let orig_manifest = decode_manifest(&store, &orig_id)?;
            let edit_manifest = decode_manifest(&store, &edit_id)?;
            manifests = Some((orig_manifest, edit_manifest));
        }

        if run >= warmup {
            orig_samples.push(orig_ns);
            edit_samples.push(edit_ns);
        }
    }

    let (orig_manifest, edit_manifest) = manifests.ok_or(KernelError::InvalidParams(
        "chunking benchmark produced no manifests",
    ))?;
    Ok((
        orig_manifest,
        median_ns(&orig_samples),
        edit_manifest,
        median_ns(&edit_samples),
    ))
}

/// Times `store_file_reader` on fresh `MemoryStore` instances across warmup and timed trials.
#[allow(clippy::too_many_arguments)]
fn measure_memory_store_file_reader(
    alg: HashAlgorithm,
    original: &[u8],
    edited: &[u8],
    params: &ChunkerParams,
    warmup: usize,
    trials: usize,
    expected_orig: &FileManifest,
    expected_edit: &FileManifest,
) -> Result<(u64, u64), KernelError> {
    let total_runs = warmup.saturating_add(trials);
    let mut orig_samples = Vec::with_capacity(trials);
    let mut edit_samples = Vec::with_capacity(trials);
    let mut verified = false;

    for run in 0..total_runs {
        let store = MemoryStore::new(alg);
        let t0 = Instant::now();
        let (orig_id, _) = store_file_reader(&store, alg, Cursor::new(original), params)?;
        let orig_ns = elapsed_ns(t0);

        let t1 = Instant::now();
        let (edit_id, _) = store_file_reader(&store, alg, Cursor::new(edited), params)?;
        let edit_ns = elapsed_ns(t1);

        if !verified {
            let orig_manifest = decode_manifest(&store, &orig_id)?;
            let edit_manifest = decode_manifest(&store, &edit_id)?;
            if orig_manifest != *expected_orig || edit_manifest != *expected_edit {
                return Err(KernelError::InvalidParams(
                    "store_file_reader manifest diverged from store_file",
                ));
            }
            verified = true;
        }

        if run >= warmup {
            orig_samples.push(orig_ns);
            edit_samples.push(edit_ns);
        }
    }

    Ok((median_ns(&orig_samples), median_ns(&edit_samples)))
}

/// Times `store_file_reader` into `FsStoreBatch` and `FsStoreBatch::finish` on fresh
/// per-trial `FsStore` directories under `scratch_dir`.
#[allow(clippy::too_many_arguments)]
fn measure_fs_batch(
    scratch_dir: &Path,
    alg: HashAlgorithm,
    original: &[u8],
    edited: &[u8],
    params: &ChunkerParams,
    warmup: usize,
    trials: usize,
    expected_orig: &FileManifest,
    expected_edit: &FileManifest,
) -> Result<(FsBatchTiming, FsBatchTiming), KernelError> {
    let total_runs = warmup.saturating_add(trials);
    let mut orig_ingest = Vec::with_capacity(trials);
    let mut orig_finish = Vec::with_capacity(trials);
    let mut orig_total = Vec::with_capacity(trials);
    let mut edit_ingest = Vec::with_capacity(trials);
    let mut edit_finish = Vec::with_capacity(trials);
    let mut edit_total = Vec::with_capacity(trials);
    let mut verified = false;

    for run in 0..total_runs {
        let trial_dir = TempDirGuard::new(scratch_dir)?;
        let store = FsStore::new(trial_dir.path(), alg);

        let orig_batch = store.batch();
        let t0 = Instant::now();
        let (orig_id, _) = store_file_reader(&orig_batch, alg, Cursor::new(original), params)?;
        let o_ingest_ns = elapsed_ns(t0);
        let t1 = Instant::now();
        orig_batch.finish()?;
        let o_finish_ns = elapsed_ns(t1);

        let edit_batch = store.batch();
        let t2 = Instant::now();
        let (edit_id, _) = store_file_reader(&edit_batch, alg, Cursor::new(edited), params)?;
        let e_ingest_ns = elapsed_ns(t2);
        let t3 = Instant::now();
        edit_batch.finish()?;
        let e_finish_ns = elapsed_ns(t3);

        if !verified {
            let orig_manifest = decode_manifest(&store, &orig_id)?;
            let edit_manifest = decode_manifest(&store, &edit_id)?;
            if orig_manifest != *expected_orig || edit_manifest != *expected_edit {
                return Err(KernelError::InvalidParams(
                    "FsStoreBatch manifest diverged from store_file",
                ));
            }
            verified = true;
        }

        if run >= warmup {
            orig_ingest.push(o_ingest_ns);
            orig_finish.push(o_finish_ns);
            orig_total.push(o_ingest_ns.saturating_add(o_finish_ns));
            edit_ingest.push(e_ingest_ns);
            edit_finish.push(e_finish_ns);
            edit_total.push(e_ingest_ns.saturating_add(e_finish_ns));
        }
    }

    let orig_total_med = median_ns(&orig_total);
    let edit_total_med = median_ns(&edit_total);
    Ok((
        FsBatchTiming {
            ingest_ns: median_ns(&orig_ingest),
            finish_ns: median_ns(&orig_finish),
            total_ns: orig_total_med,
            throughput_mib_s: throughput_mib_s(expected_orig.total_length, orig_total_med),
        },
        FsBatchTiming {
            ingest_ns: median_ns(&edit_ingest),
            finish_ns: median_ns(&edit_finish),
            total_ns: edit_total_med,
            throughput_mib_s: throughput_mib_s(expected_edit.total_length, edit_total_med),
        },
    ))
}

fn throughput_mib_s(bytes: u64, elapsed_ns: u64) -> f64 {
    if elapsed_ns == 0 {
        0.0
    } else {
        let mib = bytes as f64 / (1u64 << 20) as f64;
        let secs = elapsed_ns as f64 / 1_000_000_000.0;
        mib / secs
    }
}

fn version_report(
    manifest: &FileManifest,
    store_ns: u64,
    reader_store_ns: u64,
    fs_batch: Option<FsBatchTiming>,
) -> VersionReport {
    VersionReport {
        file_len: manifest.total_length,
        chunk_count: manifest.chunks.len(),
        chunk_bytes: manifest
            .chunks
            .iter()
            .fold(0u64, |sum, (_, len)| sum.saturating_add(*len)),
        store_ns,
        throughput_mib_s: throughput_mib_s(manifest.total_length, store_ns),
        reader_store_ns,
        reader_throughput_mib_s: throughput_mib_s(manifest.total_length, reader_store_ns),
        fs_batch,
    }
}

fn ratio(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        1.0
    } else {
        part as f64 / whole as f64
    }
}

/// Runs the report: one entry per parameter set in `config`.
///
/// Each trial runs both versions into one fresh store (`MemoryStore` for
/// `store_file` and `store_file_reader`, plus `FsStore` / `FsStoreBatch` when
/// `config.scratch_dir` is `Some`).
pub fn chunking_report(config: &ChunkingConfig) -> Result<Vec<ChunkingReport>, KernelError> {
    let trials = config.trials.max(1);
    let warmup = config.warmup_trials;
    let (original, edited) = generate_files(config);
    let mut reports = Vec::new();
    for named in &config.param_sets {
        let (a, a_ns, b, b_ns) = measure_memory_store_file(
            config.alg,
            &original,
            &edited,
            &named.params,
            warmup,
            trials,
        )?;
        let (a_reader_ns, b_reader_ns) = measure_memory_store_file_reader(
            config.alg,
            &original,
            &edited,
            &named.params,
            warmup,
            trials,
            &a,
            &b,
        )?;
        let (a_fs, b_fs) = match config.scratch_dir.as_deref() {
            Some(scratch) => {
                let (orig_fs, edit_fs) = measure_fs_batch(
                    scratch,
                    config.alg,
                    &original,
                    &edited,
                    &named.params,
                    warmup,
                    trials,
                    &a,
                    &b,
                )?;
                (Some(orig_fs), Some(edit_fs))
            }
            None => (None, None),
        };

        let original_ids: HashSet<&ObjectId> = a.chunks.iter().map(|(id, _)| id).collect();
        let (shared_chunks, shared_bytes) = b
            .chunks
            .iter()
            .filter(|(id, _)| original_ids.contains(id))
            .fold((0usize, 0u64), |(n, bytes), (_, len)| {
                (n.saturating_add(1), bytes.saturating_add(*len))
            });
        let edited_report = version_report(&b, b_ns, b_reader_ns, b_fs);
        reports.push(ChunkingReport {
            label: named.label.clone(),
            params: named.params,
            original: version_report(&a, a_ns, a_reader_ns, a_fs),
            shared_chunk_ratio: ratio(
                u64::try_from(shared_chunks).unwrap_or(u64::MAX),
                u64::try_from(edited_report.chunk_count).unwrap_or(u64::MAX),
            ),
            shared_byte_ratio: ratio(shared_bytes, edited_report.file_len),
            edited: edited_report,
            shared_chunks,
            shared_bytes,
        });
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: usize = 8 << 20;

    fn small(edits: usize) -> ChunkingConfig {
        ChunkingConfig {
            file_len: SMALL,
            edits,
            warmup_trials: 0,
            trials: 1,
            ..ChunkingConfig::standard(5)
        }
    }

    #[test]
    fn chunk_lengths_sum_to_the_file_length() {
        let (original, edited) = generate_files(&small(8));
        let reports = chunking_report(&small(8)).unwrap();
        assert_eq!(reports.len(), 3);
        for r in &reports {
            assert_eq!(r.original.file_len, original.len() as u64);
            assert_eq!(r.edited.file_len, edited.len() as u64);
            assert_eq!(r.original.chunk_bytes, r.original.file_len, "{}", r.label);
            assert_eq!(r.edited.chunk_bytes, r.edited.file_len, "{}", r.label);
            assert!(r.original.chunk_count > 1, "{}", r.label);
            assert!(r.shared_chunks <= r.edited.chunk_count);
            assert!(r.shared_bytes <= r.edited.file_len);
            assert!(r.original.reader_store_ns > 0, "{}", r.label);
            assert!(r.edited.reader_store_ns > 0, "{}", r.label);
            assert!(r.original.fs_batch.is_none(), "{}", r.label);
            assert!(r.edited.fs_batch.is_none(), "{}", r.label);
        }
    }

    #[test]
    fn edits_change_the_file_and_leave_most_chunks_shared() {
        let (original, edited) = generate_files(&small(8));
        assert_ne!(original, edited);
        for r in chunking_report(&small(8)).unwrap() {
            assert!(r.shared_chunks > 0, "{}", r.label);
            assert!(r.shared_chunks < r.edited.chunk_count, "{}", r.label);
            assert!(r.shared_byte_ratio > 0.0 && r.shared_byte_ratio < 1.0);
        }
    }

    #[derive(Debug, PartialEq)]
    struct VersionStructure {
        file_len: u64,
        chunk_count: usize,
        chunk_bytes: u64,
    }

    #[derive(Debug, PartialEq)]
    struct ReportStructure<'a> {
        label: &'a str,
        params: ChunkerParams,
        original: VersionStructure,
        edited: VersionStructure,
        shared_chunks: usize,
        shared_bytes: u64,
        shared_chunk_ratio: f64,
        shared_byte_ratio: f64,
    }

    fn version_structure(v: &VersionReport) -> VersionStructure {
        VersionStructure {
            file_len: v.file_len,
            chunk_count: v.chunk_count,
            chunk_bytes: v.chunk_bytes,
        }
    }

    fn report_structure(r: &ChunkingReport) -> ReportStructure<'_> {
        ReportStructure {
            label: r.label.as_str(),
            params: r.params,
            original: version_structure(&r.original),
            edited: version_structure(&r.edited),
            shared_chunks: r.shared_chunks,
            shared_bytes: r.shared_bytes,
            shared_chunk_ratio: r.shared_chunk_ratio,
            shared_byte_ratio: r.shared_byte_ratio,
        }
    }

    #[test]
    fn identical_files_dedupe_completely() {
        for r in chunking_report(&small(0)).unwrap() {
            assert_eq!(
                version_structure(&r.original),
                version_structure(&r.edited),
                "{}",
                r.label
            );
            assert!(r.original.throughput_mib_s.is_finite() && r.original.throughput_mib_s >= 0.0);
            assert!(r.edited.throughput_mib_s.is_finite() && r.edited.throughput_mib_s >= 0.0);
            assert!(
                r.original.reader_throughput_mib_s.is_finite()
                    && r.original.reader_throughput_mib_s >= 0.0
            );
            assert!(
                r.edited.reader_throughput_mib_s.is_finite()
                    && r.edited.reader_throughput_mib_s >= 0.0
            );
            assert_eq!(r.shared_chunks, r.edited.chunk_count, "{}", r.label);
            assert_eq!(r.shared_bytes, r.edited.file_len, "{}", r.label);
            assert_eq!(r.shared_chunk_ratio, 1.0);
            assert_eq!(r.shared_byte_ratio, 1.0);
        }
    }

    #[test]
    fn the_report_is_deterministic() {
        let first = chunking_report(&small(4)).unwrap();
        let second = chunking_report(&small(4)).unwrap();
        assert_eq!(first.len(), second.len());
        for (a, b) in first.iter().zip(second.iter()) {
            assert_eq!(report_structure(a), report_structure(b));
            assert!(a.original.store_ns > 0 && a.edited.store_ns > 0);
            assert!(a.original.throughput_mib_s.is_finite() && a.original.throughput_mib_s > 0.0);
            assert!(a.edited.throughput_mib_s.is_finite() && a.edited.throughput_mib_s > 0.0);
            assert!(a.original.reader_store_ns > 0 && a.edited.reader_store_ns > 0);
            assert!(
                a.original.reader_throughput_mib_s.is_finite()
                    && a.original.reader_throughput_mib_s > 0.0
            );
            assert!(
                a.edited.reader_throughput_mib_s.is_finite()
                    && a.edited.reader_throughput_mib_s > 0.0
            );
        }
    }

    #[test]
    fn throughput_guards_against_zero_elapsed_time() {
        assert_eq!(throughput_mib_s(1 << 20, 0), 0.0);
        assert_eq!(throughput_mib_s(0, 0), 0.0);
        assert_eq!(throughput_mib_s(64 << 20, 1_000_000_000), 64.0);
    }

    #[test]
    fn zero_trials_is_clamped_to_one() {
        let config = ChunkingConfig {
            file_len: 2 << 20,
            edits: 2,
            warmup_trials: 0,
            trials: 0,
            param_sets: vec![default_param_sets().remove(0)],
            ..ChunkingConfig::standard(7)
        };
        let reports = chunking_report(&config).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].original.store_ns > 0);
        assert!(reports[0].original.reader_store_ns > 0);
    }

    #[test]
    fn fs_batch_matches_manifests_dedup_and_cleans_up_scratch() {
        let scratch = std::env::temp_dir().join(format!(
            "pqvcs-bench-chunking-fs-{}-{}",
            std::process::id(),
            TRIAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&scratch).unwrap();

        let base_config = ChunkingConfig {
            file_len: 2 << 20,
            edits: 4,
            warmup_trials: 1,
            trials: 3,
            param_sets: vec![default_param_sets().remove(0)],
            scratch_dir: None,
            ..ChunkingConfig::standard(9)
        };
        let mem_only = chunking_report(&base_config).unwrap();

        let fs_config = ChunkingConfig {
            scratch_dir: Some(scratch.clone()),
            ..base_config
        };
        let with_fs = chunking_report(&fs_config).unwrap();

        assert_eq!(with_fs.len(), mem_only.len());
        for (a, b) in mem_only.iter().zip(with_fs.iter()) {
            assert_eq!(report_structure(a), report_structure(b));
            let orig_fs = b.original.fs_batch.expect("original fs_batch timing");
            let edit_fs = b.edited.fs_batch.expect("edited fs_batch timing");
            assert!(orig_fs.ingest_ns > 0);
            assert!(orig_fs.finish_ns > 0);
            assert!(orig_fs.total_ns > 0);
            assert!(orig_fs.throughput_mib_s.is_finite() && orig_fs.throughput_mib_s > 0.0);
            assert!(edit_fs.ingest_ns > 0);
            assert!(edit_fs.finish_ns > 0);
            assert!(edit_fs.total_ns > 0);
            assert!(edit_fs.throughput_mib_s.is_finite() && edit_fs.throughput_mib_s > 0.0);
        }

        // Every per-trial directory under scratch must have been removed.
        let remaining: Vec<_> = fs::read_dir(&scratch).unwrap().collect();
        assert!(remaining.is_empty(), "leftover trial dirs: {remaining:?}");
        fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn temp_dir_guard_cleans_up_on_error() {
        let scratch = std::env::temp_dir().join(format!(
            "pqvcs-bench-chunking-err-{}-{}",
            std::process::id(),
            TRIAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&scratch).unwrap();

        let err_run = (|| -> Result<(), KernelError> {
            let guard = TempDirGuard::new(&scratch)?;
            assert!(guard.path().is_dir());
            Err(KernelError::InvalidParams("simulated trial failure"))
        })();
        assert!(err_run.is_err());

        let remaining: Vec<_> = fs::read_dir(&scratch).unwrap().collect();
        assert!(remaining.is_empty(), "leftover trial dirs: {remaining:?}");
        fs::remove_dir_all(&scratch).unwrap();
    }

    #[test]
    fn store_file_reader_matches_store_file_on_chunking_workload() {
        let config = small(4);
        let (original, _) = generate_files(&config);
        for named in &config.param_sets {
            let s1 = MemoryStore::new(config.alg);
            let s2 = MemoryStore::new(config.alg);
            let expected_id = store_file(&s1, config.alg, &original, &named.params).unwrap();
            let (reader_id, reader_len) = pqvcs_kernel::chunk::store_file_reader(
                &s2,
                config.alg,
                std::io::Cursor::new(original.as_slice()),
                &named.params,
            )
            .unwrap();
            assert_eq!(reader_id, expected_id, "{}", named.label);
            assert_eq!(reader_len, original.len() as u64, "{}", named.label);
            assert_eq!(
                s2.get(&reader_id).unwrap(),
                s1.get(&expected_id).unwrap(),
                "{}",
                named.label
            );
        }
    }

    #[test]
    #[ignore = "64 MiB throughput comparison; run with --release -- --ignored --nocapture"]
    fn bench_64mib_store_file_reader_vs_store_file() {
        let config = ChunkingConfig::standard(5);
        let (original, _) = generate_files(&config);
        for named in &config.param_sets {
            let t0 = std::time::Instant::now();
            let s_slice = MemoryStore::new(config.alg);
            let id_slice = store_file(&s_slice, config.alg, &original, &named.params).unwrap();
            let dt_slice = t0.elapsed();

            let t1 = std::time::Instant::now();
            let s_reader = MemoryStore::new(config.alg);
            let (id_reader, len_reader) = pqvcs_kernel::chunk::store_file_reader(
                &s_reader,
                config.alg,
                std::io::Cursor::new(original.as_slice()),
                &named.params,
            )
            .unwrap();
            let dt_reader = t1.elapsed();

            assert_eq!(id_reader, id_slice, "{}", named.label);
            assert_eq!(len_reader, original.len() as u64, "{}", named.label);
            eprintln!(
                "[64 MiB {}] store_file={:.2}ms  store_file_reader={:.2}ms",
                named.label,
                dt_slice.as_secs_f64() * 1000.0,
                dt_reader.as_secs_f64() * 1000.0
            );
        }
    }
}
