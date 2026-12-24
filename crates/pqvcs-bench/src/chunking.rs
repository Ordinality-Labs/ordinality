//! The large-file chunking report (Requirement 15.9).
//!
//! A seeded file and an edited copy (seeded inserts, deletes and overwrites)
//! are stored through the kernel's [`store_file`] into a [`MemoryStore`], once
//! per chunker parameter set. The report gives each version's chunk count and
//! how much of the edited version the original already holds. Formatting the
//! results is task 14.4.
use std::collections::HashSet;
use std::time::Instant;

use pqvcs_kernel::chunk::{store_file, ChunkerParams, CHUNK_THRESHOLD};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::prng::BenchRng;
use crate::runner::BenchError;
use crate::workload::{below, random_bytes};

/// The report's file size: 64 MiB.
pub const DEFAULT_FILE_LEN: usize = 64 << 20;

/// The number of edits applied to the original file by default.
pub const DEFAULT_EDITS: usize = 16;

/// The largest single edit, in bytes.
const MAX_EDIT_LEN: u64 = 4096;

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
        }
    }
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
    /// Elapsed wall-clock time of `store_file`, in nanoseconds.
    pub store_ns: u64,
    /// Effective `store_file` throughput in MiB/s (`0.0` when `store_ns == 0`).
    pub throughput_mib_s: f64,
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
/// with a different file length.
pub fn run_chunking(seed: u64, file_mib: usize) -> Result<Vec<ChunkingReport>, BenchError> {
    let file_len = file_mib
        .checked_mul(1 << 20)
        .filter(|&n| n > 0)
        .ok_or(BenchError::Config(
            "chunking file size must be at least 1 MiB",
        ))?;
    let config = ChunkingConfig {
        file_len,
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

/// Stores `data` and returns its manifest along with the elapsed `store_file`
/// duration in nanoseconds. Errors if the file is under the chunking threshold,
/// since a blob has no chunks to report.
fn store_and_read_manifest(
    store: &MemoryStore,
    alg: HashAlgorithm,
    data: &[u8],
    params: &ChunkerParams,
) -> Result<(FileManifest, u64), KernelError> {
    let start = Instant::now();
    let id = store_file(store, alg, data, params)?;
    let store_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let manifest = FileManifest::decode(&store.get(&id)?).map_err(|_| {
        KernelError::InvalidParams("file is under the chunking threshold, so it has no chunks")
    })?;
    Ok((manifest, store_ns))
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

fn version_report(manifest: &FileManifest, store_ns: u64) -> VersionReport {
    VersionReport {
        file_len: manifest.total_length,
        chunk_count: manifest.chunks.len(),
        chunk_bytes: manifest
            .chunks
            .iter()
            .fold(0u64, |sum, (_, len)| sum.saturating_add(*len)),
        store_ns,
        throughput_mib_s: throughput_mib_s(manifest.total_length, store_ns),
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
/// Both versions go into one fresh [`MemoryStore`] per parameter set.
pub fn chunking_report(config: &ChunkingConfig) -> Result<Vec<ChunkingReport>, KernelError> {
    let (original, edited) = generate_files(config);
    let mut reports = Vec::new();
    for named in &config.param_sets {
        let store = MemoryStore::new(config.alg);
        let (a, a_ns) = store_and_read_manifest(&store, config.alg, &original, &named.params)?;
        let (b, b_ns) = store_and_read_manifest(&store, config.alg, &edited, &named.params)?;

        let original_ids: HashSet<&ObjectId> = a.chunks.iter().map(|(id, _)| id).collect();
        let (shared_chunks, shared_bytes) = b
            .chunks
            .iter()
            .filter(|(id, _)| original_ids.contains(id))
            .fold((0usize, 0u64), |(n, bytes), (_, len)| {
                (n.saturating_add(1), bytes.saturating_add(*len))
            });
        let edited_report = version_report(&b, b_ns);
        reports.push(ChunkingReport {
            label: named.label.clone(),
            params: named.params,
            original: version_report(&a, a_ns),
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
        }
    }

    #[test]
    fn throughput_guards_against_zero_elapsed_time() {
        assert_eq!(throughput_mib_s(1 << 20, 0), 0.0);
        assert_eq!(throughput_mib_s(0, 0), 0.0);
        assert_eq!(throughput_mib_s(64 << 20, 1_000_000_000), 64.0);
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
