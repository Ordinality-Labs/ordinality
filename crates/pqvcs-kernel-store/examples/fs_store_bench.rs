//! Multi-file snapshot benchmark comparing `FsStore::put` vs `FsStore::batch`.
//!
//! Run with:
//! `cargo run --release -p pqvcs-kernel-store --example fs_store_bench`

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    unsafe_code
)]

use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

struct BenchDir(PathBuf);

impl BenchDir {
    fn new(label: &str, iter: usize) -> Result<Self, Box<dyn std::error::Error>> {
        for _ in 0..MAX_TEMP_DIR_ATTEMPTS {
            let mut r = [0u8; 8];
            aws_lc_rs::rand::fill(&mut r).map_err(|_| "rand fill failed")?;
            let path =
                env::temp_dir().join(format!("pqvcs-bench-{label}-{iter}-{}", hex::encode(r)));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a uniquely named temporary directory after 1,000 attempts",
        )
        .into())
    }
}

const MAX_TEMP_DIR_ATTEMPTS: u32 = 1_000;

impl Drop for BenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_blobs(count: usize, size: usize) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut content = vec![0u8; size];
        let seed = u64::try_from(i).unwrap_or(0).to_le_bytes();
        for (idx, chunk) in content.chunks_mut(8).enumerate() {
            let tag = u64::try_from(idx)
                .unwrap_or(0)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(u64::from_le_bytes(seed))
                .to_le_bytes();
            let n = chunk.len().min(tag.len());
            if let (Some(dst), Some(src)) = (chunk.get_mut(..n), tag.get(..n)) {
                dst.copy_from_slice(src);
            }
        }
        out.push(Blob { content }.encode()?);
    }
    Ok(out)
}

fn make_large_files(count: usize, size: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut content = vec![0u8; size];
        let mut state = u64::try_from(i)
            .unwrap_or(0)
            .wrapping_add(1)
            .wrapping_mul(0x517c_c1b7_2722_0a95);
        for chunk in content.chunks_mut(8) {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let bytes = state.to_le_bytes();
            let n = chunk.len().min(bytes.len());
            if let (Some(dst), Some(src)) = (chunk.get_mut(..n), bytes.get(..n)) {
                dst.copy_from_slice(src);
            }
        }
        out.push(content);
    }
    out
}

fn median(mut durations: Vec<Duration>) -> Duration {
    durations.sort();
    durations
        .get(durations.len() / 2)
        .copied()
        .unwrap_or(Duration::ZERO)
}

fn bench_blobs(
    label: &str,
    blobs: &[Vec<u8>],
    runs: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut before_times = Vec::with_capacity(runs);
    let mut after_times = Vec::with_capacity(runs);

    for iter in 0..runs {
        let dir = BenchDir::new("before", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let t0 = Instant::now();
        for encoded in blobs {
            store.put(encoded)?;
        }
        before_times.push(t0.elapsed());
    }

    for iter in 0..runs {
        let dir = BenchDir::new("after", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let t0 = Instant::now();
        let batch = store.batch();
        for encoded in blobs {
            batch.put(encoded)?;
        }
        batch.finish()?;
        after_times.push(t0.elapsed());
    }

    let before = median(before_times);
    let after = median(after_times);
    let speedup = before.as_secs_f64() / after.as_secs_f64();
    println!(
        "{label:<28} | before: {:>8.1} ms | after: {:>8.1} ms | speedup: {:>5.2}x",
        before.as_secs_f64() * 1_000.0,
        after.as_secs_f64() * 1_000.0,
        speedup
    );
    Ok(())
}

fn bench_large_files(
    label: &str,
    files: &[Vec<u8>],
    runs: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let params = ChunkerParams::default();
    let mut before_times = Vec::with_capacity(runs);
    let mut after_times = Vec::with_capacity(runs);

    for iter in 0..runs {
        let dir = BenchDir::new("chunk-before", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let t0 = Instant::now();
        for data in files {
            store_file(&store, HashAlgorithm::Sha384, data, &params)?;
        }
        before_times.push(t0.elapsed());
    }

    for iter in 0..runs {
        let dir = BenchDir::new("chunk-after", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let t0 = Instant::now();
        let batch = store.batch();
        for data in files {
            store_file(&batch, HashAlgorithm::Sha384, data, &params)?;
        }
        batch.finish()?;
        after_times.push(t0.elapsed());
    }

    let before = median(before_times);
    let after = median(after_times);
    let speedup = before.as_secs_f64() / after.as_secs_f64();
    println!(
        "{label:<28} | before: {:>8.1} ms | after: {:>8.1} ms | speedup: {:>5.2}x",
        before.as_secs_f64() * 1_000.0,
        after.as_secs_f64() * 1_000.0,
        speedup
    );
    Ok(())
}

fn seed_packed_store(
    store: &FsStore,
    pack_count: usize,
    per_pack: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    for p in 0..pack_count {
        let mut pack_ids = Vec::with_capacity(per_pack);
        for i in 0..per_pack {
            let encoded = Blob {
                content: format!("seed-pack-{p}-obj-{i}").into_bytes(),
            }
            .encode()?;
            pack_ids.push(store.put(&encoded)?);
        }
        store.pack_objects(&pack_ids)?;
        store.remove_loose_objects(&pack_ids)?;
    }
    let _ = store.pack_index_snapshot()?;
    Ok(())
}

fn bench_packed_miss_and_batch_ingest(runs: usize) -> Result<(), Box<dyn std::error::Error>> {
    let params = ChunkerParams::default();
    let new_file_bytes: usize = 16 << 20;
    let new_file = make_large_files(1, new_file_bytes)
        .into_iter()
        .next()
        .unwrap_or_default();
    let missing_ids: Vec<ObjectId> = (0..2_000usize)
        .map(|i| {
            let encoded = Blob {
                content: format!("missing-probe-target-{i}").into_bytes(),
            }
            .encode();
            encoded.map(|bytes| ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut contains_times = Vec::with_capacity(runs);
    let mut batch_contains_times = Vec::with_capacity(runs);
    let mut ingest_times = Vec::with_capacity(runs);
    #[cfg(debug_assertions)]
    let (mut contains_dir_stats, mut contains_loose_probes, mut contains_merged_probes) =
        (0usize, 0usize, 0usize);
    #[cfg(debug_assertions)]
    let (
        mut batch_contains_dir_stats,
        mut batch_contains_loose_probes,
        mut batch_contains_merged_probes,
    ) = (0usize, 0usize, 0usize);
    #[cfg(debug_assertions)]
    let (mut ingest_dir_stats, mut ingest_loose_probes, mut ingest_merged_probes) =
        (0usize, 0usize, 0usize);

    for iter in 0..runs {
        let dir = BenchDir::new("packed-miss", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        seed_packed_store(&store, 4, 64)?;

        #[cfg(debug_assertions)]
        let (dir_before, loose_before, merged_before) = (
            store.pack_cache().dir_stat_count(),
            store.loose_probe_count(),
            store.pack_cache().merged_probe_count(),
        );
        let t0 = Instant::now();
        for id in &missing_ids {
            if store.contains(id)? {
                return Err("unexpected hit for missing object".into());
            }
        }
        contains_times.push(t0.elapsed());
        #[cfg(debug_assertions)]
        {
            contains_dir_stats = store
                .pack_cache()
                .dir_stat_count()
                .saturating_sub(dir_before);
            contains_loose_probes = store.loose_probe_count().saturating_sub(loose_before);
            contains_merged_probes = store
                .pack_cache()
                .merged_probe_count()
                .saturating_sub(merged_before);
        }

        #[cfg(debug_assertions)]
        let (dir_before, loose_before, merged_before) = (
            store.pack_cache().dir_stat_count(),
            store.loose_probe_count(),
            store.pack_cache().merged_probe_count(),
        );
        let t_batch_contains = Instant::now();
        let probe_batch = store.batch();
        for id in &missing_ids {
            if probe_batch.contains(id)? {
                return Err("unexpected hit for missing object in batch".into());
            }
        }
        probe_batch.finish()?;
        batch_contains_times.push(t_batch_contains.elapsed());
        #[cfg(debug_assertions)]
        {
            batch_contains_dir_stats = store
                .pack_cache()
                .dir_stat_count()
                .saturating_sub(dir_before);
            batch_contains_loose_probes = store.loose_probe_count().saturating_sub(loose_before);
            batch_contains_merged_probes = store
                .pack_cache()
                .merged_probe_count()
                .saturating_sub(merged_before);
        }

        #[cfg(debug_assertions)]
        let (dir_before, loose_before, merged_before) = (
            store.pack_cache().dir_stat_count(),
            store.loose_probe_count(),
            store.pack_cache().merged_probe_count(),
        );
        let t1 = Instant::now();
        let batch = store.batch();
        store_file(&batch, HashAlgorithm::Sha384, &new_file, &params)?;
        batch.finish()?;
        ingest_times.push(t1.elapsed());
        #[cfg(debug_assertions)]
        {
            ingest_dir_stats = store
                .pack_cache()
                .dir_stat_count()
                .saturating_sub(dir_before);
            ingest_loose_probes = store.loose_probe_count().saturating_sub(loose_before);
            ingest_merged_probes = store
                .pack_cache()
                .merged_probe_count()
                .saturating_sub(merged_before);
        }
    }

    let contains_med = median(contains_times);
    let batch_contains_med = median(batch_contains_times);
    let ingest_med = median(ingest_times);
    let mib_per_sec = (new_file_bytes as f64 / (1024.0 * 1024.0)) / ingest_med.as_secs_f64();
    println!(
        "{:<28} | median: {:>8.2} ms",
        "2000 FsStore::contains miss",
        contains_med.as_secs_f64() * 1_000.0
    );
    println!(
        "{:<28} | median: {:>8.2} ms",
        "2000 Batch::contains miss",
        batch_contains_med.as_secs_f64() * 1_000.0
    );
    println!(
        "{:<28} | median: {:>8.2} ms | throughput: {:>6.1} MiB/s",
        "16 MiB packed batch ingest",
        ingest_med.as_secs_f64() * 1_000.0,
        mib_per_sec
    );
    #[cfg(debug_assertions)]
    {
        println!(
            "  debug counters (contains miss): dir_stats={contains_dir_stats}, loose_probes={contains_loose_probes}, merged_probes={contains_merged_probes}"
        );
        println!(
            "  debug counters (batch miss):    dir_stats={batch_contains_dir_stats}, loose_probes={batch_contains_loose_probes}, merged_probes={batch_contains_merged_probes}"
        );
        println!(
            "  debug counters (16 MiB ingest): dir_stats={ingest_dir_stats}, loose_probes={ingest_loose_probes}, merged_probes={ingest_merged_probes}"
        );
    }
    Ok(())
}

fn bench_window_workloads(runs: usize) -> Result<(), Box<dyn std::error::Error>> {
    let params = ChunkerParams::default();
    let files = make_large_files(8, 2 << 20);

    let mut cold_times = Vec::with_capacity(runs);
    let mut warm_times = Vec::with_capacity(runs);

    for iter in 0..runs {
        let dir = BenchDir::new("window-ingest", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

        let t_cold = Instant::now();
        let cold_batch = store.batch();
        for data in &files {
            store_file(&cold_batch, HashAlgorithm::Sha384, data, &params)?;
        }
        cold_batch.finish()?;
        cold_times.push(t_cold.elapsed());

        let t_warm = Instant::now();
        let warm_batch = store.batch();
        for data in &files {
            store_file(&warm_batch, HashAlgorithm::Sha384, data, &params)?;
        }
        warm_batch.finish()?;
        warm_times.push(t_warm.elapsed());
    }

    let cold_med = median(cold_times);
    let warm_med = median(warm_times);
    println!(
        "{:<34} | median: {:>8.2} ms",
        "cold 8 x 2 MiB batch store_file",
        cold_med.as_secs_f64() * 1_000.0
    );
    println!(
        "{:<34} | median: {:>8.2} ms",
        "warm 8 x 2 MiB batch store_file",
        warm_med.as_secs_f64() * 1_000.0
    );

    for count in [256usize, 1_024usize] {
        let dir = BenchDir::new("contains-batch", count)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        seed_packed_store(&store, 4, 64)?;

        let loose_count = count / 4;
        let mut ids = Vec::with_capacity(count);
        for i in 0..loose_count {
            let encoded = Blob {
                content: format!("contains-batch-loose-{count}-{i}").into_bytes(),
            }
            .encode()?;
            ids.push(store.put(&encoded)?);
        }
        for i in loose_count..count {
            let encoded = Blob {
                content: format!("contains-batch-miss-{count}-{i}").into_bytes(),
            }
            .encode()?;
            ids.push(ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded));
        }
        let id_refs: Vec<&ObjectId> = ids.iter().collect();

        let mut fs_times = Vec::with_capacity(runs);
        let mut batch_times = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t_fs = Instant::now();
            let fs_res = store.contains_batch(&id_refs)?;
            fs_times.push(t_fs.elapsed());

            let batch = store.batch();
            let t_batch = Instant::now();
            let batch_res = batch.contains_batch(&id_refs)?;
            batch_times.push(t_batch.elapsed());
            if fs_res != batch_res {
                return Err("FsStoreBatch::contains_batch diverged from FsStore".into());
            }
        }
        let fs_med = median(fs_times);
        let batch_med = median(batch_times);
        println!(
            "{:<34} | FsStore: {:>7.2} ms | FsStoreBatch: {:>7.2} ms",
            format!("contains_batch ({count} IDs)"),
            fs_med.as_secs_f64() * 1_000.0,
            batch_med.as_secs_f64() * 1_000.0
        );
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runs = 3;
    if env::args().any(|arg| arg == "--window-bench") {
        println!("FsStore window & contains_batch benchmark (median of {runs} runs, SHA-384):");
        return bench_window_workloads(runs);
    }
    if env::args().any(|arg| arg == "--packed-miss") {
        println!("FsStore packed miss & batch ingest benchmark (median of {runs} runs, SHA-384):");
        return bench_packed_miss_and_batch_ingest(runs);
    }
    println!("FsStore multi-file snapshot benchmark (median of {runs} runs, SHA-384):");
    let blobs_100 = make_blobs(100, 4_096)?;
    let blobs_500 = make_blobs(500, 4_096)?;
    let blobs_1000 = make_blobs(1_000, 4_096)?;
    let large_10 = make_large_files(10, 2 << 20);

    bench_blobs("100 x 4 KiB blobs", &blobs_100, runs)?;
    bench_blobs("500 x 4 KiB blobs", &blobs_500, runs)?;
    bench_blobs("1000 x 4 KiB blobs", &blobs_1000, runs)?;
    bench_large_files("10 x 2 MiB chunked files", &large_10, runs)?;
    bench_packed_miss_and_batch_ingest(runs)?;
    Ok(())
}
