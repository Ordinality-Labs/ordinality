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
use pqvcs_kernel::hash::HashAlgorithm;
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runs = 3;
    println!("FsStore multi-file snapshot benchmark (median of {runs} runs, SHA-384):");
    let blobs_100 = make_blobs(100, 4_096)?;
    let blobs_500 = make_blobs(500, 4_096)?;
    let blobs_1000 = make_blobs(1_000, 4_096)?;
    let large_10 = make_large_files(10, 2 << 20);

    bench_blobs("100 x 4 KiB blobs", &blobs_100, runs)?;
    bench_blobs("500 x 4 KiB blobs", &blobs_500, runs)?;
    bench_blobs("1000 x 4 KiB blobs", &blobs_1000, runs)?;
    bench_large_files("10 x 2 MiB chunked files", &large_10, runs)?;
    Ok(())
}
