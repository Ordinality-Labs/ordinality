//! Benchmark for `pack::write_pack_stream` measuring multi-thousand-object pack
//! creation exceeding 16 MiB and `DeltaWindow` eviction scaling across many
//! distinct domain-tag buckets.
//!
//! Run with:
//! `cargo run --release --config 'profile.release.package.pqvcs-dev-feature-unify.debug-assertions=true' -p pqvcs-kernel-store --example pack_writer_bench`

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    unsafe_code
)]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::write_pack_stream;
use pqvcs_kernel_store::FsStore;

const MAX_TEMP_DIR_ATTEMPTS: u32 = 1_000;

struct BenchDir(PathBuf);

impl BenchDir {
    fn new(label: &str, iter: usize) -> Result<Self, Box<dyn std::error::Error>> {
        for _ in 0..MAX_TEMP_DIR_ATTEMPTS {
            let mut r = [0u8; 8];
            aws_lc_rs::rand::fill(&mut r).map_err(|_| "rand fill failed")?;
            let path = env::temp_dir().join(format!(
                "pqvcs-pack-bench-{label}-{iter}-{}",
                hex::encode(r)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create a uniquely named temporary directory",
        )
        .into())
    }
}

impl Drop for BenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fill_pseudo_random(seed: u64, dst: &mut [u8]) {
    let mut state = seed.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for chunk in dst.chunks_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let n = chunk.len().min(bytes.len());
        if let (Some(d), Some(s)) = (chunk.get_mut(..n), bytes.get(..n)) {
            d.copy_from_slice(s);
        }
    }
}

/// Builds a multi-thousand-object corpus exceeding 16 MiB with a mix of
/// compressible, semi-random, and delta-similar objects across `bucket_count`
/// distinct domain-tag prefixes.
fn build_corpus(
    object_count: usize,
    payload_len: usize,
    bucket_count: usize,
) -> (Vec<ObjectId>, HashMap<ObjectId, Vec<u8>>) {
    let mut ids = Vec::with_capacity(object_count);
    let mut map = HashMap::with_capacity(object_count);

    // Pre-build one template per bucket for delta-similar variants.
    let mut templates = Vec::with_capacity(bucket_count.max(1));
    for b in 0..bucket_count.max(1) {
        let mut buf = vec![0u8; payload_len];
        let tag = format!("tag-{b:04}\0");
        let tag_bytes = tag.as_bytes();
        let tag_len = tag_bytes.len().min(buf.len());
        if let (Some(d), Some(s)) = (buf.get_mut(..tag_len), tag_bytes.get(..tag_len)) {
            d.copy_from_slice(s);
        }
        if let Some(rest) = buf.get_mut(tag_len..) {
            fill_pseudo_random(u64::try_from(b).unwrap_or(0), rest);
        }
        templates.push(buf);
    }

    for i in 0..object_count {
        let b = i.checked_rem(bucket_count.max(1)).unwrap_or(0);
        let mut raw = if i.checked_rem(3).unwrap_or(0) == 0 {
            // Delta-similar variant of bucket template with a small localized edit.
            let mut v = templates
                .get(b)
                .cloned()
                .unwrap_or_else(|| vec![0u8; payload_len]);
            let edit_off = 64usize.saturating_add(
                i.saturating_mul(17)
                    .checked_rem(payload_len.saturating_sub(128).max(1))
                    .unwrap_or(0),
            );
            let marker = format!("rev-{i:06}-patch-data");
            let m = marker.as_bytes();
            let end = edit_off.saturating_add(m.len()).min(v.len());
            if let (Some(dst), Some(src)) = (
                v.get_mut(edit_off..end),
                m.get(..end.saturating_sub(edit_off)),
            ) {
                dst.copy_from_slice(src);
            }
            v
        } else {
            // Distinct object in bucket `b`.
            let mut v = vec![0u8; payload_len];
            let tag = format!("tag-{b:04}\0");
            let tag_bytes = tag.as_bytes();
            let tag_len = tag_bytes.len().min(v.len());
            if let (Some(d), Some(s)) = (v.get_mut(..tag_len), tag_bytes.get(..tag_len)) {
                d.copy_from_slice(s);
            }
            if let Some(rest) = v.get_mut(tag_len..) {
                let half = rest.len() / 2;
                if let Some(first) = rest.get_mut(..half) {
                    fill_pseudo_random(u64::try_from(i).unwrap_or(0).saturating_add(10_000), first);
                }
                if let Some(second) = rest.get_mut(half..) {
                    let fill_byte = u8::try_from(i.checked_rem(251).unwrap_or(0)).unwrap_or(0);
                    second.fill(fill_byte);
                }
            }
            v
        };
        // Ensure uniqueness even if payload_len is small.
        let id_bytes = u64::try_from(i).unwrap_or(0).to_le_bytes();
        let tail_start = raw.len().saturating_sub(8);
        let tail_len = raw.len().saturating_sub(tail_start);
        if let (Some(dst), Some(src)) = (raw.get_mut(tail_start..), id_bytes.get(..tail_len)) {
            dst.copy_from_slice(src);
        }
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &raw);
        ids.push(id.clone());
        map.insert(id, raw);
    }

    (ids, map)
}

fn median(mut durations: Vec<Duration>) -> Duration {
    durations.sort();
    durations
        .get(durations.len() / 2)
        .copied()
        .unwrap_or(Duration::ZERO)
}

fn run_case(
    label: &str,
    object_count: usize,
    payload_len: usize,
    bucket_count: usize,
    runs: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let (ids, map) = build_corpus(object_count, payload_len, bucket_count);
    let mut times = Vec::with_capacity(runs);
    let mut last_pack_bytes = 0u64;
    let mut last_uncompressed = 0u64;

    for iter in 0..runs {
        let dir = BenchDir::new("pack", iter)?;
        let packs_dir = dir.0.join("packs");
        let t0 = Instant::now();
        let summary = write_pack_stream(&packs_dir, HashAlgorithm::Sha384, ids.clone(), |id| {
            map.get(id)
                .cloned()
                .ok_or_else(|| pqvcs_kernel::error::KernelError::NotFound(id.clone()))
        })?;
        times.push(t0.elapsed());
        last_pack_bytes = summary.pack_bytes;
        last_uncompressed = summary.uncompressed_bytes;
    }

    let med = median(times);
    #[allow(clippy::cast_precision_loss)]
    let med_ms = med.as_secs_f64() * 1_000.0;
    #[allow(clippy::cast_precision_loss)]
    let mb = (last_uncompressed as f64) / (1024.0 * 1024.0);
    #[allow(clippy::cast_precision_loss)]
    let throughput = if med.as_secs_f64() > 0.0 {
        mb / med.as_secs_f64()
    } else {
        0.0
    };
    println!(
        "{label:<40} | median: {med_ms:>8.1} ms | raw: {mb:>5.1} MiB | pack: {:>6.1} MiB | {throughput:>6.1} MiB/s",
        {
            #[allow(clippy::cast_precision_loss)]
            let p = (last_pack_bytes as f64) / (1024.0 * 1024.0);
            p
        }
    );
    Ok(())
}

fn build_blob_corpus(
    object_count: usize,
    payload_len: usize,
) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let mut base = vec![0u8; payload_len];
    fill_pseudo_random(0x2026, &mut base);
    let mut encoded = Vec::with_capacity(object_count);
    for i in 0..object_count {
        let mut content = base.clone();
        let edit_off = 64usize.saturating_add(
            i.saturating_mul(29)
                .checked_rem(payload_len.saturating_sub(128).max(1))
                .unwrap_or(0),
        );
        let marker = format!("obj-{i:06}-delta-edit");
        let m = marker.as_bytes();
        let end = edit_off.saturating_add(m.len()).min(content.len());
        if let (Some(dst), Some(src)) = (
            content.get_mut(edit_off..end),
            m.get(..end.saturating_sub(edit_off)),
        ) {
            dst.copy_from_slice(src);
        }
        encoded.push(Blob { content }.encode()?);
    }
    Ok(encoded)
}

fn run_fs_pack_case(
    label: &str,
    object_count: usize,
    payload_len: usize,
    runs: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let blobs = build_blob_corpus(object_count, payload_len)?;
    let mut times = Vec::with_capacity(runs);
    let mut last_pack_bytes = 0u64;
    let mut last_uncompressed = 0u64;

    for iter in 0..runs {
        let dir = BenchDir::new("fs-pack", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let mut ids = Vec::with_capacity(blobs.len());
        for raw in &blobs {
            ids.push(store.put(raw)?);
        }
        let t0 = Instant::now();
        let summary = store.pack_prepared_objects(Vec::new(), &ids)?;
        times.push(t0.elapsed());
        last_pack_bytes = summary.pack_bytes;
        last_uncompressed = summary.uncompressed_bytes;
    }

    let med = median(times);
    #[allow(clippy::cast_precision_loss)]
    let med_ms = med.as_secs_f64() * 1_000.0;
    #[allow(clippy::cast_precision_loss)]
    let mb = (last_uncompressed as f64) / (1024.0 * 1024.0);
    #[allow(clippy::cast_precision_loss)]
    let pack_mb = (last_pack_bytes as f64) / (1024.0 * 1024.0);
    println!(
        "{label:<40} | median: {med_ms:>8.2} ms | raw: {mb:>5.2} MiB | pack: {pack_mb:>6.3} MiB"
    );
    Ok(())
}

fn run_consolidation_case(
    label: &str,
    object_count: usize,
    payload_len: usize,
    runs: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let blobs = build_blob_corpus(object_count, payload_len)?;
    let mut times = Vec::with_capacity(runs);
    let mut last_pack_bytes = 0u64;
    let mut last_uncompressed = 0u64;
    let chunk_size = object_count.checked_div(4).unwrap_or(1).max(1);

    for iter in 0..runs {
        let dir = BenchDir::new("fs-consolidate", iter)?;
        let store = FsStore::new(&dir.0, HashAlgorithm::Sha384);
        let mut ids = Vec::with_capacity(blobs.len());
        for raw in &blobs {
            ids.push(store.put(raw)?);
        }
        for chunk in ids.chunks(chunk_size) {
            store.pack_prepared_objects(Vec::new(), chunk)?;
        }
        store.remove_loose_objects(&ids)?;
        let t0 = Instant::now();
        let summary = store.consolidate_packs(Vec::new(), &ids)?;
        times.push(t0.elapsed());
        last_pack_bytes = summary.pack.pack_bytes;
        last_uncompressed = summary.pack.uncompressed_bytes;
    }

    let med = median(times);
    #[allow(clippy::cast_precision_loss)]
    let med_ms = med.as_secs_f64() * 1_000.0;
    #[allow(clippy::cast_precision_loss)]
    let mb = (last_uncompressed as f64) / (1024.0 * 1024.0);
    #[allow(clippy::cast_precision_loss)]
    let pack_mb = (last_pack_bytes as f64) / (1024.0 * 1024.0);
    println!(
        "{label:<40} | median: {med_ms:>8.2} ms | raw: {mb:>5.2} MiB | pack: {pack_mb:>6.3} MiB"
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let runs = 5;
    println!("pack_writer_bench (median of {runs} runs, available_parallelism={cpus}):");
    run_fs_pack_case("FsStore 128 x 4.5 KiB (~580 KiB)", 128, 4_600, runs)?;
    run_consolidation_case("FsStore 4-pack consolidate (128 objs)", 128, 4_600, runs)?;
    run_fs_pack_case("FsStore 512 x 4.5 KiB (~2.3 MiB)", 512, 4_600, runs)?;
    run_fs_pack_case("FsStore 1024 x 4.5 KiB (~4.6 MiB)", 1_024, 4_600, runs)?;
    // 1. Multi-thousand-object pack exceeding 16 MiB (2,500 x 12 KiB = ~29.3 MiB raw, 16 buckets).
    run_case("2500 x 12 KiB (16 buckets, ~29 MiB)", 2_500, 12_288, 16, 3)?;
    // 2. Eviction scaling across many distinct buckets (3,000 x 8 KiB = ~23.4 MiB raw, 1,500 distinct buckets).
    run_case(
        "3000 x 8 KiB (1500 buckets, ~23 MiB)",
        3_000,
        8_192,
        1_500,
        3,
    )?;
    Ok(())
}
