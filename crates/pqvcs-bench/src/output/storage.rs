//! CSV and Markdown rendering for the modular storage benchmark suites
//! (`read:*`, `pack:*`, `fs-batch:*`, `crc32c:*`).

use std::fmt::Write as _;

use crate::output::{metric, micros, millis};
use crate::stats::Summary;
use crate::storage::{
    Crc32cBenchReport, FsBatchBenchReport, PackfileBenchReport, ReadBenchReport, StorageReports,
};

fn push_latency_rows(algorithm: &str, metric_name: &str, s: &Summary, out: &mut String) {
    let _ = writeln!(out, "{algorithm},,,,{metric_name},median,{},ns", s.median);
    let _ = writeln!(out, "{algorithm},,,,{metric_name},p99,{},ns", s.p99);
}

fn read_csv_rows(r: &ReadBenchReport, out: &mut String) {
    let alg = format!("read:{}", r.label);
    push_latency_rows(&alg, metric::READ_LATENCY, &r.latency_ns, out);
    let _ = writeln!(
        out,
        "{alg},,,,{},median,{:.2},MiB/s",
        metric::READ_THROUGHPUT,
        r.throughput_mib_s
    );
}

fn packfile_csv_rows(r: &PackfileBenchReport, out: &mut String) {
    let alg = format!("pack:{}", r.label);
    push_latency_rows(&alg, metric::PACK_LATENCY, &r.latency_ns, out);
    let _ = writeln!(
        out,
        "{alg},,,,{},total,{},bytes",
        metric::PACK_UNCOMPRESSED_BYTES,
        r.uncompressed_bytes
    );
    let _ = writeln!(
        out,
        "{alg},,,,{},total,{},bytes",
        metric::PACK_BYTES,
        r.pack_bytes
    );
    let _ = writeln!(
        out,
        "{alg},,,,{},ratio,{:.6},ratio",
        metric::PACK_COMPRESSION_RATIO,
        r.compression_ratio
    );
    let _ = writeln!(
        out,
        "{alg},,,,{},median,{:.2},MiB/s",
        metric::PACK_THROUGHPUT,
        r.throughput_mib_s
    );
}

fn fs_batch_csv_rows(r: &FsBatchBenchReport, out: &mut String) {
    let alg = r.algorithm_name();
    push_latency_rows(&alg, metric::FS_BATCH_INGEST_TIME, &r.ingest_ns, out);
    push_latency_rows(&alg, metric::FS_BATCH_COMMIT_TIME, &r.commit_ns, out);
    push_latency_rows(&alg, metric::FS_BATCH_TOTAL_TIME, &r.total_ns, out);
    let _ = writeln!(
        out,
        "{alg},,,,{},median,{:.2},MiB/s",
        metric::FS_BATCH_THROUGHPUT,
        r.throughput_mib_s
    );
}

fn crc32c_csv_rows(r: &Crc32cBenchReport, out: &mut String) {
    let alg = format!("crc32c:{}", r.label);
    push_latency_rows(&alg, metric::CRC32C_LATENCY, &r.latency_ns, out);
    let _ = writeln!(
        out,
        "{alg},,,,{},median,{:.2},MiB/s",
        metric::CRC32C_THROUGHPUT,
        r.throughput_mib_s
    );
}

/// Appends 8-column CSV rows for every populated storage suite in `storage`.
pub(super) fn append_storage_csv_rows(storage: &StorageReports, out: &mut String) {
    for r in &storage.read {
        read_csv_rows(r, out);
    }
    for r in &storage.packfile {
        packfile_csv_rows(r, out);
    }
    for r in &storage.fs_batch {
        fs_batch_csv_rows(r, out);
    }
    for r in &storage.crc32c {
        crc32c_csv_rows(r, out);
    }
}

/// Renders Markdown sections for every populated storage suite in `storage`.
pub(super) fn storage_markdown(storage: &StorageReports) -> String {
    let mut s = String::new();

    if !storage.read.is_empty() {
        s.push_str("\n## Object-store reads\n\n");
        s.push_str(
            "Median and p99 latencies in microseconds across warmup and timed trials over \
seeded `FsStore` fixtures.\n\n",
        );
        s.push_str(
            "| Workload | Operations | Payload (B) | Median (us) | p99 (us) | Throughput (MiB/s) |\n",
        );
        s.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &storage.read {
            let _ = writeln!(
                s,
                "| read:{} | {} | {} | {} | {} | {:.2} |",
                r.label,
                r.operations,
                r.payload_bytes,
                micros(r.latency_ns.median),
                micros(r.latency_ns.p99),
                r.throughput_mib_s,
            );
        }
    }

    if !storage.packfile.is_empty() {
        s.push_str("\n## Packfile operations\n\n");
        s.push_str(
            "Median and p99 latencies in milliseconds for `FsStore::pack_objects` and \
`FsStore::consolidate_packs`. Compression ratio is `pack_bytes / uncompressed_bytes`.\n\n",
        );
        s.push_str(
            "| Operation | Objects | Uncompressed (B) | Pack (B) | Ratio | Median (ms) | p99 (ms) | Throughput (MiB/s) |\n",
        );
        s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &storage.packfile {
            let _ = writeln!(
                s,
                "| pack:{} | {} | {} | {} | {:.4} | {} | {} | {:.2} |",
                r.label,
                r.object_count,
                r.uncompressed_bytes,
                r.pack_bytes,
                r.compression_ratio,
                millis(r.latency_ns.median),
                millis(r.latency_ns.p99),
                r.throughput_mib_s,
            );
        }
    }

    if !storage.fs_batch.is_empty() {
        s.push_str("\n## Small-object FsStoreBatch\n\n");
        s.push_str(
            "Median and p99 latencies in milliseconds for writing batches of small blobs \
(512 B to 4 KiB) across both sides of `LINUX_SYNCFS_THRESHOLD`.\n\n",
        );
        s.push_str(
            "| Batch | Payload (B) | Ingest median (ms) | Commit median (ms) | Total median (ms) | Total p99 (ms) | Throughput (MiB/s) |\n",
        );
        s.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &storage.fs_batch {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {:.2} |",
                r.algorithm_name(),
                r.total_bytes,
                millis(r.ingest_ns.median),
                millis(r.commit_ns.median),
                millis(r.total_ns.median),
                millis(r.total_ns.p99),
                r.throughput_mib_s,
            );
        }
    }

    if !storage.crc32c.is_empty() {
        s.push_str("\n## CRC32C and log frame scan\n\n");
        s.push_str(
            "Standalone `pqvcs_kernel::crc32c` throughput on seeded buffers and \
`FileLogStorage::open` full-log CRC32C frame scan latency.\n\n",
        );
        s.push_str(
            "| Workload | Input (B) | Count | Median (us) | p99 (us) | Throughput (MiB/s) |\n",
        );
        s.push_str("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &storage.crc32c {
            let _ = writeln!(
                s,
                "| crc32c:{} | {} | {} | {} | {} | {:.2} |",
                r.label,
                r.input_bytes,
                r.count,
                micros(r.latency_ns.median),
                micros(r.latency_ns.p99),
                r.throughput_mib_s,
            );
        }
    }

    s
}

#[cfg(test)]
mod tests;
