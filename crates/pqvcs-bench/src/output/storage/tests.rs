use super::*;
use crate::output::CSV_HEADER;

fn sample_summary(m: u64) -> Summary {
    Summary {
        median: m,
        p99: m + 100,
        max: m + 200,
    }
}

#[test]
fn storage_csv_rows_use_eight_columns_and_namespaced_prefixes() {
    let reports = StorageReports {
        read: vec![ReadBenchReport {
            label: "loose-get",
            operations: 8,
            payload_bytes: 4096,
            latency_ns: sample_summary(10_000),
            throughput_mib_s: 390.62,
        }],
        packfile: vec![PackfileBenchReport {
            label: "pack-objects",
            object_count: 24,
            uncompressed_bytes: 100_000,
            pack_bytes: 25_000,
            compression_ratio: 0.25,
            latency_ns: sample_summary(5_000_000),
            throughput_mib_s: 19.07,
        }],
        fs_batch: vec![FsBatchBenchReport {
            object_count: 500,
            total_bytes: 1_000_000,
            ingest_ns: sample_summary(2_000_000),
            commit_ns: sample_summary(3_000_000),
            total_ns: sample_summary(5_000_000),
            throughput_mib_s: 190.73,
        }],
        crc32c: vec![Crc32cBenchReport {
            label: "4kib",
            input_bytes: 4096,
            count: 4096,
            latency_ns: sample_summary(200),
            throughput_mib_s: 19_531.25,
        }],
    };

    let mut csv = format!("{CSV_HEADER}\n");
    append_storage_csv_rows(&reports, &mut csv);
    assert!(csv.lines().all(|l| l.split(',').count() == 8));
    assert!(csv.contains("read:loose-get,,,,read_latency,median,10000,ns"));
    assert!(csv.contains("pack:pack-objects,,,,pack_compression_ratio,ratio,0.250000,ratio"));
    assert!(csv.contains("fs-batch:500-objects,,,,fs_batch_commit_time,median,3000000,ns"));
    assert!(csv.contains("crc32c:4kib,,,,crc32c_throughput,median,19531.25,MiB/s"));

    let md = storage_markdown(&reports);
    assert!(md.contains("## Object-store reads"));
    assert!(md.contains("## Packfile operations"));
    assert!(md.contains("## Small-object FsStoreBatch"));
    assert!(md.contains("## CRC32C and log frame scan"));
}
