//! Runs the benchmark binary at small scale and checks its three result files
//! (task 14.6; Requirements 15.1 to 15.7 and 15.9).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const WRITERS: [&str; 2] = ["1", "4"];
const SIZES: [&str; 2] = ["500", "2048"];
const ACTIONS: &str = "50";
const BATCH_SIZE: &str = "8";

fn out_dir(suffix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-bench-integration-{suffix}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn bench_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-bench")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-bench"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-bench")))
}

fn assert_no_scratch_leftovers(dir: &std::path::Path) {
    let leftovers: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".bench-scratch"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn small_run_writes_all_three_files_with_every_metric() {
    let dir = out_dir("full");
    let output = Command::new(bench_binary())
        .args(["--writers", &WRITERS.join(",")])
        .args(["--sizes", &SIZES.join(",")])
        .args(["--actions-per-config", ACTIONS])
        .args(["--batch-size", BATCH_SIZE])
        .args(["--chunking-file-mib", "2"])
        .args(["--storage-scale", "small"])
        .args(["--seed", "7"])
        .arg("--out")
        .arg(&dir)
        .output()
        .expect("the benchmark binary starts");
    assert!(
        output.status.success(),
        "exit {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    for f in ["results.md", "results.csv", "environment.json"] {
        assert!(dir.join(f).is_file(), "{f} missing");
    }
    assert_no_scratch_leftovers(&dir);

    check_csv(&fs::read_to_string(dir.join("results.csv")).unwrap());
    check_markdown(&fs::read_to_string(dir.join("results.md")).unwrap());
    check_environment(&fs::read_to_string(dir.join("environment.json")).unwrap());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn storage_only_suites_flag_skips_action_log_and_chunking() {
    let dir = out_dir("storage-only");
    let output = Command::new(bench_binary())
        .args(["--suites", "read,packfile,fs-batch,crc32c"])
        .args(["--storage-scale", "small"])
        .args(["--seed", "7"])
        .arg("--out")
        .arg(&dir)
        .output()
        .expect("the benchmark binary starts");
    assert!(
        output.status.success(),
        "exit {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    for f in ["results.md", "results.csv", "environment.json"] {
        assert!(dir.join(f).is_file(), "{f} missing");
    }
    assert_no_scratch_leftovers(&dir);

    let csv = fs::read_to_string(dir.join("results.csv")).unwrap();
    let mut lines = csv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "algorithm,writers,change_size_bytes,actions,metric,statistic,value,unit"
    );
    let mut storage: HashMap<String, Config> = HashMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split(',').collect();
        assert_eq!(cols.len(), 8, "{line}");
        assert!(
            is_storage_prefix(cols[0]),
            "unexpected non-storage row in storage-only run: {line}"
        );
        assert_eq!(&cols[1..4], ["", "", ""], "{line}");
        storage.entry(cols[0].to_string()).or_default().insert(
            (cols[4].to_string(), cols[5].to_string()),
            (cols[6].to_string(), cols[7].to_string()),
        );
    }
    check_storage_rows(&storage);

    let md = fs::read_to_string(dir.join("results.md")).unwrap();
    assert!(!md.contains("## Times per action"));
    assert!(!md.contains("## Chunking"));
    check_storage_markdown(&md);

    let json = fs::read_to_string(dir.join("environment.json")).unwrap();
    assert!(json.contains(r#""suites": ["read", "packfile", "fs-batch", "crc32c"]"#));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn help_documents_storage_scale_flag() {
    let output = Command::new(bench_binary())
        .arg("--help")
        .output()
        .expect("the benchmark binary starts");
    assert!(
        output.status.success(),
        "exit {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("--storage-scale <STORAGE_SCALE>"),
        "missing --storage-scale in --help:\n{stdout}"
    );
    assert!(
        stdout.contains("[default: standard]"),
        "missing default standard in --help:\n{stdout}"
    );
    assert!(
        stdout.contains("- standard:"),
        "missing standard possible value in --help:\n{stdout}"
    );
    assert!(
        stdout.contains("- small:"),
        "missing small possible value in --help:\n{stdout}"
    );
}

fn is_storage_prefix(alg: &str) -> bool {
    alg.starts_with("read:")
        || alg.starts_with("pack:")
        || alg.starts_with("fs-batch:")
        || alg.starts_with("crc32c:")
}

/// Rows of one configuration, keyed by (metric, statistic).
type Config = HashMap<(String, String), (String, String)>;

fn check_csv(csv: &str) {
    let mut lines = csv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "algorithm,writers,change_size_bytes,actions,metric,statistic,value,unit"
    );
    let mut configs: HashMap<(String, String, String, String), Config> = HashMap::new();
    let mut chunking: HashMap<String, Config> = HashMap::new();
    let mut storage: HashMap<String, Config> = HashMap::new();
    for line in lines {
        let cols: Vec<&str> = line.split(',').collect();
        assert_eq!(cols.len(), 8, "{line}");
        let key = (cols[4].to_string(), cols[5].to_string());
        let value = (cols[6].to_string(), cols[7].to_string());
        if cols[0].starts_with("chunking:") {
            assert_eq!(&cols[1..4], ["", "", ""], "{line}");
            chunking
                .entry(cols[0].to_string())
                .or_default()
                .insert(key, value);
        } else if is_storage_prefix(cols[0]) {
            assert_eq!(&cols[1..4], ["", "", ""], "{line}");
            storage
                .entry(cols[0].to_string())
                .or_default()
                .insert(key, value);
        } else {
            let id = (
                cols[0].to_string(),
                cols[1].to_string(),
                cols[2].to_string(),
                cols[3].to_string(),
            );
            configs.entry(id).or_default().insert(key, value);
        }
    }

    // Every algorithm at every writer count and size (15.1, 15.2, 15.3).
    let mut expected = HashSet::new();
    for algorithm in ["composite", "ml-dsa-87", "ecdsa-p384"] {
        for w in WRITERS {
            for s in SIZES {
                expected.insert((
                    algorithm.to_string(),
                    w.to_string(),
                    s.to_string(),
                    ACTIONS.to_string(),
                ));
            }
        }
    }
    let found: HashSet<_> = configs.keys().cloned().collect();
    assert_eq!(found, expected);

    let has = |c: &Config, metric: &str, statistic: &str| {
        c.get(&(metric.to_string(), statistic.to_string()))
            .unwrap_or_else(|| panic!("missing {metric} {statistic}"))
            .clone()
    };
    let number = |v: &str| {
        v.parse::<f64>()
            .unwrap_or_else(|_| panic!("not a number: {v}"))
    };

    for ((algorithm, ..), c) in &configs {
        for (metric, stats) in [
            ("sign_time", ["median", "p99"]),
            ("verify_time", ["median", "p99"]),
            ("signature_bytes", ["median", "max"]),
        ] {
            for stat in stats {
                assert!(
                    number(&has(c, metric, stat).0) > 0.0,
                    "{algorithm} {metric}"
                );
            }
        }
        let (throughput, unit) = has(c, "throughput", "actions_per_second");
        assert!(number(&throughput) > 0.0, "{algorithm} throughput");
        assert_eq!(unit, "actions/s");

        if algorithm == "ecdsa-p384" {
            // A raw primitive: no log, so none of the log metrics.
            for metric in [
                "append_time",
                "bytes_per_action",
                "signature_share",
                "checkpoint_sign_time",
                "checkpoint_count",
                "full_log_verify_time",
            ] {
                assert!(c.keys().all(|(m, _)| m != metric), "{algorithm} {metric}");
            }
            continue;
        }
        for (metric, stats) in [
            ("append_time", ["median", "p99"]),
            ("bytes_per_action", ["median", "max"]),
            ("checkpoint_sign_time", ["median", "p99"]),
        ] {
            for stat in stats {
                assert!(
                    number(&has(c, metric, stat).0) > 0.0,
                    "{algorithm} {metric}"
                );
            }
        }
        let share = number(&has(c, "signature_share", "ratio").0);
        assert!(share > 0.0 && share < 1.0, "{algorithm} share {share}");
        // 50 actions in batches of 8: six full batches and one partial.
        assert_eq!(has(c, "checkpoint_count", "count").0, "7");
        let (verify, unit) = has(c, "full_log_verify_time", "total");
        assert!(number(&verify) > 0.0);
        assert_eq!(unit, "ns");
    }

    // The chunking report: the default and at least two alternatives (15.9).
    assert!(chunking.len() >= 3, "{:?}", chunking.keys());
    assert!(chunking.contains_key("chunking:default-64K/256K/1M"));
    for (name, c) in &chunking {
        for (metric, stat) in [
            ("chunk_count", "original"),
            ("chunk_count", "edited"),
            ("shared_chunks", "edited"),
            ("dedup_ratio", "chunks"),
            ("dedup_ratio", "bytes"),
        ] {
            assert!(
                c.contains_key(&(metric.to_string(), stat.to_string())),
                "{name} {metric} {stat}"
            );
        }
        let bytes = number(&has(c, "dedup_ratio", "bytes").0);
        assert!((0.0..=1.0).contains(&bytes), "{name} {bytes}");
    }

    check_storage_rows(&storage);
}

fn check_storage_rows(storage: &HashMap<String, Config>) {
    let number = |v: &str| {
        v.parse::<f64>()
            .unwrap_or_else(|_| panic!("not a number: {v}"))
    };
    let has = |name: &str, metric: &str, stat: &str| {
        let c = storage
            .get(name)
            .unwrap_or_else(|| panic!("missing storage row group {name}"));
        c.get(&(metric.to_string(), stat.to_string()))
            .unwrap_or_else(|| panic!("missing {name} {metric} {stat}"))
            .clone()
    };

    for read_case in [
        "read:loose-get",
        "read:packed-base-get",
        "read:packed-delta-get",
        "read:get-batch",
        "read:chunked-file",
    ] {
        assert!(number(&has(read_case, "read_latency", "median").0) > 0.0);
        assert!(number(&has(read_case, "read_latency", "p99").0) > 0.0);
        assert!(number(&has(read_case, "read_throughput", "median").0) > 0.0);
    }

    for pack_case in ["pack:pack-objects", "pack:consolidate-packs"] {
        assert!(number(&has(pack_case, "pack_latency", "median").0) > 0.0);
        assert!(number(&has(pack_case, "pack_uncompressed_bytes", "total").0) > 0.0);
        assert!(number(&has(pack_case, "pack_bytes", "total").0) > 0.0);
        let ratio = number(&has(pack_case, "pack_compression_ratio", "ratio").0);
        assert!(ratio > 0.0 && ratio < 1.0, "{pack_case} ratio={ratio}");
        assert!(number(&has(pack_case, "pack_throughput", "median").0) > 0.0);
    }

    for batch_case in [
        "fs-batch:1-objects",
        "fs-batch:16-objects",
        "fs-batch:64-objects",
    ] {
        assert!(number(&has(batch_case, "fs_batch_ingest_time", "median").0) > 0.0);
        assert!(number(&has(batch_case, "fs_batch_commit_time", "median").0) > 0.0);
        assert!(number(&has(batch_case, "fs_batch_total_time", "median").0) > 0.0);
        assert!(number(&has(batch_case, "fs_batch_throughput", "median").0) > 0.0);
    }

    for crc_case in [
        "crc32c:4kib",
        "crc32c:64kib",
        "crc32c:1mib",
        "crc32c:file-log-open",
    ] {
        assert!(number(&has(crc_case, "crc32c_latency", "median").0) > 0.0);
        assert!(number(&has(crc_case, "crc32c_throughput", "median").0) > 0.0);
    }
}

fn check_storage_markdown(md: &str) {
    for heading in [
        "## Object-store reads",
        "## Packfile operations",
        "## Small-object FsStoreBatch",
        "## CRC32C and log frame scan",
    ] {
        assert!(md.contains(heading), "missing heading {heading}");
    }
    for row in [
        "| read:loose-get |",
        "| read:packed-base-get |",
        "| read:packed-delta-get |",
        "| read:get-batch |",
        "| read:chunked-file |",
        "| pack:pack-objects |",
        "| pack:consolidate-packs |",
        "| fs-batch:1-objects |",
        "| fs-batch:16-objects |",
        "| fs-batch:64-objects |",
        "| crc32c:4kib |",
        "| crc32c:64kib |",
        "| crc32c:1mib |",
        "| crc32c:file-log-open |",
    ] {
        assert!(md.contains(row), "missing markdown row {row}");
    }
}

fn check_markdown(md: &str) {
    for heading in [
        "# Experiment 1 results",
        "## Times per action",
        "## Bytes per action",
        "## Checkpoints, full-log verification and throughput",
        "## Chunking",
    ] {
        assert!(md.contains(heading), "missing heading {heading}");
    }
    // The append caveat (task 14.4) sits next to the append numbers.
    assert!(md.contains("shared log mutex"));
    for column in [
        "Sign median",
        "Verify p99",
        "Append median",
        "Bytes/action max",
        "Signature share",
        "Checkpoint sign median",
        "Full-log verify (ms)",
        "Throughput (actions/s)",
        "Chunk dedup",
        "Byte dedup",
    ] {
        assert!(md.contains(column), "missing column {column}");
    }
    for algorithm in ["composite", "ml-dsa-87", "ecdsa-p384"] {
        assert!(
            md.contains(&format!("| {algorithm} | 4 | 2048 |")),
            "{algorithm}"
        );
    }
    assert!(md.contains("| default 64K/256K/1M |"));
    assert!(md.contains("| 16K/64K/256K |"));
    assert!(md.contains("| 256K/1M/4M |"));
    assert!(md.contains("A seeded 2 MiB file"));
    check_storage_markdown(md);
}

fn check_environment(json: &str) {
    for field in [
        "cpu_model",
        "cpu_cores",
        "ram_bytes",
        "os",
        "rustc",
        "aws_lc_rs",
        "aws_lc_sys",
        "mldsa_backend",
        "seed",
        "writers",
        "change_sizes",
        "suites",
    ] {
        assert!(json.contains(&format!("\"{field}\": ")), "missing {field}");
    }
    assert!(json.contains("\"seed\": 7"));
    assert!(json.contains("\"writers\": [1, 4]"));
    assert!(json.contains("\"change_sizes\": [500, 2048]"));
    assert!(json.contains(
        r#""suites": ["action-log", "chunking", "read", "packfile", "fs-batch", "crc32c"]"#
    ));
    assert!(json.contains("\"rustc\": \"rustc "));
    // Versions come from Cargo.lock, never the fallback.
    assert!(!json.contains("\"aws_lc_rs\": \"unknown\""));
    assert!(!json.contains("\"aws_lc_sys\": \"unknown\""));
}
