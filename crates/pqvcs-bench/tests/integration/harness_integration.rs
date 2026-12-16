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

fn out_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvcs-bench-integration-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn small_run_writes_all_three_files_with_every_metric() {
    let dir = out_dir();
    let bench_bin = std::env::var_os("NEXTEST_BIN_EXE_pqvcs-bench")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-bench"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-bench")));
    let output = Command::new(bench_bin)
        .args(["--writers", &WRITERS.join(",")])
        .args(["--sizes", &SIZES.join(",")])
        .args(["--actions-per-config", ACTIONS])
        .args(["--batch-size", BATCH_SIZE])
        .args(["--chunking-file-mib", "2"])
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
    // The log scratch directory is cleaned up.
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".bench-scratch"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    check_csv(&fs::read_to_string(dir.join("results.csv")).unwrap());
    check_markdown(&fs::read_to_string(dir.join("results.md")).unwrap());
    check_environment(&fs::read_to_string(dir.join("environment.json")).unwrap());

    fs::remove_dir_all(&dir).unwrap();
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
    ] {
        assert!(json.contains(&format!("\"{field}\": ")), "missing {field}");
    }
    assert!(json.contains("\"seed\": 7"));
    assert!(json.contains("\"writers\": [1, 4]"));
    assert!(json.contains("\"change_sizes\": [500, 2048]"));
    assert!(json.contains("\"rustc\": \"rustc "));
    // Versions come from Cargo.lock, never the fallback.
    assert!(!json.contains("\"aws_lc_rs\": \"unknown\""));
    assert!(!json.contains("\"aws_lc_sys\": \"unknown\""));
}
