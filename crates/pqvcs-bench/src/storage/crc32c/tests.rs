use std::fs;

use super::*;

#[test]
fn buffers_and_log_entries_are_deterministic() {
    assert_eq!(generate_buffer(7, 4096), generate_buffer(7, 4096));
    assert_ne!(generate_buffer(7, 4096), generate_buffer(8, 4096));
    assert_eq!(generate_log_entries(7, 8), generate_log_entries(7, 8));
    assert_ne!(generate_log_entries(7, 8), generate_log_entries(8, 8));
}

#[test]
fn crc32c_suite_measures_all_buffer_sizes_and_log_open_and_cleans_up() {
    let scratch = std::env::temp_dir().join(format!(
        "pqvcs-bench-crc32c-test-{}-{}",
        std::process::id(),
        crate::scratch::next_trial_seq()
    ));
    fs::create_dir_all(&scratch).unwrap();

    let cfg = Crc32cSuiteConfig {
        seed: 4,
        warmup_trials: 0,
        trials: 1,
        bytes_per_buffer_trial: 2 << 20,
        log_entries: 32,
    };
    let reports = run_crc32c_suite_with_config(&cfg, &scratch).unwrap();
    let labels: Vec<&str> = reports.iter().map(|r| r.label).collect();
    assert_eq!(labels, vec!["4kib", "64kib", "1mib", "file-log-open"]);
    for r in &reports {
        assert!(r.input_bytes > 0, "{}", r.label);
        assert!(r.latency_ns.median > 0, "{}", r.label);
        assert!(
            r.throughput_mib_s.is_finite() && r.throughput_mib_s > 0.0,
            "{}",
            r.label
        );
    }

    let remaining: Vec<_> = fs::read_dir(&scratch).unwrap().collect();
    assert!(remaining.is_empty(), "leftover scratch dirs: {remaining:?}");
    fs::remove_dir_all(&scratch).unwrap();
}
