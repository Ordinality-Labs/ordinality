use std::fs;

use super::*;

fn small_config(seed: u64) -> ReadSuiteConfig {
    ReadSuiteConfig {
        seed,
        warmup_trials: 0,
        trials: 1,
        loose_count: 8,
        packed_base_count: 4,
        packed_delta_variants: 4,
        chunked_file_len: 2 << 20,
    }
}

#[test]
fn fixtures_are_deterministic_from_seed() {
    let a = generate_fixtures(&small_config(7)).unwrap();
    let b = generate_fixtures(&small_config(7)).unwrap();
    let c = generate_fixtures(&small_config(8)).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn read_suite_measures_all_five_paths_and_cleans_up_scratch() {
    let scratch = std::env::temp_dir().join(format!(
        "pqvcs-bench-read-test-{}-{}",
        std::process::id(),
        crate::scratch::next_trial_seq()
    ));
    fs::create_dir_all(&scratch).unwrap();

    let reports = run_read_suite_with_config(&small_config(3), &scratch).unwrap();
    let labels: Vec<&str> = reports.iter().map(|r| r.label).collect();
    assert_eq!(
        labels,
        vec![
            "loose-get",
            "packed-base-get",
            "packed-delta-get",
            "get-batch",
            "chunked-file",
        ]
    );
    for r in &reports {
        assert!(r.latency_ns.median > 0, "{}", r.label);
        assert!(r.latency_ns.p99 >= r.latency_ns.median, "{}", r.label);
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
