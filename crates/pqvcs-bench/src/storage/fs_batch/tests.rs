use std::fs;

use super::*;

#[test]
fn small_blobs_are_deterministic_and_within_size_bounds() {
    let a = generate_small_blobs(7, 32).unwrap();
    let b = generate_small_blobs(7, 32).unwrap();
    let c = generate_small_blobs(8, 32).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
    for encoded in &a {
        let blob = Blob::decode(encoded).unwrap();
        assert!((MIN_BLOB_LEN..=MAX_BLOB_LEN).contains(&blob.content.len()));
    }
}

#[test]
fn fs_batch_suite_exercises_both_sides_of_syncfs_threshold_and_cleans_up() {
    let scratch = std::env::temp_dir().join(format!(
        "pqvcs-bench-fsbatch-test-{}-{}",
        std::process::id(),
        crate::scratch::next_trial_seq()
    ));
    fs::create_dir_all(&scratch).unwrap();

    let cfg = FsBatchSuiteConfig {
        seed: 9,
        warmup_trials: 0,
        trials: 1,
        batch_counts: vec![1, 16],
    };
    let reports = run_fs_batch_suite_with_config(&cfg, &scratch).unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].algorithm_name(), "fs-batch:1-objects");
    assert_eq!(reports[1].algorithm_name(), "fs-batch:16-objects");
    for r in &reports {
        assert!(r.total_bytes > 0);
        assert!(r.ingest_ns.median > 0);
        assert!(r.commit_ns.median > 0);
        assert!(r.total_ns.median > 0);
        assert!(r.throughput_mib_s.is_finite() && r.throughput_mib_s > 0.0);
    }

    let remaining: Vec<_> = fs::read_dir(&scratch).unwrap().collect();
    assert!(remaining.is_empty(), "leftover scratch dirs: {remaining:?}");
    fs::remove_dir_all(&scratch).unwrap();
}
