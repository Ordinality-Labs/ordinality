use std::fs;

use super::*;

fn small_config(seed: u64) -> PackfileSuiteConfig {
    PackfileSuiteConfig {
        seed,
        warmup_trials: 0,
        trials: 1,
        pack_groups: 3,
        objects_per_group: 8,
    }
}

#[test]
fn pack_groups_are_deterministic_from_seed() {
    let a = generate_pack_groups(&small_config(11)).unwrap();
    let b = generate_pack_groups(&small_config(11)).unwrap();
    let c = generate_pack_groups(&small_config(12)).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn packfile_suite_measures_pack_and_consolidate_and_cleans_up_scratch() {
    let scratch = std::env::temp_dir().join(format!(
        "pqvcs-bench-pack-test-{}-{}",
        std::process::id(),
        crate::scratch::next_trial_seq()
    ));
    fs::create_dir_all(&scratch).unwrap();

    let reports = run_packfile_suite_with_config(&small_config(5), &scratch).unwrap();
    let labels: Vec<&str> = reports.iter().map(|r| r.label).collect();
    assert_eq!(labels, vec!["pack-objects", "consolidate-packs"]);
    for r in &reports {
        assert_eq!(r.object_count, 24);
        assert!(r.uncompressed_bytes > 0, "{}", r.label);
        assert!(r.pack_bytes > 0, "{}", r.label);
        assert!(
            r.compression_ratio > 0.0 && r.compression_ratio < 1.0,
            "{}: ratio={}",
            r.label,
            r.compression_ratio
        );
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
