//! Tests for the git/jj comparison harness (SCRUM-353).
use std::path::PathBuf;

use pqvcs_bench::compare::{
    fixture_stream, median_p95, run_comparison, to_json, CompareConfig, FixtureConfig, Host,
    Outcome, Tool,
};

fn config(seed: u64) -> FixtureConfig {
    FixtureConfig {
        seed,
        files: 30,
        commits: 5,
    }
}

#[test]
fn fixture_is_seeded_and_reproducible() {
    assert_eq!(fixture_stream(&config(1)), fixture_stream(&config(1)));
    assert_ne!(fixture_stream(&config(1)), fixture_stream(&config(2)));
}

#[test]
fn median_and_p95_use_nearest_rank() {
    let values: Vec<u64> = (1..=100).rev().collect();
    assert_eq!(median_p95(&values), Some((50, 95)));
    assert_eq!(median_p95(&[]), None);
}

#[test]
fn missing_tool_is_skipped_with_a_reason() {
    let jj = Tool::detect("jj", PathBuf::from("pqvcs-no-such-jj-binary"));
    assert!(jj.probe.is_err());
    let cfg = CompareConfig {
        fixture: config(1),
        iterations: 1,
        scratch: std::env::temp_dir().join(format!("pqvcs-compare-{}", std::process::id())),
    };
    let rows = run_comparison(std::slice::from_ref(&jj), &cfg, &cfg.scratch).unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows
        .iter()
        .all(|r| matches!(&r.outcome, Outcome::Skipped(m) if m.contains("unavailable"))));
    let json = to_json(&Host::detect(), &cfg, &"a".repeat(40), &[jj], &rows, None);
    assert!(json.contains("\"schema\":\"pqvcs/m9-bench-result/v1\""));
    assert!(json.contains("\"available\":false"));
    assert!(json.contains("measurements, not targets met"));
}
