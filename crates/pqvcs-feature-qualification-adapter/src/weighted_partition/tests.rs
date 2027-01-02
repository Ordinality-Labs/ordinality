use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::{EnvEntry, PartitionStrategy};

fn listed(id: &str) -> OwnedListedTest {
    OwnedListedTest {
        test_id: id.to_owned(),
        ignored: false,
    }
}

fn listed_ignored(id: &str) -> OwnedListedTest {
    OwnedListedTest {
        test_id: id.to_owned(),
        ignored: true,
    }
}

#[test]
fn greedy_weighted_partition_covers_all_tests_with_zero_overlap_and_balances_load() {
    let weights = ShardWeights::parse_json(
        r#"{
                "schema_version": 1,
                "binary_weights_secs": {
                    "pqvcs-server-sim::integration": 2.0
                },
                "module_weights_secs": {
                    "pqvcs-cli::prop_git_export": 10.0,
                    "pqvcs-cli::prop_git_index": 8.0
                },
                "test_weights_secs": {
                    "pqvcs-cli::cli_prop_git_integration$prop_git_export::heavy_a": 12.0,
                    "pqvcs-cli::cli_prop_git_integration::prop_git_export::heavy_b": 11.0
                }
            }"#,
    )
    .expect("valid weights");

    let tests = vec![
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_export::heavy_a"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_export::heavy_b"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_export::heavy_c"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_export::heavy_d"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_index::idx_1"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_index::idx_2"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_index::idx_3"),
        listed("pqvcs-cli::cli_prop_git_integration$prop_git_index::idx_4"),
        listed("pqvcs-server-sim::integration$sim::s1"),
        listed("pqvcs-server-sim::integration$sim::s2"),
        listed("pqvcs-kernel::pqvcs_kernel$unseen::u1"),
        listed("pqvcs-kernel::pqvcs_kernel$unseen::u2"),
        listed("pqvcs-kernel::pqvcs_kernel$unseen::u3"),
        listed("pqvcs-kernel::pqvcs_kernel$unseen::u4"),
        listed_ignored("pqvcs-kernel::pqvcs_kernel$unseen::ignored_case"),
    ];

    let shards = partition_all_shards(&tests, 4, Some(&weights));
    assert_eq!(shards.len(), 4);

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut shard_weighted_loads = Vec::new();
    for shard in &shards {
        let mut load = 0u64;
        for test in shard {
            assert!(
                seen.insert(test.test_id.as_str()),
                "duplicate assignment for {}",
                test.test_id
            );
            if !test.ignored {
                load += weights.lookup_weight_ms(&test.test_id).unwrap_or(0);
            }
        }
        shard_weighted_loads.push(load);
    }

    let expected_ids: BTreeSet<&str> = tests.iter().map(|t| t.test_id.as_str()).collect();
    assert_eq!(seen, expected_ids, "must cover 100% of listed tests");

    // Total weighted duration = 12 + 11 + 10 + 10 + 8*4 + 2*2 = 79s across 4 shards -> ~19.75s each.
    let min_load = *shard_weighted_loads.iter().min().unwrap();
    let max_load = *shard_weighted_loads.iter().max().unwrap();
    assert!(
        max_load - min_load <= 2_000,
        "expected balanced loads within 2s, got {shard_weighted_loads:?}"
    );
}

#[test]
fn unseen_tests_are_assigned_deterministically_and_invariantly() {
    let weights = ShardWeights::parse_json(
        r#"{
                "schema_version": 1,
                "test_weights_secs": {
                    "pqvcs-cli::bin$slow::one": 15.0
                }
            }"#,
    )
    .expect("valid weights");

    let mut forward = vec![
        listed("pqvcs-cli::bin$slow::one"),
        listed("pqvcs-kernel::pqvcs_kernel$new_test::alpha"),
        listed("pqvcs-kernel::pqvcs_kernel$new_test::beta"),
        listed("pqvcs-kernel::pqvcs_kernel$new_test::gamma"),
        listed("pqvcs-kernel::pqvcs_kernel$new_test::delta"),
    ];
    let mut reversed = forward.clone();
    reversed.reverse();

    let shards_fwd = partition_all_shards(&forward, 4, Some(&weights));
    let shards_rev = partition_all_shards(&reversed, 4, Some(&weights));
    assert_eq!(shards_fwd, shards_rev, "assignment must be order-invariant");

    // Adding another unseen test must not change where existing unseen tests land.
    let mut before_map = BTreeMap::new();
    for (idx, shard) in shards_fwd.iter().enumerate() {
        for t in shard {
            before_map.insert(t.test_id.clone(), idx);
        }
    }
    forward.push(listed("pqvcs-kernel::pqvcs_kernel$new_test::epsilon"));
    let shards_after = partition_all_shards(&forward, 4, Some(&weights));
    for (idx, shard) in shards_after.iter().enumerate() {
        for t in shard {
            if let Some(&prev_idx) = before_map.get(&t.test_id) {
                assert_eq!(
                    prev_idx, idx,
                    "unseen test {} changed shard after adding unrelated unseen test",
                    t.test_id
                );
            }
        }
    }
}

#[test]
fn missing_or_malformed_weights_degrade_cleanly_to_deterministic_hash() {
    assert!(ShardWeights::parse_json("{not json").is_none());
    assert!(ShardWeights::parse_json(r#"{"schema_version": 99}"#).is_none());
    assert!(ShardWeights::parse_json(r#"{"schema_version": 1}"#).is_none());
    assert!(ShardWeights::load_optional(Some(Path::new("/nonexistent/weights.json"))).is_none());

    let tests: Vec<OwnedListedTest> = (0..20)
        .map(|i| listed(&format!("pqvcs-kernel::pqvcs_kernel$suite::t_{i}")))
        .collect();

    let mut covered = BTreeSet::new();
    for index in 1..=4u32 {
        let spec = PartitionSpec {
            strategy: PartitionStrategy::Weighted,
            index,
            total: 4,
        };
        let assigned = plan_weighted_shard(&tests, spec, None);
        for test in assigned {
            assert!(covered.insert(test.test_id.clone()));
        }
    }
    assert_eq!(covered.len(), tests.len());
}

#[test]
fn filterset_groups_by_package_and_binary_and_escapes_metacharacters() {
    let tests = [
        listed("pqvcs-cli::integration$mod::case_a"),
        listed("pqvcs-cli::integration$mod::case_(b)\\c"),
        listed("pqvcs-kernel::pqvcs_kernel$unit::t1"),
    ];
    let refs: Vec<&OwnedListedTest> = tests.iter().collect();
    let filter = build_nextest_filterset(&refs);
    assert_eq!(
            filter,
            "(package(=pqvcs-cli) & binary(=integration) & (test(=mod::case_(b\\)\\\\c) | test(=mod::case_a))) | (package(=pqvcs-kernel) & binary(=pqvcs_kernel) & (test(=unit::t1)))"
        );
    assert_eq!(build_nextest_filterset(&[]), "none()");
}

#[test]
fn weighted_cli_parsing_and_fallback_execution_work_end_to_end() {
    use crate::{parse_cli_args, write_lane_evidence_with_runner_and_weights, CliCommand, RunKind};
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::{ExitStatus, Output};

    let parsed = parse_cli_args(&[
        "--lane".to_owned(),
        "DefaultWorkspace".to_owned(),
        "--partition".to_owned(),
        "weighted:2/4".to_owned(),
        "--shard-weights".to_owned(),
        ".config/linux-shard-weights.json".to_owned(),
        "--write-evidence".to_owned(),
        "/tmp/evidence".to_owned(),
    ])
    .unwrap();
    assert_eq!(
        parsed,
        CliCommand::WriteLaneEvidence {
            lane: RunKind::DefaultWorkspace,
            archive_file: None,
            extract_to: None,
            extracted_archive_dir: None,
            test_list_json: None,
            partition: Some(PartitionSpec {
                strategy: PartitionStrategy::Weighted,
                index: 2,
                total: 4,
            }),
            shard_weights: Some(PathBuf::from(".config/linux-shard-weights.json")),
            evidence_dir: PathBuf::from("/tmp/evidence"),
            cargo_args: Vec::new(),
        }
    );

    // --shard-weights with non-weighted partition must be rejected.
    assert!(parse_cli_args(&[
        "--lane".to_owned(),
        "DefaultWorkspace".to_owned(),
        "--partition".to_owned(),
        "hash:1/4".to_owned(),
        "--shard-weights".to_owned(),
        ".config/linux-shard-weights.json".to_owned(),
        "--write-evidence".to_owned(),
        "/tmp/evidence".to_owned(),
    ])
    .is_err());

    // Missing weights file degrades cleanly to --partition hash:<k>/<n> while
    // preserving strategy="weighted" in the serialized evidence.
    #[cfg(unix)]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(0)
    };
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(0)
    };

    let tmp = crate::TempDirGuard::create("pqvcs-weighted-fallback-test").unwrap();
    let list_payload = r#"{"test-count":2,"rust-suites":{"pqvcs-kernel/pqvcs_kernel":{"package-name":"pqvcs-kernel","binary-name":"pqvcs_kernel","testcases":{"a::one":{"ignored":false,"filter-match":{"status":"matches"}},"a::two":{"ignored":false,"filter-match":{"status":"matches"}}}}}}"#;
    let mut saw_hash_fallback = false;
    let mut runner = |args: Vec<OsString>, libtest_json: bool, _extra_env: &[EnvEntry<'_>]| {
        let cmd: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let stdout = if !libtest_json {
            list_payload.to_owned()
        } else {
            saw_hash_fallback = cmd
                .windows(2)
                .any(|w| w[0] == "--partition" && w[1] == "hash:1/2");
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pqvcs-kernel::pqvcs_kernel$a::one\"}\n\
                 {\"type\":\"test\",\"event\":\"ok\",\"name\":\"pqvcs-kernel::pqvcs_kernel$a::one\"}\n"
                    .to_owned()
        };
        Ok(Output {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    };

    let missing_weights = tmp.path().join("missing-weights.json");
    let summary = write_lane_evidence_with_runner_and_weights(
        RunKind::DefaultWorkspace,
        None,
        None,
        Some(PartitionSpec {
            strategy: PartitionStrategy::Weighted,
            index: 1,
            total: 2,
        }),
        Some(&missing_weights),
        tmp.path(),
        &[],
        true,
        &mut runner,
    )
    .unwrap();
    assert!(
        saw_hash_fallback,
        "missing weights file must fall back to --partition hash:1/2"
    );
    let raw_evidence = fs::read_to_string(&summary.output_path).unwrap();
    let evidence_json: Value = serde_json::from_str(&raw_evidence).unwrap();
    assert_eq!(evidence_json["partition"]["strategy"], "weighted");

    // Valid weights file invokes --config-file + --profile ci-weighted-shard
    // without --partition or -E.
    let weights_path = tmp.path().join("weights.json");
    fs::write(
            &weights_path,
            r#"{"schema_version":1,"test_weights_secs":{"pqvcs-kernel::pqvcs_kernel$a::one":5.0,"pqvcs-kernel::pqvcs_kernel$a::two":4.0}}"#,
        )
        .unwrap();
    let mut saw_config_override = false;
    let mut runner_weighted = |args: Vec<OsString>,
                               libtest_json: bool,
                               _extra_env: &[EnvEntry<'_>]| {
        let cmd: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let stdout = if !libtest_json {
            list_payload.to_owned()
        } else {
            let config_file = cmd
                .windows(2)
                .find(|w| w[0] == "--config-file")
                .map(|w| w[1].clone());
            let has_profile = cmd
                .windows(2)
                .any(|w| w[0] == "--profile" && w[1] == WEIGHTED_SHARD_PROFILE_NAME);
            assert!(!cmd.iter().any(|a| a == "--partition"));
            assert!(!cmd.iter().any(|a| a == "-E"));
            let config_text = fs::read_to_string(config_file.expect("--config-file")).unwrap();
            assert!(config_text.contains("default-filter = "));
            assert!(config_text.contains("a::one"));
            assert!(!config_text.contains("a::two"));
            saw_config_override = has_profile;
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pqvcs-kernel::pqvcs_kernel$a::one\"}\n\
                     {\"type\":\"test\",\"event\":\"ok\",\"name\":\"pqvcs-kernel::pqvcs_kernel$a::one\"}\n"
                        .to_owned()
        };
        Ok(Output {
            status,
            stdout: stdout.into_bytes(),
            stderr: Vec::new(),
        })
    };

    let _ = write_lane_evidence_with_runner_and_weights(
        RunKind::DefaultWorkspace,
        None,
        None,
        Some(PartitionSpec {
            strategy: PartitionStrategy::Weighted,
            index: 1,
            total: 2,
        }),
        Some(&weights_path),
        tmp.path(),
        &[],
        true,
        &mut runner_weighted,
    )
    .unwrap();
    assert!(saw_config_override);
}

#[test]
fn shard_weights_parses_default_weight_and_optional_shard_overhead() {
    let weights = ShardWeights::parse_json(
        r#"{
            "schema_version": 1,
            "default_weight_secs": 0.125,
            "shard_overhead_secs": {
                "1": 0.0,
                "4": 12.5,
                "0": 9.0,
                "bad": 3.0
            },
            "test_weights_secs": {
                "pqvcs-cli::bin$slow::one": 5.0
            }
        }"#,
    )
    .expect("valid schema v1 manifest");

    assert_eq!(weights.default_weight_ms(), 125);
    assert_eq!(weights.shard_overhead_ms(1), 0);
    assert_eq!(weights.shard_overhead_ms(2), 0);
    assert_eq!(weights.shard_overhead_ms(4), 12_500);
    assert_eq!(weights.shard_overhead_ms(0), 0);

    // Omitting default_weight_secs and shard_overhead_secs uses safe defaults.
    let minimal = ShardWeights::parse_json(
        r#"{"schema_version": 1, "test_weights_secs": {"pqvcs-cli::bin$a::b": 1.0}}"#,
    )
    .expect("valid minimal manifest");
    assert_eq!(minimal.default_weight_ms(), DEFAULT_WEIGHT_MS);
    assert_eq!(minimal.shard_overhead_ms(1), 0);
}

#[test]
fn unlisted_executable_tests_use_default_weight_in_lpt_and_cover_every_test_once() {
    let weights = ShardWeights::parse_json(
        r#"{
            "schema_version": 1,
            "default_weight_secs": 0.5,
            "test_weights_secs": {
                "pqvcs-cli::bin$heavy::anchor": 2.0
            }
        }"#,
    )
    .expect("valid weights");

    // 1 heavy test (2.0s) + 12 unlisted executable tests (0.5s each = 6.0s) + 2 ignored tests.
    // Total executable load = 8.0s across 4 shards -> 2.0s per shard!
    let mut tests = vec![listed("pqvcs-cli::bin$heavy::anchor")];
    for i in 0..12 {
        tests.push(listed(&format!(
            "pqvcs-kernel::pqvcs_kernel$unlisted::case_{i:02}"
        )));
    }
    tests.push(listed_ignored(
        "pqvcs-kernel::pqvcs_kernel$unlisted::ignored_a",
    ));
    tests.push(listed_ignored(
        "pqvcs-kernel::pqvcs_kernel$unlisted::ignored_b",
    ));

    let shards = partition_all_shards(&tests, 4, Some(&weights));
    assert_eq!(shards.len(), 4);

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut exec_loads_ms = Vec::new();
    for shard in &shards {
        let mut load = 0u64;
        for test in shard {
            assert!(
                seen.insert(test.test_id.as_str()),
                "duplicate test {}",
                test.test_id
            );
            if !test.ignored {
                load += weights
                    .lookup_weight_ms(&test.test_id)
                    .unwrap_or_else(|| weights.default_weight_ms());
            }
        }
        exec_loads_ms.push(load);
    }

    let expected: BTreeSet<&str> = tests.iter().map(|t| t.test_id.as_str()).collect();
    assert_eq!(
        seen, expected,
        "every listed test must appear in exactly one shard"
    );
    // The shard with the 2.0s anchor should receive 0 unlisted tests while the
    // other three shards each receive 4 unlisted tests (4 * 500ms = 2000ms).
    assert_eq!(
        exec_loads_ms,
        vec![2_000, 2_000, 2_000, 2_000],
        "unlisted executable tests must balance against listed weights via default_weight_secs"
    );
}

#[test]
fn concurrency_aware_lpt_balances_threads_required_and_test_groups_across_shards() {
    let toml_cfg = r#"
[test-groups]
serial-io = { max-threads = 1 }
bounded-git = { max-threads = 2 }

[profile.default]

[[profile.default.overrides]]
filter = 'package(=pqvcs-server-sim) & test(/^(atc12_at09_real_os_fault_runner|atc12_at09_windows_history_matrix)::/)'
threads-required = 2

[profile.ci]
inherits = "default"

[[profile.ci.overrides]]
filter = 'package(=pqvcs-cli) & test(/^prop_git_export::/)'
test-group = "serial-io"

[[profile.ci.overrides]]
filter = 'package(=pqvcs-cli-git) & test(/^git_sync::/)'
test-group = "bounded-git"
"#;

    let concurrency = concurrency::NextestConcurrencyConfig::parse_toml(toml_cfg, "ci");
    assert_eq!(
        concurrency
            .resolve(
                "pqvcs-server-sim",
                "sim_recovery",
                "atc12_at09_real_os_fault_runner::case_0"
            )
            .threads_required,
        2
    );
    let serial_conc =
        concurrency.resolve("pqvcs-cli", "cli_git_integration", "prop_git_export::s0");
    assert_eq!(serial_conc.test_group.as_deref(), Some("serial-io"));
    assert_eq!(serial_conc.group_max_threads, Some(1));

    let weights = ShardWeights::parse_json(
        r#"{
            "schema_version": 1,
            "default_weight_secs": 0.05,
            "module_weights_secs": {
                "pqvcs-server-sim::atc12_at09_real_os_fault_runner": 4.0,
                "pqvcs-cli::prop_git_export": 3.0,
                "pqvcs-cli-git::git_sync": 2.0
            }
        }"#,
    )
    .expect("valid weights");

    let mut tests = Vec::new();
    // 4 multi-thread (threads-required=2) tests -> must land 1 per shard.
    for i in 0..4 {
        tests.push(listed(&format!(
            "pqvcs-server-sim::sim_recovery$atc12_at09_real_os_fault_runner::case_{i}"
        )));
    }
    // 8 serial-io (max-threads=1) tests -> must land 2 per shard.
    for i in 0..8 {
        tests.push(listed(&format!(
            "pqvcs-cli::cli_git_integration$prop_git_export::shard_{i}"
        )));
    }
    // 4 bounded-git (max-threads=2) tests -> must land 1 per shard.
    for i in 0..4 {
        tests.push(listed(&format!("pqvcs-cli-git::unit$git_sync::case_{i}")));
    }

    let shards = partition_all_shards_with_concurrency(
        &tests,
        4,
        Some(&weights),
        Some(&concurrency),
        DEFAULT_RUNNER_THREADS,
    );
    assert_eq!(shards.len(), 4);

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (idx, shard) in shards.iter().enumerate() {
        let mut mt_count = 0usize;
        let mut serial_count = 0usize;
        let mut git_count = 0usize;
        for test in shard {
            assert!(seen.insert(test.test_id.as_str()));
            if test.test_id.contains("atc12_at09_real_os_fault_runner") {
                mt_count += 1;
            } else if test.test_id.contains("prop_git_export") {
                serial_count += 1;
            } else if test.test_id.contains("git_sync") {
                git_count += 1;
            }
        }
        assert_eq!(
            mt_count, 1,
            "shard {idx} should receive exactly 1 threads-required=2 test"
        );
        assert_eq!(
            serial_count, 2,
            "shard {idx} should receive exactly 2 serial-io tests"
        );
        assert_eq!(
            git_count, 1,
            "shard {idx} should receive exactly 1 bounded-git test"
        );
    }
    assert_eq!(seen.len(), tests.len());
}

#[test]
fn workspace_nextest_toml_concurrency_rules_parse_cleanly() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let nextest_toml = manifest_dir
        .join("..")
        .join("..")
        .join(".config")
        .join("nextest.toml");
    let ci_cfg = concurrency::NextestConcurrencyConfig::load_optional(&nextest_toml, "ci");

    let real_os_kill = ci_cfg.resolve(
        "pqvcs-server-sim",
        "sim_recovery",
        "atc12_at09_real_os_fault_runner::positive_real_os_process_kill_matrix_matches_crash_oracle",
    );
    assert_eq!(real_os_kill.threads_required, 2);

    let win_cfg =
        concurrency::NextestConcurrencyConfig::load_optional(&nextest_toml, "ci-windows-shard");
    let git_prop = win_cfg.resolve(
        "pqvcs-cli",
        "cli_git_integration",
        "prop_git_export::exported_history_is_what_git_expects_shard_0",
    );
    assert_eq!(
        git_prop.test_group.as_deref(),
        Some("windows-subprocess-heavy")
    );
    assert_eq!(git_prop.group_max_threads, Some(3));
}

#[test]
fn shard_overhead_secs_shifts_work_away_from_higher_overhead_shards() {
    let weights = ShardWeights::parse_json(
        r#"{
            "schema_version": 1,
            "default_weight_secs": 0.05,
            "shard_overhead_secs": {
                "1": 10.0
            },
            "test_weights_secs": {
                "pqvcs-cli::bin$suite::t1": 4.0,
                "pqvcs-cli::bin$suite::t2": 4.0
            }
        }"#,
    )
    .expect("valid weights");

    let tests = vec![
        listed("pqvcs-cli::bin$suite::t1"),
        listed("pqvcs-cli::bin$suite::t2"),
    ];
    let shards = partition_all_shards(&tests, 2, Some(&weights));
    assert!(
        shards[0].is_empty(),
        "shard 1 with 10s overhead should stay empty while shard 2 absorbs two 4s tests"
    );
    assert_eq!(shards[1].len(), 2);
}

#[test]
fn binary_aware_grouping_keeps_small_binaries_atomic_and_splits_heavy_binaries() {
    let mut weight_entries = String::new();
    let mut tests = Vec::new();
    for idx in 0..12 {
        for t in 0..4 {
            tests.push(listed(&format!(
                "pqvcs-small-{idx:02}::bin_{idx:02}$unit::t{t}"
            )));
        }
    }
    for t in 0..8 {
        if !weight_entries.is_empty() {
            weight_entries.push(',');
        }
        weight_entries.push_str(&format!("\"pqvcs-heavy::heavy_bin$slow::t{t}\": 20.0"));
        tests.push(listed(&format!("pqvcs-heavy::heavy_bin$slow::t{t}")));
    }
    let weights_json = format!(
        "{{\"schema_version\": 1, \"default_weight_secs\": 0.1, \"test_weights_secs\": {{{weight_entries}}}}}"
    );
    let weights = ShardWeights::parse_json(&weights_json).expect("valid weights");

    let shards = partition_all_shards(&tests, 4, Some(&weights));
    assert_eq!(shards.len(), 4);

    for idx in 0..12 {
        let prefix = format!("pqvcs-small-{idx:02}::bin_{idx:02}$");
        let holding: BTreeSet<usize> = shards
            .iter()
            .enumerate()
            .filter(|(_, bucket)| bucket.iter().any(|t| t.test_id.starts_with(&prefix)))
            .map(|(s, _)| s)
            .collect();
        assert_eq!(
            holding.len(),
            1,
            "small binary {prefix} must stay atomic on 1 shard, landed on {holding:?}"
        );
    }
    let heavy_shards: BTreeSet<usize> = shards
        .iter()
        .enumerate()
        .filter(|(_, bucket)| {
            bucket
                .iter()
                .any(|t| t.test_id.starts_with("pqvcs-heavy::heavy_bin$"))
        })
        .map(|(s, _)| s)
        .collect();
    assert_eq!(
        heavy_shards.len(),
        4,
        "heavy binary must split across all 4 shards"
    );
}

#[test]
fn shard_scoped_archive_validation_accepts_subset_and_rejects_missing_required_binary() {
    let dir = crate::TempDirGuard::create("pqvcs-shard-archive-validate").expect("temp dir");
    let nextest_dir = dir.path().join("target").join("nextest");
    std::fs::create_dir_all(&nextest_dir).expect("create nextest dir");
    std::fs::write(
        nextest_dir.join("binaries-metadata.json"),
        r#"{"rust-binaries":{"pqvcs-kernel::pqvcs_kernel":{"binary-id":"pqvcs-kernel::pqvcs_kernel","binary-name":"pqvcs_kernel","binary-path":"target/debug/deps/pqvcs_kernel"}}}"#,
    )
    .expect("write metadata");

    let list_path = dir.path().join("list.json");
    std::fs::write(
        &list_path,
        r#"{
            "test-count": 2,
            "rust-suites": {
                "pqvcs-kernel::pqvcs_kernel": {
                    "package-name": "pqvcs-kernel",
                    "binary-name": "pqvcs_kernel",
                    "status": "listed",
                    "testcases": { "unit::a": { "ignored": false, "filter-match": { "status": "matches" } } }
                },
                "pqvcs-cli::cli_bin": {
                    "package-name": "pqvcs-cli",
                    "binary-name": "cli_bin",
                    "status": "listed",
                    "testcases": { "unit::b": { "ignored": false, "filter-match": { "status": "matches" } } }
                }
            }
        }"#,
    )
    .expect("write list json");

    let plan = pqvcs_server_qualification::feature_qualification::m4_feature_qualification_ref()
        .expect("canonical qualification")
        .plan(pqvcs_server_qualification::feature_qualification::RunKind::DefaultWorkspace)
        .expect("default workspace plan");
    let precomputed =
        crate::test_list::load_precomputed_test_list(&list_path, plan).expect("load list");

    let only_kernel: BTreeSet<String> = ["pqvcs-kernel::pqvcs_kernel".to_owned()].into();
    crate::test_list::validate_precomputed_list_against_archive(
        &precomputed,
        dir.path(),
        Some(&only_kernel),
    )
    .expect("partitioned shard archive with required binary must pass");

    let missing_cli: BTreeSet<String> = ["pqvcs-cli::cli_bin".to_owned()].into();
    let err = crate::test_list::validate_precomputed_list_against_archive(
        &precomputed,
        dir.path(),
        Some(&missing_cli),
    )
    .expect_err("shard archive missing required binary must fail closed");
    assert!(
        err.to_string().contains("pqvcs-cli::cli_bin"),
        "unexpected error: {err}"
    );
}

#[test]
fn affinity_capped_splitting_bounds_heavy_binary_fanout_and_preserves_balance() {
    let mut weight_entries = Vec::new();
    let mut tests = Vec::new();
    for i in 0..12 {
        let id = format!("pqvcs-heavy::h$s::t{i}");
        weight_entries.push(format!("\"{id}\": 4.0"));
        tests.push(listed(&id));
    }
    for i in 0..6 {
        let id = format!("pqvcs-med::m$s::m{i}");
        weight_entries.push(format!("\"{id}\": 1.0"));
        tests.push(listed(&id));
    }
    for b in 0..6 {
        for i in 0..3 {
            let id = format!("pqvcs-light-{b}::l$s::t{i}");
            weight_entries.push(format!("\"{id}\": 0.1"));
            tests.push(listed(&id));
        }
    }
    let json = format!(
        r#"{{"schema_version":1,"test_weights_secs":{{{}}}}}"#,
        weight_entries.join(",")
    );
    let weights = ShardWeights::parse_json(&json).expect("valid weights");
    let shards = partition_all_shards(&tests, 8, Some(&weights));
    let shards_repeat = partition_all_shards(&tests, 8, Some(&weights));
    assert_eq!(shards.len(), 8);
    for s in 0..8 {
        let a: Vec<&str> = shards[s].iter().map(|t| t.test_id.as_str()).collect();
        let b: Vec<&str> = shards_repeat[s]
            .iter()
            .map(|t| t.test_id.as_str())
            .collect();
        assert_eq!(a, b, "affinity-capped partitioning must be deterministic");
    }
    let med_shards: BTreeSet<usize> = shards
        .iter()
        .enumerate()
        .filter(|(_, s)| s.iter().any(|t| t.test_id.starts_with("pqvcs-med::m$")))
        .map(|(i, _)| i)
        .collect();
    assert!(
        (2..=5).contains(&med_shards.len()),
        "medium-heavy binary must be capped to a strict subset of 8 shards, got {med_shards:?}"
    );
    for b in 0..6 {
        let prefix = format!("pqvcs-light-{b}::l$");
        let count = shards
            .iter()
            .filter(|s| s.iter().any(|t| t.test_id.starts_with(&prefix)))
            .count();
        assert_eq!(count, 1, "light binary {b} must remain atomic on 1 shard");
    }
}
