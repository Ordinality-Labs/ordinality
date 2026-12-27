use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::PartitionStrategy;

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
    let mut runner = |args: Vec<OsString>, libtest_json: bool, _extra_env: &[(&str, &str)]| {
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
                               _extra_env: &[(&str, &str)]| {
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
