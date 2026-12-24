use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::{io_error, AdapterError, OwnedListedTest, PartitionSpec};

/// Loaded duration weights (in milliseconds) for greedy weighted sharding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShardWeights {
    test_weights_ms: BTreeMap<String, u64>,
    module_weights_ms: BTreeMap<String, u64>,
    binary_weights_ms: BTreeMap<String, u64>,
}

fn seconds_to_ms(value: &Value) -> Option<u64> {
    let secs = value.as_f64()?;
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    let ms = (secs * 1000.0).round();
    if !ms.is_finite() || ms < 1.0 {
        return Some(1);
    }
    Some(ms.min(u64::MAX as f64) as u64)
}

fn parse_weight_map(root: &Value, key: &str) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    let Some(obj) = root.get(key).and_then(Value::as_object) else {
        return map;
    };
    for (entry_key, entry_val) in obj {
        if let Some(ms) = seconds_to_ms(entry_val) {
            map.insert(entry_key.clone(), ms);
        }
    }
    map
}

impl ShardWeights {
    /// Parse a JSON timing weights manifest. Returns `None` on malformed JSON,
    /// unsupported `schema_version`, or if no usable weights are present, so
    /// callers degrade cleanly to deterministic hash partitioning.
    pub(crate) fn parse_json(raw: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(raw).ok()?;
        if let Some(schema) = value.get("schema_version") {
            if schema.as_u64() != Some(1) {
                return None;
            }
        }
        let weights = Self {
            test_weights_ms: parse_weight_map(&value, "test_weights_secs"),
            module_weights_ms: parse_weight_map(&value, "module_weights_secs"),
            binary_weights_ms: parse_weight_map(&value, "binary_weights_secs"),
        };
        if weights.is_empty() {
            None
        } else {
            Some(weights)
        }
    }

    /// Load a JSON timing weights manifest from disk. Missing, unreadable,
    /// malformed, or empty files degrade cleanly to `None`.
    pub(crate) fn load_optional(path: Option<&Path>) -> Option<Self> {
        let path = path?;
        let raw = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => {
                eprintln!(
                    "note: shard weights file {} unavailable ({err}); falling back to deterministic hash partitioning",
                    path.display()
                );
                return None;
            }
        };
        match Self::parse_json(&raw) {
            Some(weights) => Some(weights),
            None => {
                eprintln!(
                    "note: shard weights file {} has no usable schema_version=1 weights; falling back to deterministic hash partitioning",
                    path.display()
                );
                None
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.test_weights_ms.is_empty()
            && self.module_weights_ms.is_empty()
            && self.binary_weights_ms.is_empty()
    }

    /// Look up the measured duration weight (in milliseconds) for a canonical
    /// test ID (`package::binary$selector`). Returns `None` for unseen tests.
    pub(crate) fn lookup_weight_ms(&self, test_id: &str) -> Option<u64> {
        if let Some(&ms) = self.test_weights_ms.get(test_id) {
            return Some(ms);
        }
        let (package, binary, selector) = split_canonical_test_id(test_id)?;

        // Exact test keys compatible with JUnit / Windows manifests.
        let bin_test_key = format!("{package}::{binary}::{selector}");
        if let Some(&ms) = self.test_weights_ms.get(&bin_test_key) {
            return Some(ms);
        }
        let pkg_test_key = format!("{package}::{selector}");
        if let Some(&ms) = self.test_weights_ms.get(&pkg_test_key) {
            return Some(ms);
        }

        // Longest matching module prefix under `package::binary::mod` then `package::mod`.
        let mut prefix = selector;
        while let Some((mod_prefix, _)) = prefix.rsplit_once("::") {
            let bin_mod_key = format!("{package}::{binary}::{mod_prefix}");
            if let Some(&ms) = self.module_weights_ms.get(&bin_mod_key) {
                return Some(ms);
            }
            let pkg_mod_key = format!("{package}::{mod_prefix}");
            if let Some(&ms) = self.module_weights_ms.get(&pkg_mod_key) {
                return Some(ms);
            }
            prefix = mod_prefix;
        }

        // Binary-level and package-level weights.
        let pkg_bin_key = format!("{package}::{binary}");
        if let Some(&ms) = self.binary_weights_ms.get(&pkg_bin_key) {
            return Some(ms);
        }
        if let Some(&ms) = self.module_weights_ms.get(&pkg_bin_key) {
            return Some(ms);
        }
        if let Some(&ms) = self.binary_weights_ms.get(package) {
            return Some(ms);
        }
        if let Some(&ms) = self.module_weights_ms.get(package) {
            return Some(ms);
        }

        None
    }
}

pub(crate) fn split_canonical_test_id(test_id: &str) -> Option<(&str, &str, &str)> {
    let (binary_part, selector) = test_id.split_once('$')?;
    let (package, binary) = binary_part.split_once("::")?;
    Some((package, binary, selector))
}

/// Deterministic FNV-1a 64-bit hash used for unseen-test fallback partitioning.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub(crate) fn deterministic_shard_bucket(test_id: &str, total: u32) -> usize {
    debug_assert!(total > 0);
    (fnv1a_64(test_id.as_bytes()) % u64::from(total)) as usize
}

/// Partition `listing` across `total` shards (0-indexed in the returned Vec).
///
/// Weighted executable tests are assigned greedily in descending duration order
/// (Longest Processing Time) to the shard with the lowest accumulated weight
/// (breaking ties by lowest shard index). Tests missing from `weights` (as well
/// as compile-time ignored tests) are assigned via deterministic FNV-1a hash
/// fallback so every listed test lands on exactly one shard.
pub(crate) fn partition_all_shards<'a>(
    listing: &'a [OwnedListedTest],
    total: u32,
    weights: Option<&ShardWeights>,
) -> Vec<Vec<&'a OwnedListedTest>> {
    let shard_count = usize::try_from(total).expect("shard total fits in usize");
    assert!(shard_count > 0, "partition total must be positive");
    let mut buckets: Vec<Vec<&'a OwnedListedTest>> = vec![Vec::new(); shard_count];

    match weights {
        None => {
            for test in listing {
                let bucket = deterministic_shard_bucket(&test.test_id, total);
                buckets[bucket].push(test);
            }
        }
        Some(weights) if weights.is_empty() => {
            for test in listing {
                let bucket = deterministic_shard_bucket(&test.test_id, total);
                buckets[bucket].push(test);
            }
        }
        Some(weights) => {
            let mut weighted: Vec<(&'a OwnedListedTest, u64)> = Vec::new();
            let mut unseen: Vec<&'a OwnedListedTest> = Vec::new();

            for test in listing {
                if !test.ignored {
                    if let Some(weight_ms) = weights.lookup_weight_ms(&test.test_id) {
                        weighted.push((test, weight_ms));
                        continue;
                    }
                }
                unseen.push(test);
            }

            // Deterministic LPT order: heaviest first, then canonical test_id ascending.
            weighted.sort_by(|(left_test, left_w), (right_test, right_w)| {
                right_w
                    .cmp(left_w)
                    .then_with(|| left_test.test_id.cmp(&right_test.test_id))
            });

            let mut shard_loads: Vec<u64> = vec![0; shard_count];
            for (test, weight_ms) in weighted {
                let mut best_shard = 0usize;
                let mut best_load = shard_loads[0];
                for (shard_idx, &load) in shard_loads.iter().enumerate().skip(1) {
                    if load < best_load {
                        best_load = load;
                        best_shard = shard_idx;
                    }
                }
                shard_loads[best_shard] = shard_loads[best_shard].saturating_add(weight_ms);
                buckets[best_shard].push(test);
            }

            for test in unseen {
                let bucket = deterministic_shard_bucket(&test.test_id, total);
                buckets[bucket].push(test);
            }
        }
    }

    for bucket in &mut buckets {
        bucket.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    }
    buckets
}

/// Return the deterministically ordered list of tests assigned to `spec.index`
/// (1-based) out of `spec.total`.
pub(crate) fn plan_weighted_shard<'a>(
    listing: &'a [OwnedListedTest],
    spec: PartitionSpec,
    weights: Option<&ShardWeights>,
) -> Vec<&'a OwnedListedTest> {
    let mut all = partition_all_shards(listing, spec.total, weights);
    let idx = usize::try_from(spec.index - 1).expect("shard index fits in usize");
    all.swap_remove(idx)
}

fn escape_nextest_exact_matcher(value: &str) -> String {
    value.replace('\\', "\\\\").replace(')', "\\)")
}

fn escape_toml_basic_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Render a nextest filterset expression matching exactly `assigned` tests.
pub(crate) fn build_nextest_filterset(assigned: &[&OwnedListedTest]) -> String {
    if assigned.is_empty() {
        return "none()".to_owned();
    }

    let mut by_binary: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for test in assigned {
        if let Some((package, binary, selector)) = split_canonical_test_id(&test.test_id) {
            by_binary
                .entry((package, binary))
                .or_default()
                .push(selector);
        }
    }

    let mut clauses = Vec::with_capacity(by_binary.len());
    for ((package, binary), mut selectors) in by_binary {
        selectors.sort_unstable();
        selectors.dedup();
        let pkg_esc = escape_nextest_exact_matcher(package);
        let bin_esc = escape_nextest_exact_matcher(binary);
        let tests_expr = selectors
            .into_iter()
            .map(|sel| format!("test(={})", escape_nextest_exact_matcher(sel)))
            .collect::<Vec<_>>()
            .join(" | ");
        clauses.push(format!(
            "(package(={pkg_esc}) & binary(={bin_esc}) & ({tests_expr}))"
        ));
    }

    if clauses.is_empty() {
        "none()".to_owned()
    } else {
        clauses.join(" | ")
    }
}

pub(crate) const WEIGHTED_SHARD_PROFILE_NAME: &str = "ci-weighted-shard";

/// Write a temporary nextest TOML config file inheriting from `ci` or `default`
/// with `default-filter` set to the exact tests assigned to this weighted shard.
pub(crate) fn write_weighted_nextest_config(
    output_path: &Path,
    workspace_root: &Path,
    ci_profile: bool,
    assigned: &[&OwnedListedTest],
) -> Result<(), AdapterError> {
    let base_config_path = workspace_root.join(".config").join("nextest.toml");
    let base_config = fs::read_to_string(&base_config_path).unwrap_or_default();
    let filter_expr = build_nextest_filterset(assigned);
    let escaped_filter = escape_toml_basic_string(&filter_expr);
    let parent_profile = if ci_profile { "ci" } else { "default" };
    let mut rendered = base_config;
    if !rendered.is_empty() && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    rendered.push_str(&format!(
        "\n[profile.{WEIGHTED_SHARD_PROFILE_NAME}]\ninherits = \"{parent_profile}\"\ndefault-filter = \"{escaped_filter}\"\n"
    ));
    fs::write(output_path, rendered).map_err(io_error("write weighted shard nextest configuration"))
}

#[cfg(test)]
mod tests {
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
        assert!(
            ShardWeights::load_optional(Some(Path::new("/nonexistent/weights.json"))).is_none()
        );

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
        use crate::{
            parse_cli_args, write_lane_evidence_with_runner_and_weights, CliCommand, RunKind,
        };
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
}
