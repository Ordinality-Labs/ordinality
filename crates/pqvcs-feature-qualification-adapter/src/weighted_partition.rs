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
        if let Some(schema) = value.get("schema_version")
            && schema.as_u64() != Some(1)
        {
            return None;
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
                if !test.ignored
                    && let Some(weight_ms) = weights.lookup_weight_ms(&test.test_id)
                {
                    weighted.push((test, weight_ms));
                    continue;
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
mod tests;
