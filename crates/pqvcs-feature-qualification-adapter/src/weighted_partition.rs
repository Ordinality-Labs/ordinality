use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::{io_error, AdapterError, OwnedListedTest, PartitionSpec};

pub(crate) mod concurrency;

use concurrency::{NextestConcurrencyConfig, TestConcurrency};

/// Default fallback duration weight (50 ms = 0.05 s) for unlisted executable
/// tests when a manifest omits `default_weight_secs`.
pub(crate) const DEFAULT_WEIGHT_MS: u64 = 50;

/// Deterministic per-shard runner slot count used when modeling concurrent
/// execution across `threads-required` and `[test-groups]` limits.
pub(crate) const DEFAULT_RUNNER_THREADS: usize = 4;

/// Loaded duration weights (in milliseconds) for concurrency-aware LPT sharding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShardWeights {
    default_weight_ms: u64,
    shard_overhead_ms: BTreeMap<u32, u64>,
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

fn non_negative_seconds_to_ms(value: &Value) -> Option<u64> {
    let secs = value.as_f64()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    let ms = (secs * 1000.0).round();
    if !ms.is_finite() || ms < 0.0 {
        return Some(0);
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

fn parse_shard_overhead_map(root: &Value) -> BTreeMap<u32, u64> {
    let mut map = BTreeMap::new();
    let Some(obj) = root.get("shard_overhead_secs").and_then(Value::as_object) else {
        return map;
    };
    for (entry_key, entry_val) in obj {
        if let Ok(shard_idx) = entry_key.parse::<u32>()
            && shard_idx >= 1
            && let Some(ms) = non_negative_seconds_to_ms(entry_val)
        {
            map.insert(shard_idx, ms);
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
        let default_weight_ms = value
            .get("default_weight_secs")
            .and_then(seconds_to_ms)
            .unwrap_or(DEFAULT_WEIGHT_MS);
        let weights = Self {
            default_weight_ms,
            shard_overhead_ms: parse_shard_overhead_map(&value),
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

    pub(crate) fn default_weight_ms(&self) -> u64 {
        self.default_weight_ms
    }

    pub(crate) fn shard_overhead_ms(&self, shard_index_1based: u32) -> u64 {
        self.shard_overhead_ms
            .get(&shard_index_1based)
            .copied()
            .unwrap_or(0)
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

/// Deterministic FNV-1a 64-bit hash used for equal-load tie-breaking and
/// fallback partitioning.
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

struct ShardSimState {
    overhead_ms: u64,
    global_slots: Vec<u64>,
    group_slots: BTreeMap<String, Vec<u64>>,
    group_work: BTreeMap<String, u64>,
    multi_thread_work: u64,
    work_makespan: u64,
    total_work: u64,
}

impl ShardSimState {
    fn new(overhead_ms: u64, runner_threads: usize, test_groups: &BTreeMap<String, usize>) -> Self {
        let mut group_slots = BTreeMap::new();
        let mut group_work = BTreeMap::new();
        for (name, &limit) in test_groups {
            group_slots.insert(name.clone(), vec![0; limit.max(1)]);
            group_work.insert(name.clone(), 0);
        }
        Self {
            overhead_ms,
            global_slots: vec![0; runner_threads.max(1)],
            group_slots,
            group_work,
            multi_thread_work: 0,
            work_makespan: 0,
            total_work: 0,
        }
    }

    fn makespan(&self) -> u64 {
        self.overhead_ms.saturating_add(self.work_makespan)
    }
}

/// Return the indices of the `k` earliest-finishing slots and the maximum
/// completion time among those `k` slots (i.e., the earliest time all `k`
/// slots are simultaneously available).
fn earliest_k_slots(slots: &[u64], k: usize) -> (Vec<usize>, u64) {
    let take = k.clamp(1, slots.len());
    let mut indexed: Vec<(usize, u64)> = slots.iter().copied().enumerate().collect();
    indexed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let chosen: Vec<usize> = indexed.iter().take(take).map(|(idx, _)| *idx).collect();
    let start_time = indexed[take - 1].1;
    (chosen, start_time)
}

struct PlannedTest<'a> {
    test: &'a OwnedListedTest,
    weight_ms: u64,
    concurrency: TestConcurrency,
    preferred_shard: usize,
}

/// Partition `listing` across `total` shards (0-indexed in the returned Vec)
/// using concurrency-aware Longest Processing Time bin-packing.
///
/// Every executable (non-ignored) test is packed with its measured weight from
/// `weights` or `weights.default_weight_ms()` when unlisted. Concurrency rules
/// (`threads-required` and `[test-groups]` `max-threads`) from `concurrency`
/// are modeled per shard so multi-thread and concurrency-limited tests spread
/// evenly across shards, with deterministic FNV-1a hash tie-breaking only on
/// equal loads. Compile-time ignored tests are assigned via FNV-1a hash so
/// every listed test lands on exactly one shard without distorting active load.
pub(crate) fn partition_all_shards_with_concurrency<'a>(
    listing: &'a [OwnedListedTest],
    total: u32,
    weights: Option<&ShardWeights>,
    concurrency: Option<&NextestConcurrencyConfig>,
    runner_threads: usize,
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
            let empty_groups = BTreeMap::new();
            let groups_map =
                concurrency.map_or(&empty_groups, NextestConcurrencyConfig::test_groups);
            let effective_threads = runner_threads.max(1);

            let mut states: Vec<ShardSimState> = (0..shard_count)
                .map(|idx| {
                    let overhead = weights.shard_overhead_ms(
                        u32::try_from(idx + 1).expect("shard index fits in u32"),
                    );
                    ShardSimState::new(overhead, effective_threads, groups_map)
                })
                .collect();

            let mut global_max_makespan = states
                .iter()
                .map(ShardSimState::makespan)
                .max()
                .unwrap_or(0);

            let mut by_binary: BTreeMap<String, Vec<PlannedTest<'a>>> = BTreeMap::new();
            let mut ignored: Vec<&'a OwnedListedTest> = Vec::new();
            let mut total_runnable_ms: u64 = 0;

            for test in listing {
                if test.ignored {
                    ignored.push(test);
                    continue;
                }
                let weight_ms = weights
                    .lookup_weight_ms(&test.test_id)
                    .unwrap_or_else(|| weights.default_weight_ms());
                let (bin_key, test_conc) = split_canonical_test_id(&test.test_id)
                    .map(|(pkg, bin, sel)| {
                        let conc = concurrency
                            .map(|cfg| cfg.resolve(pkg, bin, sel))
                            .unwrap_or_default();
                        (format!("{pkg}::{bin}"), conc)
                    })
                    .unwrap_or_else(|| (test.test_id.clone(), TestConcurrency::default()));
                total_runnable_ms = total_runnable_ms.saturating_add(weight_ms);
                by_binary.entry(bin_key).or_default().push(PlannedTest {
                    test,
                    weight_ms,
                    concurrency: test_conc,
                    preferred_shard: deterministic_shard_bucket(&test.test_id, total),
                });
            }

            let target_chunk_ms = if shard_count > 1 {
                (total_runnable_ms / ((5 * shard_count) as u64)).max(1)
            } else {
                total_runnable_ms.max(1)
            };
            let multi_binary = by_binary.len() > 1;
            let mut planned_load: Vec<u64> = states
                .iter()
                .map(|st| {
                    st.overhead_ms
                        .saturating_mul(effective_threads as u64)
                        .saturating_add(st.total_work)
                })
                .collect();
            let all_shards: Vec<usize> = (0..shard_count).collect();

            struct ScheduleUnit<'a> {
                total_weight_ms: u64,
                max_threads: usize,
                min_group_limit: usize,
                sort_key: String,
                preferred_shard: usize,
                affinity_shards: Vec<usize>,
                items: Vec<PlannedTest<'a>>,
            }

            let mut ranked_bins: Vec<(String, u64, Vec<PlannedTest<'a>>)> = by_binary
                .into_iter()
                .map(|(bin_key, items)| {
                    let bin_weight = items
                        .iter()
                        .fold(0u64, |acc, item| acc.saturating_add(item.weight_ms));
                    (bin_key, bin_weight, items)
                })
                .collect();
            ranked_bins
                .sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));

            let mut units: Vec<ScheduleUnit<'a>> = Vec::new();
            for (bin_key, bin_weight, mut items) in ranked_bins {
                items.sort_by(|left, right| {
                    right
                        .weight_ms
                        .cmp(&left.weight_ms)
                        .then_with(|| {
                            right
                                .concurrency
                                .threads_required
                                .cmp(&left.concurrency.threads_required)
                        })
                        .then_with(|| {
                            let left_lim = left
                                .concurrency
                                .group_max_threads
                                .unwrap_or(effective_threads);
                            let right_lim = right
                                .concurrency
                                .group_max_threads
                                .unwrap_or(effective_threads);
                            left_lim.cmp(&right_lim)
                        })
                        .then_with(|| left.test.test_id.cmp(&right.test.test_id))
                });
                let k = if !multi_binary && shard_count > 1 {
                    shard_count
                } else {
                    usize::try_from(bin_weight.div_ceil(target_chunk_ms))
                        .unwrap_or(shard_count)
                        .clamp(1, shard_count)
                };
                let mut ordered: Vec<usize> = (0..shard_count).collect();
                ordered.sort_by_key(|&s| (planned_load[s], s));
                if k <= 1 {
                    planned_load[ordered[0]] = planned_load[ordered[0]].saturating_add(bin_weight);
                    let max_threads = items
                        .iter()
                        .map(|item| item.concurrency.threads_required)
                        .max()
                        .unwrap_or(1);
                    let min_group_limit = items
                        .iter()
                        .map(|item| {
                            item.concurrency
                                .group_max_threads
                                .unwrap_or(effective_threads)
                        })
                        .min()
                        .unwrap_or(effective_threads);
                    let preferred = deterministic_shard_bucket(&bin_key, total);
                    units.push(ScheduleUnit {
                        total_weight_ms: bin_weight,
                        max_threads,
                        min_group_limit,
                        sort_key: bin_key,
                        preferred_shard: preferred,
                        affinity_shards: all_shards.clone(),
                        items,
                    });
                } else {
                    let mut aff: Vec<usize> = ordered.into_iter().take(k).collect();
                    aff.sort_unstable();
                    let per_shard = bin_weight / (k as u64);
                    for &s in &aff {
                        planned_load[s] = planned_load[s].saturating_add(per_shard);
                    }
                    for item in items {
                        let group_lim = item
                            .concurrency
                            .group_max_threads
                            .unwrap_or(effective_threads);
                        units.push(ScheduleUnit {
                            total_weight_ms: item.weight_ms,
                            max_threads: item.concurrency.threads_required,
                            min_group_limit: group_lim,
                            sort_key: item.test.test_id.clone(),
                            preferred_shard: item.preferred_shard,
                            affinity_shards: aff.clone(),
                            items: vec![item],
                        });
                    }
                }
            }

            units.sort_by(|left, right| {
                right
                    .total_weight_ms
                    .cmp(&left.total_weight_ms)
                    .then_with(|| right.max_threads.cmp(&left.max_threads))
                    .then_with(|| left.min_group_limit.cmp(&right.min_group_limit))
                    .then_with(|| left.sort_key.cmp(&right.sort_key))
            });

            let mut binary_shards: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for unit in units {
                let mut best_shard = unit.affinity_shards[0];
                let mut best_key = (u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, usize::MAX);
                let mut best_state: Option<ShardSimState> = None;

                for &shard_idx in &unit.affinity_shards {
                    let state = &states[shard_idx];
                    let mut sim = ShardSimState {
                        overhead_ms: state.overhead_ms,
                        global_slots: state.global_slots.clone(),
                        group_slots: state.group_slots.clone(),
                        group_work: state.group_work.clone(),
                        multi_thread_work: state.multi_thread_work,
                        work_makespan: state.work_makespan,
                        total_work: state.total_work,
                    };
                    let mut max_cand_group_work = 0u64;
                    let mut any_multi_thread = false;
                    for entry in &unit.items {
                        let threads_needed = entry
                            .concurrency
                            .threads_required
                            .clamp(1, effective_threads);
                        let group_name = entry.concurrency.test_group.as_deref();
                        let is_multi_thread = entry.concurrency.threads_required > 1;
                        let weighted_slots = entry.weight_ms.saturating_mul(threads_needed as u64);
                        let (g_idxs, g_start) = earliest_k_slots(&sim.global_slots, threads_needed);
                        let (grp_idxs, start_time) = if let Some(g_name) = group_name
                            && let Some(grp_slots) = sim.group_slots.get(g_name)
                        {
                            let grp_take = threads_needed.clamp(1, grp_slots.len());
                            let (idxs, grp_start) = earliest_k_slots(grp_slots, grp_take);
                            (idxs, g_start.max(grp_start))
                        } else {
                            (Vec::new(), g_start)
                        };
                        let finish_time = start_time.saturating_add(entry.weight_ms);
                        for idx in g_idxs {
                            sim.global_slots[idx] = finish_time;
                        }
                        if let Some(g_name) = group_name
                            && let Some(grp_slots) = sim.group_slots.get_mut(g_name)
                        {
                            for idx in grp_idxs {
                                grp_slots[idx] = finish_time;
                            }
                            if let Some(work) = sim.group_work.get_mut(g_name) {
                                *work = work.saturating_add(entry.weight_ms);
                                max_cand_group_work = max_cand_group_work.max(*work);
                            }
                        }
                        if is_multi_thread {
                            any_multi_thread = true;
                            sim.multi_thread_work =
                                sim.multi_thread_work.saturating_add(entry.weight_ms);
                        }
                        sim.work_makespan = sim.work_makespan.max(finish_time);
                        sim.total_work = sim.total_work.saturating_add(weighted_slots);
                    }

                    let cand_makespan = sim.makespan();
                    let cand_peak = global_max_makespan.max(cand_makespan);
                    let cand_multi_thread_work = if any_multi_thread {
                        sim.multi_thread_work
                    } else {
                        0
                    };
                    let cand_effective_work = sim
                        .overhead_ms
                        .saturating_mul(effective_threads as u64)
                        .saturating_add(sim.total_work);
                    let cand_dist = (shard_idx + shard_count - unit.preferred_shard) % shard_count;

                    let key = (
                        cand_peak,
                        max_cand_group_work,
                        cand_multi_thread_work,
                        cand_effective_work,
                        cand_makespan,
                        cand_dist,
                    );
                    if key < best_key {
                        best_key = key;
                        best_shard = shard_idx;
                        best_state = Some(sim);
                    }
                }

                if let Some(chosen) = best_state {
                    global_max_makespan = global_max_makespan.max(chosen.makespan());
                    states[best_shard] = chosen;
                }
                for entry in unit.items {
                    if let Some((pkg, bin, _)) = split_canonical_test_id(&entry.test.test_id) {
                        let owners = binary_shards.entry(format!("{pkg}::{bin}")).or_default();
                        if !owners.contains(&best_shard) {
                            owners.push(best_shard);
                        }
                    }
                    buckets[best_shard].push(entry.test);
                }
            }

            for test in ignored {
                let bucket = if let Some((pkg, bin, _)) = split_canonical_test_id(&test.test_id) {
                    let key = format!("{pkg}::{bin}");
                    if let Some(owners) = binary_shards.get(&key)
                        && !owners.is_empty()
                    {
                        let idx = (fnv1a_64(test.test_id.as_bytes()) as usize) % owners.len();
                        owners[idx]
                    } else {
                        deterministic_shard_bucket(&key, total)
                    }
                } else {
                    deterministic_shard_bucket(&test.test_id, total)
                };
                buckets[bucket].push(test);
            }
        }
    }

    for bucket in &mut buckets {
        bucket.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    }
    buckets
}

/// Partition `listing` across `total` shards without nextest concurrency rules.
#[cfg(test)]
pub(crate) fn partition_all_shards<'a>(
    listing: &'a [OwnedListedTest],
    total: u32,
    weights: Option<&ShardWeights>,
) -> Vec<Vec<&'a OwnedListedTest>> {
    partition_all_shards_with_concurrency(listing, total, weights, None, DEFAULT_RUNNER_THREADS)
}

/// Return the deterministically ordered list of tests assigned to `spec.index`
/// (1-based) out of `spec.total`, honoring optional nextest concurrency rules.
pub(crate) fn plan_weighted_shard_with_concurrency<'a>(
    listing: &'a [OwnedListedTest],
    spec: PartitionSpec,
    weights: Option<&ShardWeights>,
    concurrency: Option<&NextestConcurrencyConfig>,
) -> Vec<&'a OwnedListedTest> {
    let mut all = partition_all_shards_with_concurrency(
        listing,
        spec.total,
        weights,
        concurrency,
        DEFAULT_RUNNER_THREADS,
    );
    let idx = usize::try_from(spec.index - 1).expect("shard index fits in usize");
    all.swap_remove(idx)
}

/// Load `.config/nextest.toml` concurrency rules from `workspace_root` for the
/// active profile and plan the assigned tests for `spec`.
pub(crate) fn plan_shard<'a>(
    listing: &'a [OwnedListedTest],
    spec: PartitionSpec,
    weights: Option<&ShardWeights>,
    workspace_root: &Path,
    ci_profile: bool,
) -> Vec<&'a OwnedListedTest> {
    let parent_profile = if ci_profile { "ci" } else { "default" };
    let nextest_config_path = workspace_root.join(".config").join("nextest.toml");
    let concurrency = NextestConcurrencyConfig::load_optional(&nextest_config_path, parent_profile);
    plan_weighted_shard_with_concurrency(listing, spec, weights, Some(&concurrency))
}

/// Return the deterministically ordered list of tests assigned to `spec.index`
/// (1-based) out of `spec.total`.
#[cfg(test)]
pub(crate) fn plan_weighted_shard<'a>(
    listing: &'a [OwnedListedTest],
    spec: PartitionSpec,
    weights: Option<&ShardWeights>,
) -> Vec<&'a OwnedListedTest> {
    plan_weighted_shard_with_concurrency(listing, spec, weights, None)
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
