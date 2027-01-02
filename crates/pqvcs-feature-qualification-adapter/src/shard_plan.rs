use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_server_qualification::feature_qualification::{m4_feature_qualification_ref, RunKind};
use serde_json::{json, Value};

use crate::test_list::{load_precomputed_test_list, required_binary_ids_for_listing};
use crate::weighted_partition::{plan_shard, ShardWeights};
use crate::{evidence_error, io_error, AdapterError, PartitionSpec, PartitionStrategy};

const E5_PACKAGES: &[&str] = &[
    "pqvcs-server-admission",
    "pqvcs-server-concealment",
    "pqvcs-server-foundation",
    "pqvcs-server-governance",
    "pqvcs-server-hosted-lifecycle",
    "pqvcs-server-hosted-ops",
    "pqvcs-server-hosted-runtime",
    "pqvcs-server-identity",
    "pqvcs-server-ops-core",
    "pqvcs-server-ops-workflows",
    "pqvcs-server-proofs-aux",
    "pqvcs-server-proofs-change",
    "pqvcs-server-proofs-core",
    "pqvcs-server-proofs-custody",
    "pqvcs-server-proofs-witness",
    "pqvcs-server-qualification",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct DumpShardPlanArgs {
    test_list_json: PathBuf,
    binaries_metadata_json: Option<PathBuf>,
    shard_count: u32,
    shard_weights: Option<PathBuf>,
    output: PathBuf,
    include_e5: bool,
    include_production_refusals: bool,
}

fn parse_dump_shard_plan_args(args: &[String]) -> Result<DumpShardPlanArgs, AdapterError> {
    let mut test_list_json: Option<PathBuf> = None;
    let mut binaries_metadata_json: Option<PathBuf> = None;
    let mut shard_count: Option<u32> = None;
    let mut shard_weights: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut include_e5 = false;
    let mut include_production_refusals = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--dump-shard-plan" => {}
            "--test-list-json" => {
                let val = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--test-list-json requires a path".to_owned())
                })?;
                test_list_json = Some(PathBuf::from(val));
            }
            "--binaries-metadata-json" => {
                let val = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--binaries-metadata-json requires a path".to_owned())
                })?;
                binaries_metadata_json = Some(PathBuf::from(val));
            }
            "--shard-count" => {
                let val = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--shard-count requires an integer".to_owned())
                })?;
                let parsed = val.parse::<u32>().map_err(|_| {
                    AdapterError::InvalidArgs(format!("invalid --shard-count {val:?}"))
                })?;
                if parsed == 0 {
                    return Err(AdapterError::InvalidArgs(
                        "--shard-count must be >= 1".to_owned(),
                    ));
                }
                shard_count = Some(parsed);
            }
            "--shard-weights" => {
                let val = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--shard-weights requires a path".to_owned())
                })?;
                shard_weights = Some(PathBuf::from(val));
            }
            "--output" => {
                let val = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--output requires a path".to_owned())
                })?;
                output = Some(PathBuf::from(val));
            }
            "--include-e5" => include_e5 = true,
            "--include-production-refusals" => include_production_refusals = true,
            other => {
                return Err(AdapterError::InvalidArgs(format!(
                    "unexpected argument for --dump-shard-plan: {other:?}"
                )));
            }
        }
    }

    Ok(DumpShardPlanArgs {
        test_list_json: test_list_json.ok_or_else(|| {
            AdapterError::InvalidArgs("--dump-shard-plan requires --test-list-json".to_owned())
        })?,
        binaries_metadata_json,
        shard_count: shard_count.ok_or_else(|| {
            AdapterError::InvalidArgs("--dump-shard-plan requires --shard-count".to_owned())
        })?,
        shard_weights,
        output: output.ok_or_else(|| {
            AdapterError::InvalidArgs("--dump-shard-plan requires --output".to_owned())
        })?,
        include_e5,
        include_production_refusals,
    })
}

fn load_binaries_metadata_ids(path: &Path) -> Result<Vec<String>, AdapterError> {
    let raw = fs::read_to_string(path).map_err(io_error("read binaries metadata JSON"))?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|error| {
        evidence_error(
            "shard-plan",
            format!("parse binaries metadata JSON {}: {error}", path.display()),
        )
    })?;
    let rust_binaries = parsed
        .get("rust-binaries")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            evidence_error(
                "shard-plan",
                format!(
                    "binaries metadata JSON {} is missing `rust-binaries` object",
                    path.display()
                ),
            )
        })?;
    Ok(rust_binaries.keys().cloned().collect())
}

fn packages_for_binary_ids(binary_ids: &BTreeSet<String>) -> Vec<String> {
    let mut pkgs = BTreeSet::new();
    for bid in binary_ids {
        if let Some(pkg) = bid.split("::").next()
            && !pkg.is_empty()
        {
            pkgs.insert(pkg.to_owned());
        }
    }
    pkgs.into_iter().collect()
}

pub(crate) fn build_shard_plan_json(
    test_list_json: &Path,
    binaries_metadata_json: Option<&Path>,
    shard_count: u32,
    shard_weights: Option<&Path>,
    workspace_root: &Path,
    include_e5: bool,
    include_production_refusals: bool,
) -> Result<Value, AdapterError> {
    let qualification = m4_feature_qualification_ref()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    let default_plan = qualification
        .plan(RunKind::DefaultWorkspace)
        .ok_or_else(|| {
            evidence_error("qualification", "missing canonical default-workspace plan")
        })?;
    let precomputed = load_precomputed_test_list(test_list_json, default_plan)?;
    let weights = ShardWeights::load_optional(shard_weights);

    let refusal_binary_ids = if include_production_refusals {
        let refusals_plan = qualification
            .plan(RunKind::ProductionRefusals)
            .ok_or_else(|| {
                evidence_error(
                    "qualification",
                    "missing canonical production-refusals plan",
                )
            })?;
        let refusals_precomputed = load_precomputed_test_list(test_list_json, refusals_plan)?;
        required_binary_ids_for_listing(&refusals_precomputed, &refusals_precomputed.listing)
    } else {
        BTreeSet::new()
    };

    let mut shards_map: BTreeMap<String, Value> = BTreeMap::new();
    for shard_idx in 1..=shard_count {
        let spec = PartitionSpec {
            strategy: PartitionStrategy::Weighted,
            index: shard_idx,
            total: shard_count,
        };
        let assigned = plan_shard(
            &precomputed.listing,
            spec,
            weights.as_ref(),
            workspace_root,
            true,
        );
        let mut binary_ids = required_binary_ids_for_listing(&precomputed, &assigned);
        if shard_idx == 1 && !refusal_binary_ids.is_empty() {
            binary_ids.extend(refusal_binary_ids.iter().cloned());
        }
        let packages = packages_for_binary_ids(&binary_ids);
        shards_map.insert(
            shard_idx.to_string(),
            json!({
                "binary_ids": binary_ids.into_iter().collect::<Vec<_>>(),
                "packages": packages,
                "test_count": assigned.len(),
            }),
        );
    }

    let mut extra_archives: BTreeMap<String, Value> = BTreeMap::new();

    if include_e5 {
        let e5_pkg_set: BTreeSet<&str> = E5_PACKAGES.iter().copied().collect();
        let mut e5_binary_ids = BTreeSet::new();
        if let Some(meta_path) = binaries_metadata_json {
            for binary_id in load_binaries_metadata_ids(meta_path)? {
                let pkg = binary_id.split("::").next().unwrap_or(binary_id.as_str());
                if e5_pkg_set.contains(pkg) {
                    e5_binary_ids.insert(binary_id);
                }
            }
        } else {
            for binary_id in precomputed.suites.keys() {
                let pkg = binary_id.split("::").next().unwrap_or(binary_id.as_str());
                if e5_pkg_set.contains(pkg) {
                    e5_binary_ids.insert(binary_id.clone());
                }
            }
        }
        let packages = packages_for_binary_ids(&e5_binary_ids);
        extra_archives.insert(
            "e5".to_owned(),
            json!({
                "output_filename": "linux-e5-nextest-archive.tar.zst",
                "binary_ids": e5_binary_ids.into_iter().collect::<Vec<_>>(),
                "packages": packages,
                "extra_bins": ["ord"],
            }),
        );
    }

    let mut root = json!({
        "schema_version": 1,
        "platform": "linux",
        "shard_count": shard_count,
        "shards": shards_map,
    });
    if !extra_archives.is_empty()
        && let Some(obj) = root.as_object_mut()
    {
        obj.insert("extra_archives".to_owned(), json!(extra_archives));
    }
    Ok(root)
}

/// Dump a weighted Linux shard plan JSON for archive partitioning.
pub fn dump_shard_plan_cli(args: &[String]) -> Result<PathBuf, AdapterError> {
    let parsed = parse_dump_shard_plan_args(args)?;
    let workspace_root = std::env::current_dir().map_err(io_error("resolve workspace root"))?;
    let plan = build_shard_plan_json(
        &parsed.test_list_json,
        parsed.binaries_metadata_json.as_deref(),
        parsed.shard_count,
        parsed.shard_weights.as_deref(),
        &workspace_root,
        parsed.include_e5,
        parsed.include_production_refusals,
    )?;
    if let Some(parent) = parsed.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(io_error("create shard plan output directory"))?;
    }
    let rendered = serde_json::to_string_pretty(&plan)
        .map_err(|error| evidence_error("shard-plan", format!("serialize shard plan: {error}")))?;
    fs::write(&parsed.output, format!("{rendered}\n"))
        .map_err(io_error("write shard plan JSON"))?;
    Ok(parsed.output)
}

pub(crate) struct PreparedWeightedShard {
    pub(crate) config_guard: Option<crate::TempDirGuard>,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) effective_partition: Option<PartitionSpec>,
    pub(crate) skip_empty: bool,
    pub(crate) required_archive_bins: Option<BTreeSet<String>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_weighted_shard_run(
    kind: RunKind,
    partition: Option<PartitionSpec>,
    shard_weights: Option<&Path>,
    archive: Option<crate::ArchiveSource<'_>>,
    listing: &[crate::OwnedListedTest],
    precomputed: Option<&crate::test_list::PrecomputedTestList>,
    ci_profile: bool,
) -> Result<PreparedWeightedShard, AdapterError> {
    let mut prepared = PreparedWeightedShard {
        config_guard: None,
        config_path: None,
        effective_partition: partition,
        skip_empty: false,
        required_archive_bins: None,
    };
    if let Some(spec) = partition
        && spec.strategy == PartitionStrategy::Weighted
    {
        if let Some(weights) = ShardWeights::load_optional(shard_weights) {
            let workspace_root = match archive {
                Some(
                    crate::ArchiveSource::Extract { workspace_root, .. }
                    | crate::ArchiveSource::Extracted { workspace_root, .. },
                ) => workspace_root.to_path_buf(),
                None => std::env::current_dir().map_err(io_error("resolve workspace root"))?,
            };
            let assigned = plan_shard(listing, spec, Some(&weights), &workspace_root, ci_profile);
            if let Some(pre) = precomputed {
                prepared.required_archive_bins =
                    Some(required_binary_ids_for_listing(pre, &assigned));
            }
            if assigned.is_empty() {
                prepared.skip_empty = true;
            } else {
                let guard = crate::TempDirGuard::create("pqvcs-weighted-shard-config")?;
                let config_path = guard.path().join("nextest-weighted-shard.toml");
                crate::weighted_partition::write_weighted_nextest_config(
                    &config_path,
                    &workspace_root,
                    ci_profile,
                    &assigned,
                )?;
                prepared.config_path = Some(config_path);
                prepared.config_guard = Some(guard);
                prepared.effective_partition = None;
            }
        } else {
            prepared.effective_partition = Some(PartitionSpec {
                strategy: PartitionStrategy::Hash,
                index: spec.index,
                total: spec.total,
            });
        }
    } else if kind == RunKind::ProductionRefusals
        && let Some(pre) = precomputed
    {
        prepared.required_archive_bins = Some(required_binary_ids_for_listing(pre, listing));
    }
    Ok(prepared)
}

#[cfg(test)]
mod tests;
