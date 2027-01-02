use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use pqvcs_server_qualification::feature_qualification::PRODUCTION_REFUSAL_TESTS;
use serde_json::{json, Value};

use super::{build_shard_plan_json, packages_for_binary_ids};

fn write_fixture_test_list(path: &Path, test_ids: &[&str]) {
    let mut suites: BTreeMap<String, (String, String, BTreeMap<String, Value>)> = BTreeMap::new();
    for test_id in test_ids {
        let (binary_id, selector) = test_id
            .split_once('$')
            .expect("canonical test_id must contain '$'");
        let (package, binary) = binary_id
            .split_once("::")
            .expect("binary_id must contain '::'");
        let entry = suites
            .entry(binary_id.to_owned())
            .or_insert_with(|| (package.to_owned(), binary.to_owned(), BTreeMap::new()));
        entry.2.insert(
            selector.to_owned(),
            json!({
                "ignored": false,
                "filter-match": { "status": "matches" },
            }),
        );
    }

    let mut rust_suites = serde_json::Map::new();
    for (binary_id, (package, binary, testcases)) in suites {
        rust_suites.insert(
            binary_id,
            json!({
                "package-name": package,
                "binary-name": binary,
                "testcases": testcases,
            }),
        );
    }

    let payload = json!({
        "test-count": test_ids.len(),
        "rust-suites": rust_suites,
    });
    fs::write(path, serde_json::to_vec(&payload).unwrap()).unwrap();
}

#[test]
fn build_shard_plan_folds_production_refusals_into_shard_1() {
    let guard = crate::TempDirGuard::create("shard-plan-refusals").unwrap();
    let list_path = guard.path().join("test-list.json");

    let mut all_tests: Vec<&str> = PRODUCTION_REFUSAL_TESTS
        .iter()
        .map(|test| test.test_id)
        .collect();
    all_tests.extend([
        "pqvcs-server-admission::pqvcs_server_admission$alpha::one",
        "pqvcs-server-core::pqvcs_server_core$beta::two",
        "pqvcs-server-core::pqvcs_server_core$gamma::three",
        "pqvcs-server-core::pqvcs_server_core$delta::four",
    ]);
    write_fixture_test_list(&list_path, &all_tests);

    let without_refusals =
        build_shard_plan_json(&list_path, None, 4, None, guard.path(), false, false).unwrap();
    let with_refusals =
        build_shard_plan_json(&list_path, None, 4, None, guard.path(), false, true).unwrap();
    let with_refusals_and_e5 =
        build_shard_plan_json(&list_path, None, 4, None, guard.path(), true, true).unwrap();

    let expected_refusal_bins: BTreeSet<String> = PRODUCTION_REFUSAL_TESTS
        .iter()
        .map(|test| test.test_id.split_once('$').unwrap().0.to_owned())
        .collect();
    let expected_refusal_pkgs: BTreeSet<String> = packages_for_binary_ids(&expected_refusal_bins)
        .into_iter()
        .collect();

    let shard1_without = &without_refusals["shards"]["1"];
    let shard1_with = &with_refusals["shards"]["1"];

    let shard1_without_bins: BTreeSet<String> = shard1_without["binary_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let shard1_with_bins: BTreeSet<String> = shard1_with["binary_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let shard1_with_pkgs: BTreeSet<String> = shard1_with["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();

    // Confirm that shard 1 did not already contain every refusal binary before folding.
    assert!(
        !expected_refusal_bins.is_subset(&shard1_without_bins),
        "fixture should distribute at least one refusal binary outside shard 1"
    );

    let expected_union: BTreeSet<String> = shard1_without_bins
        .union(&expected_refusal_bins)
        .cloned()
        .collect();
    assert_eq!(shard1_with_bins, expected_union);
    assert!(expected_refusal_pkgs.is_subset(&shard1_with_pkgs));
    assert_eq!(
        shard1_with["test_count"], shard1_without["test_count"],
        "folding ProductionRefusals binaries must preserve shard 1 DefaultWorkspace test_count"
    );

    // No separate production-refusals archive is emitted.
    assert!(with_refusals.get("extra_archives").is_none());
    let extra = with_refusals_and_e5["extra_archives"].as_object().unwrap();
    assert!(!extra.contains_key("production-refusals"));
    assert!(extra.contains_key("e5"));
}

#[test]
fn build_shard_plan_resolves_e5_binaries_from_binaries_metadata() {
    let guard = crate::TempDirGuard::create("shard-plan-e5-meta").unwrap();
    let list_path = guard.path().join("scoped-test-list.json");
    let meta_path = guard.path().join("binaries-metadata.json");

    write_fixture_test_list(
        &list_path,
        &["pqvcs-server-admission::pqvcs_server_admission$alpha::one"],
    );
    let meta_payload = json!({
        "rust-binaries": {
            "pqvcs-server-admission::pqvcs_server_admission": { "binary-path": "target/debug/deps/a" },
            "pqvcs-server-governance::pqvcs_server_governance": { "binary-path": "target/debug/deps/g" },
            "pqvcs-server-qualification::pqvcs_server_qualification": { "binary-path": "target/debug/deps/q" },
            "pqvcs-bench::pqvcs_bench": { "binary-path": "target/debug/deps/b" }
        }
    });
    fs::write(&meta_path, serde_json::to_vec(&meta_payload).unwrap()).unwrap();

    let plan = build_shard_plan_json(
        &list_path,
        Some(&meta_path),
        1,
        None,
        guard.path(),
        true,
        false,
    )
    .unwrap();

    // Scoped shard 1 only includes the scoped test list crate, not extra E5 crates.
    assert_eq!(
        plan["shards"]["1"]["packages"],
        json!(["pqvcs-server-admission"])
    );
    // E5 extra archive resolves all E5_PACKAGES test binaries from binaries-metadata.json.
    let e5 = &plan["extra_archives"]["e5"];
    assert_eq!(
        e5["binary_ids"],
        json!([
            "pqvcs-server-admission::pqvcs_server_admission",
            "pqvcs-server-governance::pqvcs_server_governance",
            "pqvcs-server-qualification::pqvcs_server_qualification"
        ])
    );
    assert_eq!(
        e5["packages"],
        json!([
            "pqvcs-server-admission",
            "pqvcs-server-governance",
            "pqvcs-server-qualification"
        ])
    );
    assert_eq!(e5["extra_bins"], json!(["ord"]));
}
