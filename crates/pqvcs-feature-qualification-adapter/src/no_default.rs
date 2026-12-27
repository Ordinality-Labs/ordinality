use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitStatus;

use pqvcs_server_qualification::feature_qualification::{RunKind, RunPlan};
use serde_json::{Map, Value};

use crate::commands::{lane_run_env, run_command_for_pass, target_passes, TargetPass};
use crate::test_list::{list_command_for_pass, parse_test_list};
use crate::{
    evidence_error, output_diagnostic, parse_execution_events, require_success, utf8, AdapterError,
    ArchiveSource, CargoRunner, ExecutionEvents, OwnedListedTest, PartitionSpec,
};

pub(crate) struct MergedRunOutput {
    pub(crate) exit_success: bool,
    pub(crate) exit_status: String,
    pub(crate) diagnostic: String,
    pub(crate) events: ExecutionEvents,
    pub(crate) raw_jsonl: Vec<u8>,
}

fn active_passes(plan: &RunPlan, archive: Option<ArchiveSource<'_>>) -> Vec<TargetPass> {
    if archive.is_some() {
        vec![TargetPass {
            scope: plan.package_scope,
            targets: crate::commands::target_args(plan.kind),
        }]
    } else {
        target_passes(plan.kind, plan.package_scope)
    }
}

pub(crate) fn merge_list_json_payloads(payloads: &[&str]) -> Result<Vec<u8>, AdapterError> {
    if let [single] = payloads {
        return Ok(single.as_bytes().to_vec());
    }
    let mut merged_suites = Map::new();
    let mut total_test_count: u64 = 0;
    for payload in payloads {
        let value: Value = serde_json::from_str(payload)
            .map_err(|err| evidence_error("test-list", format!("parse list json: {err}")))?;
        if let Some(count) = value.get("test-count").and_then(Value::as_u64) {
            total_test_count = total_test_count.saturating_add(count);
        }
        let suites = value
            .get("rust-suites")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                evidence_error("test-list", "missing rust-suites object during pass merge")
            })?;
        for (suite_id, suite_val) in suites {
            if merged_suites
                .insert(suite_id.clone(), suite_val.clone())
                .is_some()
            {
                return Err(evidence_error(
                    "test-list",
                    format!("duplicate test suite {suite_id} across target passes"),
                ));
            }
        }
    }
    let merged = serde_json::json!({
        "test-count": total_test_count,
        "rust-suites": merged_suites,
    });
    serde_json::to_vec(&merged)
        .map_err(|err| evidence_error("test-list", format!("serialize merged list json: {err}")))
}

pub(crate) fn merge_listed_tests(
    passes: Vec<Vec<OwnedListedTest>>,
) -> Result<Vec<OwnedListedTest>, AdapterError> {
    let mut seen = BTreeSet::new();
    let mut merged = Vec::new();
    for pass in passes {
        for item in pass {
            if !seen.insert(item.test_id.clone()) {
                return Err(evidence_error(
                    "test-list",
                    format!("duplicate test id {} across target passes", item.test_id),
                ));
            }
            merged.push(item);
        }
    }
    merged.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    Ok(merged)
}

pub(crate) fn merge_execution_events(
    passes: Vec<ExecutionEvents>,
) -> Result<ExecutionEvents, AdapterError> {
    let mut seen_outcomes = BTreeSet::new();
    let mut seen_started = BTreeSet::new();
    let mut outcomes = Vec::new();
    let mut started_test_ids = BTreeSet::new();
    for pass in passes {
        for outcome in pass.outcomes {
            if !seen_outcomes.insert(outcome.test_id.clone()) {
                return Err(evidence_error(
                    "execution",
                    format!(
                        "duplicate test outcome {} across target passes",
                        outcome.test_id
                    ),
                ));
            }
            outcomes.push(outcome);
        }
        for started in pass.started_test_ids {
            if !seen_started.insert(started.clone()) {
                return Err(evidence_error(
                    "execution",
                    format!("duplicate started test {started} across target passes"),
                ));
            }
            started_test_ids.insert(started);
        }
    }
    Ok(ExecutionEvents {
        outcomes,
        started_test_ids,
    })
}

pub(crate) fn list_lane_passes(
    plan: &RunPlan,
    selector: &str,
    context: &str,
    cargo_args: &[String],
    archive: Option<ArchiveSource<'_>>,
    runner: &mut CargoRunner<'_>,
) -> Result<(Vec<OwnedListedTest>, Vec<u8>), AdapterError> {
    let passes = active_passes(plan, archive);
    let mut parsed_passes = Vec::with_capacity(passes.len());
    let mut raw_jsons = Vec::with_capacity(passes.len());
    for pass in passes {
        let output = runner(
            list_command_for_pass(pass, plan.feature_selection, selector, cargo_args, archive),
            false,
            &[],
        )?;
        require_success(&output, "test list", context)?;
        let list_json = utf8(&output.stdout, "test-list")?;
        parsed_passes.push(parse_test_list(&list_json)?);
        raw_jsons.push(list_json);
    }
    let listing = merge_listed_tests(parsed_passes)?;
    let refs: Vec<&str> = raw_jsons.iter().map(String::as_str).collect();
    let merged_raw = merge_list_json_payloads(&refs)?;
    Ok((listing, merged_raw))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_lane_passes(
    plan: &RunPlan,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    partition: Option<PartitionSpec>,
    config_override: Option<(&Path, &str)>,
    runner: &mut CargoRunner<'_>,
) -> Result<MergedRunOutput, AdapterError> {
    let kind: RunKind = plan.kind;
    let passes = active_passes(plan, archive);
    let mut exit_success = true;
    let mut last_status = String::from("exit status: 0");
    let mut failing_status: Option<String> = None;
    let mut diagnostics = Vec::new();
    let mut event_passes = Vec::with_capacity(passes.len());
    let mut raw_jsonl = Vec::new();

    for pass in passes {
        let output = runner(
            run_command_for_pass(
                kind,
                pass,
                plan.feature_selection,
                selector,
                cargo_args,
                ci_profile,
                archive,
                partition,
                config_override,
            ),
            true,
            lane_run_env(kind, ci_profile),
        )?;
        let status: ExitStatus = output.status;
        last_status = status.to_string();
        if !status.success() {
            exit_success = false;
            if failing_status.is_none() {
                failing_status = Some(last_status.clone());
            }
        }
        let diag = output_diagnostic(&output);
        if !diag.is_empty() {
            diagnostics.push(diag);
        }
        if !output.stdout.is_empty() {
            if !raw_jsonl.is_empty() && !raw_jsonl.ends_with(b"\n") {
                raw_jsonl.push(b'\n');
            }
            raw_jsonl.extend_from_slice(&output.stdout);
        }
        let run_json = utf8(&output.stdout, "execution")?;
        event_passes.push(parse_execution_events(&run_json)?);
    }

    let events = merge_execution_events(event_passes)?;
    Ok(MergedRunOutput {
        exit_success,
        exit_status: failing_status.unwrap_or(last_status),
        diagnostic: diagnostics.join("\n"),
        events,
        raw_jsonl,
    })
}

#[cfg(test)]
pub(crate) fn assert_no_default_split_calls(lib_calls: &[&[String]], test_calls: &[&[String]]) {
    let has_flag = |c: &[String], k: &str, v: &str| c.windows(2).any(|w| w[0] == k && w[1] == v);
    for call in lib_calls {
        assert!(!call.iter().any(|a| a == "--workspace"));
        assert!(call.iter().any(|a| a == "--no-default-features"));
        assert!(call.iter().any(|a| a == "--lib"));
        assert!(!call.iter().any(|a| a == "--test"));
        for pkg in crate::commands::NO_DEFAULT_LIB_PACKAGES {
            assert!(has_flag(call, "-p", pkg), "missing {pkg} in {call:?}");
        }
        assert!(!has_flag(call, "-p", "pqvcs-kernel"));
        assert!(!has_flag(call, "-p", "pqvcs-cli-git"));
    }
    for call in test_calls {
        assert!(!call.iter().any(|a| a == "--workspace"));
        assert!(call.iter().any(|a| a == "--no-default-features"));
        assert!(!call.iter().any(|a| a == "--lib"));
        for pkg in crate::commands::NO_DEFAULT_TEST_PACKAGES {
            assert!(has_flag(call, "-p", pkg), "missing {pkg} in {call:?}");
        }
        for target in ["integration", "unit", "unit_backend", "backend_integration"] {
            assert!(has_flag(call, "--test", target));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use pqvcs_server_qualification::feature_qualification::{
        feature_qualification_plan, OutcomeStatus, PackageScope, RunKind,
    };

    use super::{merge_execution_events, merge_list_json_payloads, merge_listed_tests};
    use crate::commands::{
        target_passes, NO_DEFAULT_LIB_PACKAGES, NO_DEFAULT_LIB_TARGETS, NO_DEFAULT_TEST_PACKAGES,
        NO_DEFAULT_TEST_TARGETS,
    };
    use crate::{ExecutionEvents, OwnedListedTest, OwnedOutcome};

    #[test]
    fn no_default_split_passes_cover_exact_interim_package_set() {
        let plan = feature_qualification_plan()
            .into_iter()
            .find(|plan| plan.kind == RunKind::NoDefaultBackend)
            .expect("NoDefaultBackend plan");
        let PackageScope::Packages(expected_packages) = plan.package_scope else {
            panic!("expected closed package set for NoDefaultBackend");
        };
        let expected: BTreeSet<&str> = expected_packages.iter().copied().collect();
        let lib_set: BTreeSet<&str> = NO_DEFAULT_LIB_PACKAGES.iter().copied().collect();
        let test_set: BTreeSet<&str> = NO_DEFAULT_TEST_PACKAGES.iter().copied().collect();
        let union: BTreeSet<&str> = lib_set.union(&test_set).copied().collect();

        assert_eq!(union, expected);
        assert!(
            !lib_set.contains("pqvcs-kernel"),
            "pqvcs-kernel has [lib] test = false and must not receive --lib"
        );
        assert!(
            !lib_set.contains("pqvcs-cli-git"),
            "pqvcs-cli-git has [lib] test = false and must not receive --lib"
        );

        let passes = target_passes(RunKind::NoDefaultBackend, plan.package_scope);
        assert_eq!(passes.len(), 2);
        assert_eq!(passes[0].targets, NO_DEFAULT_LIB_TARGETS);
        assert_eq!(passes[1].targets, NO_DEFAULT_TEST_TARGETS);
    }

    #[test]
    fn merge_listed_tests_sorts_disjoint_passes_and_rejects_duplicates() {
        let merged = merge_listed_tests(vec![
            vec![OwnedListedTest {
                test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                ignored: false,
            }],
            vec![OwnedListedTest {
                test_id: "pqvcs-kernel::integration$backend_golden::b".to_owned(),
                ignored: true,
            }],
        ])
        .expect("disjoint merge should succeed");
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0].test_id,
            "pqvcs-kernel::integration$backend_golden::b"
        );
        assert_eq!(merged[1].test_id, "pqvcs-sign::pqvcs_sign$backend_tests::a");

        let dup = merge_listed_tests(vec![
            vec![OwnedListedTest {
                test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                ignored: false,
            }],
            vec![OwnedListedTest {
                test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                ignored: false,
            }],
        ]);
        assert!(dup.is_err(), "duplicate listed test ID must be rejected");
    }

    #[test]
    fn merge_execution_events_rejects_duplicate_outcomes_and_started_ids() {
        let ok = merge_execution_events(vec![
            ExecutionEvents {
                outcomes: vec![OwnedOutcome {
                    test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                    status: OutcomeStatus::Passed,
                }],
                started_test_ids: BTreeSet::from([
                    "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned()
                ]),
            },
            ExecutionEvents {
                outcomes: vec![OwnedOutcome {
                    test_id: "pqvcs-cli::backend_integration$backend_ops::b".to_owned(),
                    status: OutcomeStatus::Passed,
                }],
                started_test_ids: BTreeSet::from([
                    "pqvcs-cli::backend_integration$backend_ops::b".to_owned()
                ]),
            },
        ])
        .expect("disjoint execution merge should succeed");
        assert_eq!(ok.outcomes.len(), 2);
        assert_eq!(ok.started_test_ids.len(), 2);

        let dup = merge_execution_events(vec![
            ExecutionEvents {
                outcomes: vec![OwnedOutcome {
                    test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                    status: OutcomeStatus::Passed,
                }],
                started_test_ids: BTreeSet::from([
                    "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned()
                ]),
            },
            ExecutionEvents {
                outcomes: vec![OwnedOutcome {
                    test_id: "pqvcs-sign::pqvcs_sign$backend_tests::a".to_owned(),
                    status: OutcomeStatus::Passed,
                }],
                started_test_ids: BTreeSet::new(),
            },
        ]);
        assert!(dup.is_err(), "duplicate outcome ID must be rejected");
    }

    #[test]
    fn merge_list_json_payloads_combines_suites_and_rejects_collisions() {
        let p1 = r#"{"test-count":1,"rust-suites":{"pqvcs-sign/pqvcs_sign":{"package-name":"pqvcs-sign","binary-name":"pqvcs_sign","testcases":{}}}}"#;
        let p2 = r#"{"test-count":2,"rust-suites":{"pqvcs-kernel/integration":{"package-name":"pqvcs-kernel","binary-name":"integration","testcases":{}}}}"#;
        let merged = merge_list_json_payloads(&[p1, p2]).expect("merge list json");
        let parsed: serde_json::Value = serde_json::from_slice(&merged).expect("valid json");
        assert_eq!(parsed["test-count"].as_u64(), Some(3));
        assert_eq!(parsed["rust-suites"].as_object().map(|m| m.len()), Some(2));

        let collision = merge_list_json_payloads(&[p1, p1]);
        assert!(collision.is_err(), "duplicate suite key must be rejected");
    }
}
