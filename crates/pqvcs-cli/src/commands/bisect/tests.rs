use super::*;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::log::ReadReport;

fn oid(n: u32) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
}

#[test]
fn exit_code_classification_follows_standard_bisect_rules() {
    assert_eq!(classify_exit_code(Some(0)), EvalOutcome::Good);
    assert_eq!(classify_exit_code(Some(1)), EvalOutcome::Bad(1));
    assert_eq!(classify_exit_code(Some(42)), EvalOutcome::Bad(42));
    assert_eq!(classify_exit_code(Some(124)), EvalOutcome::Bad(124));
    assert_eq!(classify_exit_code(Some(125)), EvalOutcome::Skip);
    assert_eq!(classify_exit_code(Some(126)), EvalOutcome::Bad(126));
    assert_eq!(classify_exit_code(Some(127)), EvalOutcome::Bad(127));
    assert_eq!(classify_exit_code(Some(128)), EvalOutcome::Abort(Some(128)));
    assert_eq!(classify_exit_code(Some(255)), EvalOutcome::Abort(Some(255)));
    assert_eq!(classify_exit_code(Some(-1)), EvalOutcome::Abort(Some(-1)));
    assert_eq!(classify_exit_code(None), EvalOutcome::Abort(None));
}

#[test]
fn bisect_dag_isolates_first_bad_in_logarithmic_evaluations_on_linear_history() {
    // 0 (good) -> 1 -> 2 -> ... -> 16 (bad), where culprit is 11.
    let ids: Vec<ObjectId> = (0..=16).map(oid).collect();
    let mut parents = HashMap::new();
    for i in 1..=16 {
        parents.insert(ids[i].clone(), vec![ids[i - 1].clone()]);
    }
    let topo = ids[1..=16].to_vec();

    let result = bisect_dag(&ids[0], &ids[16], &topo, &parents, &mut |rev| {
        let pos = ids.iter().position(|x| x == rev).unwrap();
        if pos >= 11 {
            Ok(EvalOutcome::Bad(1))
        } else {
            Ok(EvalOutcome::Good)
        }
    })
    .unwrap();

    assert_eq!(result.culprit, ids[11]);
    assert_eq!(result.skipped_count, 0);
    assert!(result.skipped_ancestors.is_empty());
    // 2 endpoint validations + ceil(log2(16)) = 2 + 4 = 6 evaluations.
    assert!(
        result.evaluations <= 6,
        "expected O(log N) evaluations (<=6), got {}",
        result.evaluations
    );
}

#[test]
fn bisect_dag_handles_merge_dag_branch_and_merge_culprits() {
    // Diamond: 0 (good) -> a1(1) -> a2(2) and 0 -> b1(3) -> b2(4), then m(5) merges a2 & b2.
    let c0 = oid(0);
    let a1 = oid(1);
    let a2 = oid(2);
    let b1 = oid(3);
    let b2 = oid(4);
    let m = oid(5);
    let mut parents = HashMap::new();
    parents.insert(a1.clone(), vec![c0.clone()]);
    parents.insert(a2.clone(), vec![a1.clone()]);
    parents.insert(b1.clone(), vec![c0.clone()]);
    parents.insert(b2.clone(), vec![b1.clone()]);
    parents.insert(m.clone(), vec![a2.clone(), b2.clone()]);
    let topo = vec![a1.clone(), a2.clone(), b1.clone(), b2.clone(), m.clone()];

    // Case 1: regression introduced on branch A at a1.
    let res_branch = bisect_dag(&c0, &m, &topo, &parents, &mut |rev| {
        if rev == &a1 || rev == &a2 || rev == &m {
            Ok(EvalOutcome::Bad(1))
        } else {
            Ok(EvalOutcome::Good)
        }
    })
    .unwrap();
    assert_eq!(res_branch.culprit, a1);

    // Case 2: regression introduced only in the merge revision m itself.
    let res_merge = bisect_dag(&c0, &m, &topo, &parents, &mut |rev| {
        if rev == &m {
            Ok(EvalOutcome::Bad(1))
        } else {
            Ok(EvalOutcome::Good)
        }
    })
    .unwrap();
    assert_eq!(res_merge.culprit, m);
}

#[test]
fn bisect_dag_handles_skipped_revisions() {
    // 0 (good) -> 1 (good) -> 2 (skip) -> 3 (bad) -> 4 (bad)
    let ids: Vec<ObjectId> = (0..=4).map(oid).collect();
    let mut parents = HashMap::new();
    for i in 1..=4 {
        parents.insert(ids[i].clone(), vec![ids[i - 1].clone()]);
    }
    let topo = ids[1..=4].to_vec();

    let res = bisect_dag(&ids[0], &ids[4], &topo, &parents, &mut |rev| {
        let pos = ids.iter().position(|x| x == rev).unwrap();
        match pos {
            0 | 1 => Ok(EvalOutcome::Good),
            2 => Ok(EvalOutcome::Skip),
            _ => Ok(EvalOutcome::Bad(1)),
        }
    })
    .unwrap();
    assert_eq!(res.culprit, ids[3]);
    assert_eq!(res.skipped_count, 1);
    assert_eq!(res.skipped_ancestors, vec![ids[2].clone()]);
}

#[test]
fn bisect_dag_errors_on_invalid_endpoints_and_abort() {
    let c0 = oid(0);
    let c1 = oid(1);
    let c2 = oid(2);
    let mut parents = HashMap::new();
    parents.insert(c1.clone(), vec![c0.clone()]);
    parents.insert(c2.clone(), vec![c1.clone()]);
    let topo = vec![c1.clone(), c2.clone()];

    // Good fails.
    let err_good =
        bisect_dag(&c0, &c2, &topo, &parents, &mut |_| Ok(EvalOutcome::Bad(1))).unwrap_err();
    assert!(err_good.to_string().contains("failed the test command"));

    // Bad passes.
    let err_bad =
        bisect_dag(&c0, &c2, &topo, &parents, &mut |_| Ok(EvalOutcome::Good)).unwrap_err();
    assert!(err_bad.to_string().contains("passed the test command"));

    // Abort on midpoint (>= 128).
    let err_abort = bisect_dag(&c0, &c2, &topo, &parents, &mut |rev| {
        if rev == &c0 {
            Ok(EvalOutcome::Good)
        } else if rev == &c2 {
            Ok(EvalOutcome::Bad(1))
        } else {
            Ok(EvalOutcome::Abort(Some(128)))
        }
    })
    .unwrap_err();
    assert!(err_abort.to_string().contains("aborted"));
}

#[test]
fn safe_component_path_rejects_traversal_and_repo_aliases() {
    let root = Path::new("/tmp/ord-bisect-test");
    assert!(safe_component_path(root, root, b"src").is_ok());
    assert!(safe_component_path(root, root, b"..").is_err());
    assert!(safe_component_path(root, root, b".").is_err());
    assert!(safe_component_path(root, root, b"a/b").is_err());
    assert!(safe_component_path(root, root, b".ord").is_err());
    assert!(safe_component_path(root, root, b".git").is_err());
    assert!(safe_component_path(root, root, b"").is_err());
}

#[test]
fn temp_checkout_dir_cleans_up_on_drop() {
    let path = {
        let dir = TempCheckoutDir::create().unwrap();
        let p = dir.path().to_path_buf();
        fs::write(p.join("probe.txt"), b"ok").unwrap();
        assert!(p.exists());
        p
    };
    assert!(!path.exists(), "temp checkout dir must be removed on drop");
}

#[test]
fn render_text_and_json_include_attribution_recovery_hint_and_advisory_note() {
    let key = KeyId::from_slice(&[0xab; 48]).unwrap();
    let run = vec![0xcd; 16];
    let report = BisectReport {
        good_expr: "main".to_owned(),
        good_revision_id: "sha384:000000000000".to_owned(),
        bad_expr: "@".to_owned(),
        bad_revision_id: "sha384:ffffffffffff".to_owned(),
        candidate_count: 8,
        evaluations: 5,
        skipped_count: 0,
        skipped_ancestors: Vec::new(),
        culprit: CulpritInfo {
            revision_id: "sha384:123456abcdef".to_owned(),
            revision_prefix: "123456abcdef".to_owned(),
            change_id: "kmnopqrstuvwxyzl".to_owned(),
            change_id_prefix: "kmnopqrs".to_owned(),
            description: b"agent broke tests".to_vec(),
            key_id: key,
            is_local_device: false,
            run_id: Some(run),
            workload: Some(b"local:coder".to_vec()),
            suggested_recovery: Some("ord undo --run cdcdcdcdcdcd".to_owned()),
        },
        verification: VerifySummary {
            operations: 10,
            signers: Vec::new(),
            objects: 25,
            object_counts: super::verify::ObjectKindCounts::default(),
            not_decoded: 0,
            report: ReadReport {
                unrecovered_tail_bytes: 0,
                unrecovered_tail_offset: 0,
            },
        },
    };

    let text = render_text(&report);
    assert!(text.contains("First bad revision: kmnopqrs 123456abcdef (sha384:123456abcdef)"));
    assert!(text.contains("agent run cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"));
    assert!(text.contains("workload local:coder"));
    assert!(text.contains("Recovery hint: ord undo --run cdcdcdcdcdcd"));
    assert!(text.contains(ADVISORY_NOTE));

    let env = json::success("bisect run", report_json(&report));
    assert!(env.starts_with(
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"bisect run\",\"ok\":true,\"data\":{"
    ));
    assert!(env.contains("\"revision_id\":\"sha384:123456abcdef\""));
    assert!(env.contains("\"change_id_prefix\":\"kmnopqrs\""));
    assert!(env.contains("\"suggested_recovery\":\"ord undo --run cdcdcdcdcdcd\""));
    assert!(env.contains("\"kind\":\"agent\""));
    assert!(env.contains("\"evaluations\":5"));
    assert!(env.contains(ADVISORY_NOTE));
}
