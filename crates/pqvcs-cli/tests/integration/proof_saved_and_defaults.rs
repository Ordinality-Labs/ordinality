//! Integration tests for saved-revision proof creation (`--revision`, `--run`)
//! and ergonomic `ord proof verify` defaults (matching repo auto-discovery,
//! `--no-auto-repo`, and current-time default evaluation for warranted bundles).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_agent::commands::agent::test_hook::{AgentChildGuard, AgentChildOutcome};
use pqvcs_wire_proofs::change_proof::{self, RecordKind, W_EXPIRY, W_NOT_BEFORE};

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn op_count(work: &Path) -> usize {
    let repo = Repo::open(work, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

fn run_agent_save_and_get_run_id(
    ord: &OrdHarness,
    filename: &str,
    content: &str,
    message: &str,
) -> String {
    let filename = filename.to_owned();
    let content = content.to_owned();
    let message = message.to_owned();
    let _guard = AgentChildGuard::install(move |ctx| {
        fs::write(ctx.work_dir.join(&filename), &content).expect("write agent file");
        let save_out = pqvcs_cli::run_in_process(&ctx.work_dir, ["save", "-m", &message]);
        AgentChildOutcome::with_output(save_out.exit_code, save_out.stdout, save_out.stderr)
    });
    let out = ord.run_in_process([
        "agent",
        "--name",
        "bot",
        "--scope",
        "**",
        "--",
        "in-process-agent-save",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "agent save failed:\nstdout={}\nstderr={}",
        stdout(&out),
        stderr(&out)
    );
    let list = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(list.status.code(), Some(0), "{}", stderr(&list));
    let text = stdout(&list);
    // Extract first `"run_id":"<hex>"` from JSON output.
    let marker = "\"run_id\":\"";
    let start = text
        .find(marker)
        .unwrap_or_else(|| panic!("missing run_id in agent list json: {text}"))
        + marker.len();
    let end = text[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated run_id in agent list json: {text}"));
    text[start..start + end].to_owned()
}

fn extract_warrant_window(bundle_path: &Path) -> (u64, u64) {
    let bytes = fs::read(bundle_path).unwrap();
    let envelope = change_proof::decode(&bytes).unwrap();
    let warrant = envelope
        .record(RecordKind::Warrant)
        .expect("bundle should contain a warrant record");
    let not_before = warrant.uint(W_NOT_BEFORE).expect("warrant.notBefore");
    let expiry = warrant.uint(W_EXPIRY).expect("warrant.expiry");
    (not_before, expiry)
}

#[test]
fn saved_revision_human_proof_create_and_auto_repo_verify_standalone_and_colocated() {
    for (label, init_args) in [
        ("standalone", vec!["init", "--no-git"]),
        ("colocated", vec!["init"]),
    ] {
        let ord = OrdHarness::shared(&format!("saved-human-{label}"));
        let init = ord.run_in_process(init_args);
        assert_eq!(init.status.code(), Some(0), "{label}: {}", stderr(&init));

        let nested = ord.work().join("src");
        fs::create_dir_all(&nested).unwrap();
        let file = nested.join("app.txt");
        fs::write(&file, b"hello saved proof\n").unwrap();

        let save = ord.run_in_process(["save", "-m", "work"]);
        assert_eq!(save.status.code(), Some(0), "{label}: {}", stderr(&save));

        let ops_before = op_count(&ord.work());
        let file_before = fs::read(&file).unwrap();

        // Create proof read-only from the latest saved revision `@-`.
        let create = ord.run_in_process([
            "proof",
            "create",
            "--revision",
            "@-",
            "--output",
            "proof.ocp",
            "--json",
        ]);
        assert_eq!(
            create.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&create),
            stderr(&create)
        );
        let create_json = stdout(&create);
        assert!(
            create_json.contains("\"ok\":true") && create_json.contains("\"accepted\":true"),
            "{label}: {create_json}"
        );
        assert!(
            create_json.contains("\"present\":false")
                && create_json.contains("\"absence\":\"explicit_human_device\""),
            "{label}: {create_json}"
        );

        // Read-only guarantee: no new operation appended, working-copy file untouched.
        assert_eq!(
            op_count(&ord.work()),
            ops_before,
            "{label}: proof create --revision must not append operations"
        );
        assert_eq!(
            fs::read(&file).unwrap(),
            file_before,
            "{label}: proof create --revision must not modify working-copy files"
        );

        // Verify inside repo root without `--repo` or `--evaluation-time`.
        let verify_root = ord.run_in_process(["proof", "verify", "proof.ocp", "--json"]);
        assert_eq!(
            verify_root.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&verify_root),
            stderr(&verify_root)
        );
        let root_json = stdout(&verify_root);
        assert!(
            root_json.contains("\"status\":\"accepted\""),
            "{label}: {root_json}"
        );
        assert!(
            root_json.contains("\"evaluation_time\":null"),
            "{label}: human proof should keep evaluation_time null: {root_json}"
        );

        // Verify from a nested subdirectory without `--repo` or `--evaluation-time`.
        let proof_abs = ord.work().join("proof.ocp");
        let verify_sub = ord.run_in_process_in(
            &nested,
            [
                OsStr::new("proof"),
                OsStr::new("verify"),
                proof_abs.as_os_str(),
            ],
        );
        assert_eq!(
            verify_sub.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&verify_sub),
            stderr(&verify_sub)
        );
        assert!(
            stdout(&verify_sub).contains("accepted"),
            "{label}: {}",
            stdout(&verify_sub)
        );
    }
}

#[test]
fn saved_revision_agent_proof_create_by_run_and_verify_defaults_standalone_and_colocated() {
    for (label, init_args) in [
        ("standalone", vec!["init", "--no-git"]),
        ("colocated", vec!["init"]),
    ] {
        let ord = OrdHarness::shared(&format!("saved-agent-{label}"));
        let init = ord.run_in_process(init_args);
        assert_eq!(init.status.code(), Some(0), "{label}: {}", stderr(&init));

        let run_id = run_agent_save_and_get_run_id(&ord, "agent.txt", "agent work\n", "agent work");
        let run_prefix = &run_id[..8];
        let ops_before = op_count(&ord.work());

        // Export warranted proof bundle by `--run <RUN_ID>`.
        let create = ord.run_in_process([
            "proof",
            "create",
            "--run",
            run_prefix,
            "--output",
            "agent-proof.ocp",
            "--json",
        ]);
        assert_eq!(
            create.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&create),
            stderr(&create)
        );
        let create_json = stdout(&create);
        assert!(
            create_json.contains("\"ok\":true") && create_json.contains("\"accepted\":true"),
            "{label}: {create_json}"
        );
        assert!(
            create_json.contains("\"warrant\":{\"status\":\"verified\"}")
                && !create_json.contains("\"warrant_id\":null"),
            "{label}: {create_json}"
        );
        assert_eq!(
            op_count(&ord.work()),
            ops_before,
            "{label}: proof create --run must not append operations"
        );

        // Also export by `--revision @-` for the same agent save.
        let create_rev = ord.run_in_process([
            "proof",
            "create",
            "--revision",
            "@-",
            "--output",
            "agent-proof-rev.ocp",
        ]);
        assert_eq!(
            create_rev.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&create_rev),
            stderr(&create_rev)
        );
        assert_eq!(
            op_count(&ord.work()),
            ops_before,
            "{label}: proof create --revision @- must not append operations"
        );

        // Verify without `--repo` and without `--evaluation-time` inside matching repo.
        for bundle in ["agent-proof.ocp", "agent-proof-rev.ocp"] {
            let verify = ord.run_in_process(["proof", "verify", bundle, "--json"]);
            assert_eq!(
                verify.status.code(),
                Some(0),
                "{label} ({bundle}): stdout={} stderr={}",
                stdout(&verify),
                stderr(&verify)
            );
            let verify_json = stdout(&verify);
            assert!(
                verify_json.contains("\"status\":\"accepted\""),
                "{label} ({bundle}): {verify_json}"
            );
            assert!(
                !verify_json.contains("\"evaluation_time\":null"),
                "{label} ({bundle}): warranted proof should emit resolved evaluation_time: {verify_json}"
            );
        }
    }
}

#[test]
fn proof_verify_mismatched_repo_fails_closed_and_no_auto_repo_is_deterministic() {
    let repo_a = OrdHarness::shared("verify-auto-repo-a");
    let init_a = repo_a.run_in_process(["init", "--no-git"]);
    assert_eq!(init_a.status.code(), Some(0), "{}", stderr(&init_a));
    let run_id = run_agent_save_and_get_run_id(&repo_a, "work.txt", "data\n", "agent change");
    let create = repo_a.run_in_process([
        "proof",
        "create",
        "--run",
        &run_id[..8],
        "--output",
        "agent.ocp",
    ]);
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));
    let bundle_a = repo_a.work().join("agent.ocp");
    let (not_before, _expiry) = extract_warrant_window(&bundle_a);

    // 1. Inside a different repository, mismatched repo is ignored (no PccRepositoryMismatch)
    //    and verification fails closed with missing trust anchor hint.
    let repo_b = OrdHarness::shared("verify-auto-repo-b");
    let init_b = repo_b.run_in_process(["init", "--no-git"]);
    assert_eq!(init_b.status.code(), Some(0), "{}", stderr(&init_b));
    let bundle_in_b = repo_b.work().join("foreign.ocp");
    fs::copy(&bundle_a, &bundle_in_b).unwrap();

    let foreign_verify = repo_b.run_in_process(["proof", "verify", "foreign.ocp", "--json"]);
    assert_eq!(foreign_verify.status.code(), Some(1));
    let foreign_err = stderr(&foreign_verify);
    assert!(
        !foreign_err.contains("ERR_PCC_REPOSITORY_MISMATCH"),
        "mismatched enclosing repo must not cause PccRepositoryMismatch: {foreign_err}"
    );
    assert!(
        foreign_err.contains("trust anchors are required"),
        "expected missing trust anchor hint: {foreign_err}"
    );

    // 2. `--no-auto-repo` inside matching repo disables auto-discovery and fails closed.
    let no_auto =
        repo_a.run_in_process(["proof", "verify", "--no-auto-repo", "agent.ocp", "--json"]);
    assert_eq!(no_auto.status.code(), Some(1));
    let no_auto_err = stderr(&no_auto);
    assert!(
        no_auto_err.contains("trust anchors are required"),
        "expected missing trust anchor hint with --no-auto-repo: {no_auto_err}"
    );

    // 3. Deterministic verification with `--no-auto-repo --trust-anchors <PATH> --evaluation-time <EPOCH_MS>`.
    let signers_dir = repo_a.work().join(".ord").join("signers");
    let eval_ts = not_before.to_string();
    let det_in_a = repo_a.run_in_process([
        OsStr::new("proof"),
        OsStr::new("verify"),
        OsStr::new("--no-auto-repo"),
        OsStr::new("--trust-anchors"),
        signers_dir.as_os_str(),
        OsStr::new("--evaluation-time"),
        OsStr::new(&eval_ts),
        bundle_a.as_os_str(),
        OsStr::new("--json"),
    ]);
    assert_eq!(
        det_in_a.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&det_in_a),
        stderr(&det_in_a)
    );
    let det_in_b = repo_b.run_in_process([
        OsStr::new("proof"),
        OsStr::new("verify"),
        OsStr::new("--no-auto-repo"),
        OsStr::new("--trust-anchors"),
        signers_dir.as_os_str(),
        OsStr::new("--evaluation-time"),
        OsStr::new(&eval_ts),
        bundle_in_b.as_os_str(),
        OsStr::new("--json"),
    ]);
    assert_eq!(
        det_in_b.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&det_in_b),
        stderr(&det_in_b)
    );
    assert_eq!(
        stdout(&det_in_a),
        stdout(&det_in_b),
        "deterministic verification output must be identical regardless of CWD"
    );
    assert!(
        stdout(&det_in_a).contains(&format!("\"evaluation_time\":{not_before}")),
        "{}",
        stdout(&det_in_a)
    );
}

#[test]
fn proof_verify_explicit_evaluation_time_outside_window_emits_window_hint() {
    let ord = OrdHarness::shared("verify-eval-time-window");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    let run_id = run_agent_save_and_get_run_id(&ord, "window.txt", "window\n", "window save");
    let create = ord.run_in_process([
        "proof",
        "create",
        "--run",
        &run_id[..8],
        "--output",
        "window.ocp",
    ]);
    assert_eq!(create.status.code(), Some(0), "{}", stderr(&create));

    let bundle = ord.work().join("window.ocp");
    let (not_before, expiry) = extract_warrant_window(&bundle);
    let window_str = format!("[{not_before}, {expiry}]");

    // Before `not_before` -> ERR_ACW_NOT_YET_VALID with canonical next_action and window hint.
    let too_early = not_before.saturating_sub(1).to_string();
    let early_out = ord.run_in_process([
        "proof",
        "verify",
        "--evaluation-time",
        &too_early,
        "window.ocp",
        "--json",
    ]);
    assert_eq!(early_out.status.code(), Some(1));
    let early_err = stderr(&early_out);
    for needle in [
        "\"code\":\"ERR_ACW_NOT_YET_VALID\"",
        "\"next_action\":\"wait-or-reissue\"",
        "\"next_action_detail\":",
        &window_str,
    ] {
        assert!(early_err.contains(needle), "missing {needle}: {early_err}");
    }

    // After `expiry` -> ERR_ACW_EXPIRED with canonical next_action and window hint.
    let too_late = expiry.saturating_add(1).to_string();
    let late_out = ord.run_in_process([
        "proof",
        "verify",
        "--evaluation-time",
        &too_late,
        "window.ocp",
        "--json",
    ]);
    assert_eq!(late_out.status.code(), Some(1));
    let late_err = stderr(&late_out);
    for needle in [
        "\"code\":\"ERR_ACW_EXPIRED\"",
        "\"next_action\":\"reissue-warrant\"",
        "\"next_action_detail\":",
        &window_str,
    ] {
        assert!(late_err.contains(needle), "missing {needle}: {late_err}");
    }
}

#[test]
fn proof_create_saved_flag_conflicts_and_clean_tree_hint() {
    let ord = OrdHarness::shared("proof-create-conflicts-and-hint");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Clean working copy hint recommends `--revision @-`.
    let clean = ord.run_in_process(["proof", "create"]);
    assert_eq!(clean.status.code(), Some(1));
    assert!(
        stderr(&clean).contains("ord proof create --revision @-"),
        "{}",
        stderr(&clean)
    );

    // `--revision` and `--run` conflict at CLI parse time (exit 2).
    let both = ord.run_in_process(["proof", "create", "--revision", "@-", "--run", "aabb1122"]);
    assert_eq!(both.status.code(), Some(2), "{}", stderr(&both));

    // `--revision` and `--message` conflict at CLI parse time (exit 2).
    let rev_msg = ord.run_in_process(["proof", "create", "--revision", "@-", "-m", "nope"]);
    assert_eq!(rev_msg.status.code(), Some(2), "{}", stderr(&rev_msg));
}
