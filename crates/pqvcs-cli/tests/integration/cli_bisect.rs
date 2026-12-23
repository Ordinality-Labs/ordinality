//! CLI integration tests for stateless `ord bisect run` in isolated checkouts.

use std::fs;

use pqvcs_cli::commands::provenance::ADVISORY_NOTE;
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::{
    agent_signer as build_agent_signer, current_view, key_store, stderr, stdout, OrdHarness,
};

fn saved_parent_rev(ord: &OrdHarness) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].clone()
}

fn change_id_prefix(ord: &OrdHarness, rev: &ObjectId) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let change = Change::decode(&repo.store().get(rev).unwrap()).unwrap();
    change.id.render().chars().take(8).collect()
}

fn record_agent_save(
    ord: &OrdHarness,
    run: [u8; 16],
    workload: &[u8],
    file_name: &str,
    content: &[u8],
    message: &[u8],
) -> (ObjectId, String) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let agent = build_agent_signer(&repo, &device, run, workload, true);
    let agent_key_hex = hex::encode(agent.key().key_id().as_bytes());

    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();

    fs::write(ord.work().join(file_name), content).unwrap();
    scan::snapshot(&repo, &mut idx, &agent).unwrap();

    let view = current_view(&repo, &idx);
    let mut wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.predecessors = vec![view.working_copy.clone()];
    wc.description = message.to_vec();
    let saved_rev = repo.store().put(&wc.encode().unwrap()).unwrap();
    let next_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![saved_rev.clone()],
        predecessors: vec![],
        tree: wc.tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SAVE,
        &next_view,
        &[saved_rev.clone(), next_rev],
        None,
    )
    .unwrap();

    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    (saved_rev, agent_key_hex)
}

/// Returns a portable shell invocation `(program, flag, script)` for a check
/// command that inspects `app.txt` in the isolated temporary checkout.
fn check_app_not_broken() -> (&'static str, &'static str, &'static str) {
    #[cfg(unix)]
    {
        (
            "sh",
            "-c",
            "if grep -q BROKEN app.txt; then exit 1; else exit 0; fi",
        )
    }
    #[cfg(windows)]
    {
        (
            "cmd",
            "/C",
            "findstr /C:BROKEN app.txt >nul && exit /B 1 || exit /B 0",
        )
    }
}

fn check_app_with_skip() -> (&'static str, &'static str, &'static str) {
    #[cfg(unix)]
    {
        (
            "sh",
            "-c",
            "if grep -q SKIP app.txt; then exit 125; elif grep -q BROKEN app.txt; then exit 1; else exit 0; fi",
        )
    }
    #[cfg(windows)]
    {
        (
            "cmd",
            "/C",
            "findstr /C:SKIP app.txt >nul && exit /B 125 || (findstr /C:BROKEN app.txt >nul && exit /B 1 || exit /B 0)",
        )
    }
}

fn exit_with(code: &'static str) -> (&'static str, &'static str, String) {
    #[cfg(unix)]
    {
        ("sh", "-c", format!("exit {code}"))
    }
    #[cfg(windows)]
    {
        ("cmd", "/C", format!("exit /B {code}"))
    }
}

#[test]
fn bisect_run_isolates_linear_history_and_leaves_repo_and_wc_byte_unchanged() {
    let ord = OrdHarness::new("bisect-linear");
    let _ = key_store(&ord);
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let mut revs = Vec::new();
    for i in 0..=8 {
        let content = if i >= 5 {
            format!("step {i} BROKEN\n")
        } else {
            format!("step {i} OK\n")
        };
        fs::write(ord.work().join("app.txt"), content).unwrap();
        let save = ord.run(["save", "-m", &format!("step {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
        revs.push(saved_parent_rev(&ord));
    }

    // Dirty the live working copy (both a tracked edit and an untracked file).
    let dirty_app = b"dirty unsaved local edit\n";
    let dirty_untracked = b"untracked scratch file\n";
    fs::write(ord.work().join("app.txt"), dirty_app).unwrap();
    fs::write(ord.work().join("dirty_untracked.txt"), dirty_untracked).unwrap();

    // Capture byte-for-byte snapshots before bisect.
    let oplog_before = fs::read(ord.work().join(".ord").join("oplog")).unwrap();
    let wc_state_before = fs::read(ord.work().join(".ord").join("wc-state")).unwrap();

    let (sh, flag, script) = check_app_not_broken();
    let good_arg = revs[0].render();
    let out = ord.run([
        "bisect", "run", "--good", &good_arg, "--bad", "@-", "--json", "--", sh, flag, script,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stderr.is_empty(), "{}", stderr(&out));

    let json_out = stdout(&out);
    assert!(
        json_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"bisect run\",\"ok\":true,\"data\":{"
        ),
        "{json_out}"
    );
    let culprit_id = revs[5].render();
    let culprit_change_prefix = change_id_prefix(&ord, &revs[5]);
    assert!(
        json_out.contains(&format!("\"revision_id\":\"{culprit_id}\"")),
        "expected culprit {culprit_id} in {json_out}"
    );
    assert!(
        json_out.contains(&format!("\"change_id_prefix\":\"{culprit_change_prefix}\"")),
        "expected change prefix {culprit_change_prefix} in {json_out}"
    );
    assert!(json_out.contains("\"kind\":\"human\""), "{json_out}");
    assert!(json_out.contains("\"is_local_device\":true"), "{json_out}");
    assert!(
        json_out.contains("\"suggested_recovery\":null"),
        "{json_out}"
    );
    assert!(json_out.contains(ADVISORY_NOTE), "{json_out}");

    // 8 candidates: 2 endpoint validations + ceil(log2(8)) = 5 evaluations (<= 6).
    let eval_marker = "\"evaluations\":";
    let eval_pos = json_out.find(eval_marker).unwrap() + eval_marker.len();
    let eval_digits: String = json_out[eval_pos..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let evals: usize = eval_digits.parse().unwrap();
    assert!(
        evals <= 6,
        "expected O(log N) evaluations (<=6), got {evals}"
    );

    // Verify .ord/oplog, .ord/wc-state, and dirty working copy files are byte-for-byte unchanged.
    let oplog_after = fs::read(ord.work().join(".ord").join("oplog")).unwrap();
    let wc_state_after = fs::read(ord.work().join(".ord").join("wc-state")).unwrap();
    assert_eq!(oplog_before, oplog_after, ".ord/oplog must not change");
    assert_eq!(
        wc_state_before, wc_state_after,
        ".ord/wc-state must not change"
    );
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), dirty_app);
    assert_eq!(
        fs::read(ord.work().join("dirty_untracked.txt")).unwrap(),
        dirty_untracked
    );
}

#[test]
fn bisect_run_isolates_merge_dag_culprit() {
    let ord = OrdHarness::new("bisect-merge");
    let _ = key_store(&ord);
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    // Base revision (good).
    fs::write(ord.work().join("app.txt"), b"base OK\n").unwrap();
    let save_base = ord.run(["save", "-m", "base"]);
    assert_eq!(save_base.status.code(), Some(0), "{}", stderr(&save_base));
    let base_rev = saved_parent_rev(&ord);

    // Branch A: a1 introduces bug, a2 builds on a1.
    fs::write(ord.work().join("app.txt"), b"branch A BROKEN\n").unwrap();
    let save_a1 = ord.run(["save", "-m", "a1 breaks"]);
    assert_eq!(save_a1.status.code(), Some(0), "{}", stderr(&save_a1));
    let a1_rev = saved_parent_rev(&ord);

    fs::write(ord.work().join("a_extra.txt"), b"extra a\n").unwrap();
    let save_a2 = ord.run(["save", "-m", "a2 follow-up"]);
    assert_eq!(save_a2.status.code(), Some(0), "{}", stderr(&save_a2));
    let a2_rev = saved_parent_rev(&ord);

    // Construct branch B (b1 off base_rev) and a two-parent merge revision (m of [a2, b1]).
    let merge_rev = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let keys = key_store(&ord);
        let device = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        let view = current_view(&repo, &idx);
        let base_change = Change::decode(&repo.store().get(&base_rev).unwrap()).unwrap();
        let a2_change = Change::decode(&repo.store().get(&a2_rev).unwrap()).unwrap();

        let b1 = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev.clone()],
            predecessors: vec![],
            tree: base_change.tree,
            description: b"b1 clean".to_vec(),
            time: SystemClock.now(),
        };
        let b1_rev = repo.store().put(&b1.encode().unwrap()).unwrap();

        let m = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![a2_rev.clone(), b1_rev.clone()],
            predecessors: vec![],
            tree: a2_change.tree,
            description: b"merge a2 and b1".to_vec(),
            time: SystemClock.now(),
        };
        let m_rev = repo.store().put(&m.encode().unwrap()).unwrap();

        let next_view = View::new(m_rev.clone(), view.branches().to_vec()).unwrap();
        record(
            &repo,
            &mut idx,
            &device,
            op_type::MERGE,
            &next_view,
            &[b1_rev, m_rev.clone()],
            None,
        )
        .unwrap();
        m_rev
    };

    let (sh, flag, script) = check_app_not_broken();
    let good_arg = base_rev.render();
    let bad_arg = merge_rev.render();
    let out = ord.run([
        "bisect", "run", "--good", &good_arg, "--bad", &bad_arg, "--json", "--", sh, flag, script,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let json_out = stdout(&out);
    assert!(
        json_out.contains(&format!("\"revision_id\":\"{}\"", a1_rev.render())),
        "expected merge branch culprit {} in {json_out}",
        a1_rev.render()
    );
}

#[test]
fn bisect_run_handles_skipped_revisions() {
    let ord = OrdHarness::new("bisect-skip");
    let _ = key_store(&ord);
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    let states = ["OK 0\n", "OK 1\n", "SKIP 2\n", "BROKEN 3\n", "BROKEN 4\n"];
    let mut revs = Vec::new();
    for (i, content) in states.iter().enumerate() {
        fs::write(ord.work().join("app.txt"), content).unwrap();
        let save = ord.run(["save", "-m", &format!("rev {i}")]);
        assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
        revs.push(saved_parent_rev(&ord));
    }

    let (sh, flag, script) = check_app_with_skip();
    let good_arg = revs[0].render();
    let bad_arg = revs[4].render();
    let out = ord.run([
        "bisect", "run", "--good", &good_arg, "--bad", &bad_arg, "--json", "--", sh, flag, script,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let json_out = stdout(&out);
    assert!(
        json_out.contains(&format!("\"revision_id\":\"{}\"", revs[3].render())),
        "expected culprit rev 3 in {json_out}"
    );
    assert!(json_out.contains("\"skipped_count\":1"), "{json_out}");
    assert!(
        json_out.contains(&revs[2].render()),
        "expected skipped ancestor rev 2 in {json_out}"
    );
}

#[test]
fn bisect_run_attributes_agent_culprit_with_run_before_revset_and_undo_hint() {
    let ord = OrdHarness::new("bisect-agent");
    let _ = key_store(&ord);
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("app.txt"), b"initial OK\n").unwrap();
    let save0 = ord.run(["save", "-m", "initial"]);
    assert_eq!(save0.status.code(), Some(0), "{}", stderr(&save0));

    let run = [0x5a; 16];
    let run_hex = hex::encode(run);
    let run_prefix = &run_hex[..8];
    let (agent_rev, agent_key_hex) = record_agent_save(
        &ord,
        run,
        b"local:bisect-bot",
        "app.txt",
        b"agent BROKEN\n",
        b"agent regression",
    );

    // Follow-up human commit keeping the regression.
    fs::write(ord.work().join("notes.txt"), b"notes\n").unwrap();
    let save_after = ord.run(["save", "-m", "human follow-up"]);
    assert_eq!(save_after.status.code(), Some(0), "{}", stderr(&save_after));

    let good_expr = format!("run:{run_prefix}:before");
    let (sh, flag, script) = check_app_not_broken();

    // Text mode.
    let text_out = ord.run([
        "bisect", "run", "--good", &good_expr, "--bad", "@-", "--", sh, flag, script,
    ]);
    assert_eq!(text_out.status.code(), Some(0), "{}", stderr(&text_out));
    let text = stdout(&text_out);
    assert!(text.contains(&agent_rev.render()), "{text}");
    assert!(text.contains(&change_id_prefix(&ord, &agent_rev)), "{text}");
    assert!(text.contains(&agent_key_hex), "{text}");
    assert!(text.contains(&run_hex), "{text}");
    assert!(text.contains("local:bisect-bot"), "{text}");
    assert!(
        text.contains(&format!("ord undo --run {run_prefix}")),
        "{text}"
    );
    assert!(text.contains(ADVISORY_NOTE), "{text}");

    // JSON mode.
    let json_res = ord.run([
        "bisect", "run", "--good", &good_expr, "--bad", "@-", "--json", "--", sh, flag, script,
    ]);
    assert_eq!(json_res.status.code(), Some(0), "{}", stderr(&json_res));
    let json_text = stdout(&json_res);
    assert!(
        json_text.contains(&format!("\"revision_id\":\"{}\"", agent_rev.render())),
        "{json_text}"
    );
    assert!(json_text.contains("\"kind\":\"agent\""), "{json_text}");
    assert!(
        json_text.contains(&format!("\"key_id\":\"{agent_key_hex}\"")),
        "{json_text}"
    );
    assert!(
        json_text.contains(&format!("\"run_id\":\"{run_hex}\"")),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"workload\":\"local:bisect-bot\""),
        "{json_text}"
    );
    assert!(
        json_text.contains(&format!(
            "\"suggested_recovery\":\"ord undo --run {run_prefix}\""
        )),
        "{json_text}"
    );
    assert!(json_text.contains(ADVISORY_NOTE), "{json_text}");
}

#[test]
fn bisect_run_errors_clearly_on_non_ancestor_bad_endpoints_and_abort() {
    let ord = OrdHarness::new("bisect-errors");
    let _ = key_store(&ord);
    let init = ord.run(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("app.txt"), b"v0 OK\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v0"]).status.code(), Some(0));
    let v0 = saved_parent_rev(&ord).render();

    fs::write(ord.work().join("app.txt"), b"v1 BROKEN\n").unwrap();
    assert_eq!(ord.run(["save", "-m", "v1"]).status.code(), Some(0));
    let v1 = saved_parent_rev(&ord).render();

    let (sh, flag, script) = check_app_not_broken();

    // 1. good is not an ancestor of bad (reversed).
    let non_anc = ord.run([
        "bisect", "run", "--good", &v1, "--bad", &v0, "--", sh, flag, script,
    ]);
    assert_eq!(non_anc.status.code(), Some(1));
    assert!(
        stderr(&non_anc).contains("is not an ancestor"),
        "{}",
        stderr(&non_anc)
    );

    // 2. good fails the test command.
    let (sh_fail, f_fail, sc_fail) = exit_with("1");
    let good_fails = ord.run([
        "bisect", "run", "--good", &v0, "--bad", &v1, "--", sh_fail, f_fail, &sc_fail,
    ]);
    assert_eq!(good_fails.status.code(), Some(1));
    assert!(
        stderr(&good_fails).contains("failed the test command"),
        "{}",
        stderr(&good_fails)
    );

    // 3. bad passes the test command.
    let (sh_ok, f_ok, sc_ok) = exit_with("0");
    let bad_passes = ord.run([
        "bisect", "run", "--good", &v0, "--bad", &v1, "--", sh_ok, f_ok, &sc_ok,
    ]);
    assert_eq!(bad_passes.status.code(), Some(1));
    assert!(
        stderr(&bad_passes).contains("passed the test command"),
        "{}",
        stderr(&bad_passes)
    );

    // 4. exit code >= 128 aborts (verify --json error envelope too).
    let (sh_abort, f_abort, sc_abort) = exit_with("128");
    let aborted = ord.run([
        "bisect", "run", "--good", &v0, "--bad", &v1, "--json", "--", sh_abort, f_abort, &sc_abort,
    ]);
    assert_eq!(aborted.status.code(), Some(1));
    assert!(aborted.stdout.is_empty(), "{}", stdout(&aborted));
    let err_json = stderr(&aborted);
    assert!(
        err_json.contains("\"schema\":\"ordinality.cli.v1\"")
            && err_json.contains("\"command\":\"bisect run\"")
            && err_json.contains("\"ok\":false")
            && err_json.contains("\"kind\":\"bisect_error\"")
            && err_json.contains("aborted"),
        "{err_json}"
    );
}
