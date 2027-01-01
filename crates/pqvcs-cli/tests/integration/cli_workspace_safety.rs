//! Multi-workspace safety integration tests covering GC orphan reporting,
//! GC `--force` rescue parenting, cross-workspace tag and Git export blocking,
//! Git index rescue parenting, undo `HEAD` reconciliation, selective undo, and
//! `ord bisect` from a secondary workspace.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::ops::{open_index_write, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::in_process_runner::{
    ok_ord_in_process, ok_ord_in_process_in, run_ord_in_process, run_ord_in_process_in,
};
use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn git_in(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git should run")
}

fn current_view(ord: &OrdHarness) -> View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

fn latest_rescue_change(ord: &OrdHarness) -> Change {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let rescue_op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::RESCUE)
        .expect("expected a RESCUE operation in the oplog");
    let rev = rescue_op
        .created
        .first()
        .expect("RESCUE op must create a revision");
    Change::decode(&repo.store().get(rev).unwrap()).unwrap()
}

#[test]
fn secondary_workspace_gc_orphan_detection_and_force_rescue_parenting() {
    let ord = OrdHarness::shared("ws-gc-safety");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    // Give default snapshotted uncommitted work so it is an unpublished revision.
    fs::write(ord.work().join("default_dirty.txt"), b"default wip\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);
    let default_wc_before = current_view(&ord).default_working_copy().clone();

    // Save a commit in worker, then create an unsaved file without snapshotting.
    fs::write(ws_worker.join("worker_saved.txt"), b"worker commit\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "worker saved"]);
    let worker_wc_before = current_view(&ord).workspace(b"worker").unwrap().clone();
    assert_ne!(worker_wc_before, default_wc_before);
    let worker_saved_parent = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc = Change::decode(&repo.store().get(&worker_wc_before).unwrap()).unwrap();
        wc.parents[0].clone()
    };

    fs::write(ws_worker.join("worker_unsaved.txt"), b"unsaved in worker\n").unwrap();

    // `ord gc` from worker must block and report both worker's unsaved file
    // and default's unpublished working-copy revision.
    let gc_out = run_ord_in_process_in(&ord, &ws_worker, &["gc"]);
    assert!(
        !gc_out.status.success(),
        "ord gc must refuse when unsaved files or unpublished workspace revisions exist"
    );
    let err_text = stderr(&gc_out);
    assert!(
        err_text.contains("worker_unsaved.txt"),
        "expected unsaved file from active worker workspace in gc error, got:\n{err_text}"
    );
    let default_prefix = hex::encode(default_wc_before.digest());
    assert!(
        err_text.contains(&default_prefix[..8]),
        "expected default workspace unpublished revision {} in gc error, got:\n{err_text}",
        &default_prefix[..8]
    );

    // `ord gc --force` from worker must parent its RESCUE snapshot on worker's
    // working copy rather than default's, and retain objects reachable from all workspaces.
    ok_ord_in_process_in(&ord, &ws_worker, &["gc", "--force"]);
    let rescue = latest_rescue_change(&ord);
    assert_eq!(
        rescue.parents,
        vec![worker_wc_before.clone()],
        "gc --force rescue must parent on active secondary workspace revision, not default"
    );

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(
        repo.store().contains(&default_wc_before).unwrap(),
        "default workspace working copy must remain reachable after gc"
    );
    assert!(
        repo.store().contains(&worker_saved_parent).unwrap(),
        "worker saved commit must remain reachable after gc"
    );
}

#[test]
fn cross_workspace_tag_and_git_export_block_other_workspace_working_copy() {
    let ord = colocated_repo("ws-tag-export-block");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    // Create uncommitted work in worker and snapshot it.
    fs::write(ws_worker.join("worker_wip.txt"), b"wip\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["status"]);
    let view = current_view(&ord);
    let worker_wc = view.workspace(b"worker").unwrap().clone();
    let default_wc = view.default_working_copy().clone();
    assert_ne!(worker_wc, default_wc);

    // Tagging worker's uncommitted working copy from default must fail (both live and --dry-run).
    let tag_out = run_ord_in_process(&ord, &["tag", "set", "bad-tag", "-r", &worker_wc.render()]);
    assert!(
        !tag_out.status.success(),
        "tagging another workspace's working copy must be blocked"
    );
    assert!(
        stderr(&tag_out).contains("worker"),
        "expected error naming workspace 'worker', got:\n{}",
        stderr(&tag_out)
    );

    let dry_out = run_ord_in_process(
        &ord,
        &[
            "tag",
            "set",
            "--dry-run",
            "bad-tag",
            "-r",
            &worker_wc.render(),
        ],
    );
    assert!(
        !dry_out.status.success(),
        "dry-run tagging another workspace's working copy must also be blocked"
    );

    // Symmetrically, tagging default's working copy from worker must fail.
    let rev_tag_out = run_ord_in_process_in(
        &ord,
        &ws_worker,
        &["tag", "set", "bad-default", "-r", &default_wc.render()],
    );
    assert!(
        !rev_tag_out.status.success(),
        "tagging default workspace's working copy from secondary workspace must be blocked"
    );

    // Even if a View already contains a tag or branch pointing to worker's
    // working-copy revision, `ord git sync` from default must refuse to export either ref.
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let mut idx = open_index_write(&repo).unwrap();
        let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir());
        let mut notice = Vec::new();
        let signer = pqvcs_cli::keys::device_signer(&repo, &key_store, &mut notice).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"leak-branch".to_vec(), worker_wc.clone()));
        let mut tags = view.tags().to_vec();
        tags.push((b"leak-tag".to_vec(), worker_wc.clone()));
        let crafted = View::new_with_workspaces(
            view.default_working_copy().clone(),
            branches,
            tags,
            view.workspaces().to_vec(),
        )
        .unwrap();
        pqvcs_cli::ops::record(&repo, &mut idx, &signer, op_type::TAG, &crafted, &[], None)
            .unwrap();
    }

    ok_ord_in_process(&ord, &["git", "sync"]);
    let git_tag = git_in(
        &ord.work(),
        &["rev-parse", "--verify", "refs/tags/leak-tag"],
    );
    assert!(
        !git_tag.status.success(),
        "Git export must not export a tag pointing to a secondary workspace working copy"
    );
    let git_branch = git_in(
        &ord.work(),
        &["rev-parse", "--verify", "refs/heads/leak-branch"],
    );
    assert!(
        !git_branch.status.success(),
        "Git export must not export a branch pointing to a secondary workspace working copy"
    );
}

#[test]
fn secondary_workspace_git_index_rescue_parents_on_active_workspace() {
    let ord = colocated_repo("ws-git-index-rescue");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    fs::write(ws_worker.join("worker_base.txt"), b"worker base\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "worker base"]);

    let view_before = current_view(&ord);
    let worker_wc_before = view_before.workspace(b"worker").unwrap().clone();
    let default_wc_before = view_before.default_working_copy().clone();
    assert_ne!(worker_wc_before, default_wc_before);

    // Stage a file directly in worker's Git index, then modify it in the working
    // tree and save so Git export advances worker's HEAD and rescues the staged index.
    fs::write(ws_worker.join("staged_only.txt"), b"staged in worker\n").unwrap();
    assert!(git_in(&ws_worker, &["add", "staged_only.txt"])
        .status
        .success());
    fs::write(ws_worker.join("staged_only.txt"), b"working tree version\n").unwrap();

    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "advance worker head"]);

    let expected_worker_parent = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let save_op = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .expect("expected SAVE op before RESCUE");
        let input_view_id = save_op.input_view.as_ref().unwrap();
        let input_view = View::decode(&repo.store().get(input_view_id).unwrap()).unwrap();
        input_view.workspace(b"worker").unwrap().clone()
    };
    assert_ne!(expected_worker_parent, default_wc_before);

    let rescue = latest_rescue_change(&ord);
    assert_eq!(
        rescue.parents,
        vec![expected_worker_parent],
        "Git index rescue in secondary workspace must parent on active workspace revision, not default"
    );
}

#[test]
fn secondary_workspace_undo_head_reconciliation_selective_undo_and_bisect() {
    let ord = colocated_repo("ws-undo-bisect");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    // Give default its own commit on `main`.
    fs::write(ord.work().join("default_file.txt"), b"default\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "default commit"]);

    // Switch worker to its own branch and create two commits.
    ok_ord_in_process_in(&ord, &ws_worker, &["switch", "-c", "worker-branch"]);
    fs::write(ws_worker.join("w1.txt"), b"w1\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "w1"]);
    fs::write(ws_worker.join("w2.txt"), b"w2\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "w2"]);

    // 1. `ord undo` from worker undoes `w2` and reconciles worker's HEAD on `worker-branch`.
    ok_ord_in_process_in(&ord, &ws_worker, &["undo"]);
    let head_out = git_in(&ws_worker, &["symbolic-ref", "--short", "HEAD"]);
    assert!(head_out.status.success());
    assert_eq!(
        stdout(&head_out).trim(),
        "worker-branch",
        "undo in secondary workspace must keep worker HEAD reconciled on worker-branch"
    );
    assert!(ws_worker.join("w1.txt").exists());
    assert!(ord.work().join("default_file.txt").exists());

    // 2. Selective undo from worker reverts only worker's target op without touching default.
    fs::write(ws_worker.join("sel_bad.txt"), b"bad\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "sel bad"]);
    let sel_op_id = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .op_id
            .render()
    };
    fs::write(ws_worker.join("sel_keep.txt"), b"keep\n").unwrap();
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "sel keep"]);

    let default_wc_before_sel = current_view(&ord).default_working_copy().clone();
    ok_ord_in_process_in(
        &ord,
        &ws_worker,
        &["undo", "--op", &sel_op_id, "--selective", "--yes"],
    );
    assert!(
        !ws_worker.join("sel_bad.txt").exists(),
        "selective undo in worker must remove sel_bad.txt"
    );
    assert!(
        ws_worker.join("sel_keep.txt").exists(),
        "selective undo in worker must keep later sel_keep.txt"
    );
    assert_eq!(
        current_view(&ord).default_working_copy(),
        &default_wc_before_sel,
        "selective undo in worker must leave default workspace untouched"
    );
    ok_ord_in_process_in(&ord, &ws_worker, &["save", "-m", "after selective"]);

    // 3. `ord bisect start` from worker checks worker's cleanliness (ignoring dirty default)
    //    and records worker's active working copy as `original_revision`.
    fs::write(ord.work().join("default_dirty.txt"), b"dirty default\n").unwrap();
    ok_ord_in_process(&ord, &["status"]);
    let worker_wc_for_bisect = current_view(&ord).workspace(b"worker").unwrap().clone();
    let default_wc_for_bisect = current_view(&ord).default_working_copy().clone();
    assert_ne!(worker_wc_for_bisect, default_wc_for_bisect);

    let bisect_out = ok_ord_in_process_in(
        &ord,
        &ws_worker,
        &["bisect", "start", "--bad", "@-", "--good", "@---", "--json"],
    );
    let bisect_json = stdout(&bisect_out);
    assert!(
        bisect_json.contains(&worker_wc_for_bisect.render()),
        "bisect start in worker must record worker's working copy as original_revision, got:\n{bisect_json}"
    );
    ok_ord_in_process_in(&ord, &ws_worker, &["bisect", "reset"]);
}
