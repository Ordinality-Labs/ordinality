//! Integration tests for `.ord/tree-stats.cache` conflict summary persistence
//! across `restore`, `stash`, and `file untrack`, and read-only conflict
//! callers (`log`, `log --json`, `conflicts()` revset, `workspace list`,
//! `pr check`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_core::helpers::load_view;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_cli_test_support::{assert_ok, OrdHarness};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

fn current_wc_tree_id(ord: &OrdHarness) -> pqvcs_kernel::hash::ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = pqvcs_cli_core::ops::OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    let view = load_view(repo.store(), view_id).unwrap();
    let rev_id = repo.workspace_working_copy(&view).unwrap();
    let change = Change::decode(&repo.store().get(rev_id).unwrap()).unwrap();
    change.tree
}

fn assert_tree_cached_clean(ord: &OrdHarness, label: &str) {
    let tree_id = current_wc_tree_id(ord);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let mut cache = TreeCache::with_local_stats(repo.store(), &repo);
    assert!(
        cache.cached_clean_subtree_stats(&tree_id).is_some(),
        "expected .ord/tree-stats.cache to record ConflictState::Clean for current tree after {label}"
    );
}

#[test]
fn restore_stash_and_file_untrack_persist_clean_conflict_summary() {
    let ord = OrdHarness::shared("tree-conflict-cache-persist");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "base"]), "save base");
    assert_tree_cached_clean(&ord, "save");

    // 1. `ord restore` persists ConflictState::Clean for the restored tree.
    fs::write(ord.work().join("a.txt"), b"modified-a\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "edit a"]), "save edit");
    assert_ok(
        &ord.run_in_process(["restore", "--from", "@-", "a.txt"]),
        "restore",
    );
    assert_tree_cached_clean(&ord, "restore");

    // 2. `ord stash push` and `ord stash pop` persist ConflictState::Clean.
    fs::write(ord.work().join("a.txt"), b"wip-for-stash\n").unwrap();
    assert_ok(
        &ord.run_in_process(["stash", "push", "-m", "wip"]),
        "stash push",
    );
    assert_tree_cached_clean(&ord, "stash push");

    assert_ok(&ord.run_in_process(["stash", "pop"]), "stash pop");
    assert_tree_cached_clean(&ord, "stash pop");

    // 3. `ord file untrack` persists ConflictState::Clean.
    fs::write(ord.work().join(".gitignore"), b"b.txt\n").unwrap();
    assert_ok(
        &ord.run_in_process(["file", "untrack", "b.txt"]),
        "file untrack",
    );
    assert_tree_cached_clean(&ord, "file untrack");
}

#[test]
fn read_only_conflict_callers_succeed_with_seeded_cache_on_clean_and_conflicted_repos() {
    let ord = OrdHarness::shared("tree-conflict-cache-readonly");
    assert_ok(&ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    assert_ok(&ord.run_in_process(["save", "-m", "base"]), "save base");
    assert_ok(&ord.run_in_process(["switch", "main"]), "switch main");
    assert_tree_cached_clean(&ord, "clean base");

    // Clean repo: log (text & JSON), conflicts() revset, workspace list, pr check.
    let log_text = ord.run_in_process(["log"]);
    assert_ok(&log_text, "clean log");
    let log_json = ord.run_in_process(["log", "--json"]);
    assert_ok(&log_json, "clean log --json");
    let revset_clean = ord.run_in_process(["log", "-r", "conflicts()"]);
    assert_ok(&revset_clean, "clean conflicts()");
    assert!(
        String::from_utf8_lossy(&revset_clean.stdout)
            .trim()
            .is_empty(),
        "clean repo should have no conflicts() matches"
    );
    let ws_list = ord.run_in_process(["workspace", "list", "--status"]);
    assert_ok(&ws_list, "clean workspace list --status");
    let pr_check_clean = ord.run_in_process(["pr", "check", "--base", "main"]);
    assert!(
        String::from_utf8_lossy(&pr_check_clean.stdout).contains("Working Copy: clean"),
        "expected clean working copy in pr check output: {}",
        String::from_utf8_lossy(&pr_check_clean.stdout)
    );

    // Now create a real conflict between two branches and verify all read-only
    // callers still detect the conflict accurately.
    assert_ok(
        &ord.run_in_process(["branch", "create", "feature"]),
        "branch create feature",
    );
    fs::write(ord.work().join("shared.txt"), b"main-edit\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "main edit"]),
        "save main",
    );

    assert_ok(&ord.run_in_process(["switch", "feature"]), "switch feature");
    fs::write(ord.work().join("shared.txt"), b"feature-edit\n").unwrap();
    assert_ok(
        &ord.run_in_process(["save", "-m", "feature edit"]),
        "save feature",
    );

    assert_ok(&ord.run_in_process(["merge", "main"]), "merge main");

    let pr_check_conflicted = ord.run_in_process(["pr", "check", "--base", "main"]);
    assert!(
        String::from_utf8_lossy(&pr_check_conflicted.stdout).contains("conflict"),
        "pr check must report conflicts on conflicted working copy: {}",
        String::from_utf8_lossy(&pr_check_conflicted.stdout)
    );

    let revset_conflicted = ord.run_in_process(["log", "-r", "conflicts()"]);
    assert_ok(&revset_conflicted, "conflicted conflicts()");
    assert!(
        !String::from_utf8_lossy(&revset_conflicted.stdout)
            .trim()
            .is_empty(),
        "conflicted repo must report conflicted revision in conflicts()"
    );

    let log_json_conflicted = ord.run_in_process(["log", "--json"]);
    assert_ok(&log_json_conflicted, "conflicted log --json");
    assert!(
        String::from_utf8_lossy(&log_json_conflicted.stdout).contains("\"has_conflict\":true")
            || String::from_utf8_lossy(&log_json_conflicted.stdout)
                .contains("\"has_conflict\": true"),
        "log --json must report has_conflict=true on conflicted revision: {}",
        String::from_utf8_lossy(&log_json_conflicted.stdout)
    );

    let ws_list_conflicted = ord.run_in_process(["workspace", "list", "--status"]);
    assert_ok(&ws_list_conflicted, "conflicted workspace list --status");
    assert!(
        String::from_utf8_lossy(&ws_list_conflicted.stdout).contains("conflict"),
        "workspace list --status must report conflict status on conflicted workspace: {}",
        String::from_utf8_lossy(&ws_list_conflicted.stdout)
    );
}
