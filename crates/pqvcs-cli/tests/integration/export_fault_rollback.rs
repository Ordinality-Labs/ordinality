//! Fault-injection tests for resetting `.git/index` and `.ord/git/last-index-state`
//! during uncommitted coalesced export rollback (built only with `fault-injection`).

use std::fs;
use std::process::Output;

use pqvcs_cli::commands::verify::verify_repo;
use pqvcs_cli::git::sync;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_kernel::record::op_type;

use crate::in_process_runner::ok_ord_in_process;
use pqvcs_cli_test_support as common;
use pqvcs_cli_test_support::git::{colocated_with_save_repo, git, git_ok, git_text, init_git};
use pqvcs_cli_test_support::OrdHarness;

use super::export_fault_env::faulted;

const FAULT_EXIT: i32 = 86;
const MARKER: &str = ".ord/git/export-pending";
const LAST_INDEX_STATE: &str = ".ord/git/last-index-state";
const STRICT_FSCK_ARGS: &[&str] = &[
    "-c",
    "core.commitGraph=false",
    "-c",
    "core.multiPackIndex=false",
    "fsck",
    "--strict",
    "--no-reflogs",
    "--no-progress",
];

fn isolate_in_process_env(ord: &OrdHarness) -> EnvGuard {
    let mut env = EnvGuard::new();
    env.set("HOME", ord.dir());
    env.set("USERPROFILE", ord.dir());
    env.set("XDG_CONFIG_HOME", ord.dir().join(".config"));
    env.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
    env.set("PQVCS_KEY_DIR", ord.key_dir());
    env.set("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir());
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("LC_ALL", "C");
    env.set("GIT_AUTHOR_NAME", "Ord Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Ord Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_GIT",
        "ORD_TEST_INDEX_RETRY_MS",
        "ORD_TEST_FAULT",
        "ORD_TEST_FAULT_DIR",
    ] {
        env.remove(variable);
    }
    env
}

fn assert_exited_at(ord: &OrdHarness, out: &Output, point: &str) {
    assert_eq!(out.status.code(), Some(FAULT_EXIT), "{out:?}");
    assert!(
        ord.dir().join(format!("{point}.reached")).is_file(),
        "expected fault point {point} to be reached"
    );
    assert!(
        ord.work().join(MARKER).is_file(),
        "expected export marker to remain on disk after crash"
    );
}

fn op_counts(ord: &OrdHarness) -> (usize, usize, usize) {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = pqvcs_cli::ops::OpIndex::open_read_only(&repo).unwrap();
    let exports = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::GIT_EXPORT)
        .count();
    let rescues = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    (idx.ops().len(), exports, rescues)
}

fn verify_clean_repo(ord: &OrdHarness) {
    assert!(
        !ord.work().join(MARKER).exists(),
        "marker must be removed after rollback"
    );
    git_ok(ord, STRICT_FSCK_ARGS);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(summary.report.unrecovered_tail_bytes, 0);
}

#[test]
fn coalesced_save_crash_at_index_renamed_rolls_back_index_and_avoids_spurious_rescue() {
    let ord = colocated_with_save_repo("export-fault-rollback-save-index-renamed");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let before_tree = git_text(&ord, &["rev-parse", "HEAD^{tree}"]);
    let before_head = git_text(&ord, &["symbolic-ref", "HEAD"]);
    let (ops_before, exports_before, rescues_before) = op_counts(&ord);

    fs::write(ord.work().join("aborted.txt"), "aborted save\n").unwrap();
    let out = faulted(&ord, "index-renamed", &["save", "-m", "aborted"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-renamed");

    assert_ne!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main
    );
    assert!(
        git(&ord, ["ls-files", "--error-unmatch", "aborted.txt"])
            .status
            .success(),
        "aborted.txt should have been installed into .git/index before crash"
    );
    assert_eq!(op_counts(&ord).0, ops_before);

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main
    );
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), before_head);
    assert_eq!(git_text(&ord, &["write-tree"]), before_tree);
    assert!(
        git_text(&ord, &["diff", "--cached"]).is_empty(),
        "git diff --cached must be empty after rollback"
    );
    let state_text = fs::read_to_string(ord.work().join(LAST_INDEX_STATE)).unwrap();
    assert!(
        state_text.contains(&format!("tree = {before_tree}")),
        "expected last-index-state to bind to restored commit tree {before_tree}, got:\n{state_text}"
    );
    assert_eq!(
        op_counts(&ord),
        (ops_before, exports_before, rescues_before)
    );

    ok_ord_in_process(&ord, &["git", "sync"]);
    assert_eq!(
        op_counts(&ord).2,
        rescues_before,
        "subsequent ord git sync must not create a rescue revision"
    );

    fs::write(ord.work().join("after.txt"), "after recovery\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "after recovery"]);
    assert_eq!(
        op_counts(&ord).2,
        rescues_before,
        "subsequent ord save must not create a rescue revision"
    );
}

#[test]
fn coalesced_save_from_unborn_head_crash_at_index_renamed_resets_index_empty_and_removes_cache() {
    let ord = OrdHarness::new_executable("export-fault-rollback-unborn-index-renamed");
    init_git(&ord, "false");
    ok_ord_in_process(&ord, &["init"]);
    let (ops_before, exports_before, rescues_before) = op_counts(&ord);

    fs::write(ord.work().join("first.txt"), "first\n").unwrap();
    let out = faulted(&ord, "index-renamed", &["save", "-m", "first"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-renamed");

    assert!(
        git(&ord, ["ls-files", "--error-unmatch", "first.txt"])
            .status
            .success(),
        "first.txt should have been written to .git/index before crash"
    );
    assert_eq!(op_counts(&ord).0, ops_before);

    // Ensure a stale last-index-state would be cleaned up even if present.
    fs::create_dir_all(ord.work().join(".ord/git")).unwrap();
    fs::write(ord.work().join(LAST_INDEX_STATE), "format = 2\n").unwrap();

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert!(
        !git(&ord, ["rev-parse", "--verify", "HEAD"])
            .status
            .success(),
        "HEAD must be restored to unborn"
    );
    assert!(
        git_text(&ord, &["ls-files"]).is_empty(),
        ".git/index must be reset to empty for unborn HEAD"
    );
    assert!(
        git_text(&ord, &["diff", "--cached"]).is_empty(),
        "git diff --cached must be empty after unborn rollback"
    );
    assert!(
        !ord.work().join(LAST_INDEX_STATE).exists(),
        ".ord/git/last-index-state must be removed when rolling back to unborn HEAD"
    );
    assert_eq!(
        op_counts(&ord),
        (ops_before, exports_before, rescues_before)
    );

    ok_ord_in_process(&ord, &["save", "-m", "real first"]);
    assert_eq!(
        op_counts(&ord).2,
        rescues_before,
        "subsequent ord save after unborn rollback must not create a rescue revision"
    );
}

#[test]
fn coalesced_switch_crash_at_index_renamed_rolls_back_index_and_avoids_spurious_rescue() {
    let ord = colocated_with_save_repo("export-fault-rollback-switch-index-renamed");
    ok_ord_in_process(&ord, &["branch", "create", "other"]);
    ok_ord_in_process(&ord, &["switch", "other"]);
    fs::write(ord.work().join("switched.txt"), "on other\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "commit on other"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    let before_main = git_text(&ord, &["rev-parse", "HEAD"]);
    let before_tree = git_text(&ord, &["rev-parse", "HEAD^{tree}"]);
    let before_head = git_text(&ord, &["symbolic-ref", "HEAD"]);
    let (ops_before, exports_before, rescues_before) = op_counts(&ord);

    // Match `other`'s tree in the working copy so `ord switch other` takes the
    // coalesced `skip_checkout` path (`before_oplog_commit_without_checkout`)
    // while still moving HEAD and resetting `.git/index` to a different tree.
    fs::write(ord.work().join("switched.txt"), "on other\n").unwrap();
    let out = faulted(&ord, "index-renamed", &["switch", "other", "--discard"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-renamed");

    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]),
        "refs/heads/other"
    );
    assert!(
        git(&ord, ["ls-files", "--error-unmatch", "switched.txt"])
            .status
            .success(),
        "switched.txt should have been installed into .git/index before crash"
    );
    assert_eq!(op_counts(&ord).0, ops_before);

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert_eq!(git_text(&ord, &["rev-parse", "HEAD"]), before_main);
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), before_head);
    assert_eq!(git_text(&ord, &["write-tree"]), before_tree);
    assert!(git_text(&ord, &["diff", "--cached"]).is_empty());
    let state_text = fs::read_to_string(ord.work().join(LAST_INDEX_STATE)).unwrap();
    assert!(
        state_text.contains(&format!("tree = {before_tree}")),
        "expected last-index-state to bind to restored commit tree {before_tree}, got:\n{state_text}"
    );
    assert_eq!(
        op_counts(&ord),
        (ops_before, exports_before, rescues_before)
    );

    ok_ord_in_process(&ord, &["git", "sync"]);
    assert_eq!(op_counts(&ord).2, rescues_before);
}

#[test]
fn rollback_preserves_user_staged_changes_made_after_crash() {
    let ord = colocated_with_save_repo("export-fault-rollback-preserve-user-staged");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);

    fs::write(ord.work().join("aborted.txt"), "aborted save\n").unwrap();
    let out = faulted(&ord, "index-done", &["save", "-m", "aborted"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-done");

    // User stages manual edits in Git before the next ord command runs.
    fs::write(ord.work().join("manual.txt"), "manual staged\n").unwrap();
    git_ok(&ord, &["add", "manual.txt"]);
    let user_staged_tree = git_text(&ord, &["write-tree"]);

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main
    );
    assert_eq!(
        git_text(&ord, &["write-tree"]),
        user_staged_tree,
        "rollback must preserve user-staged index changes"
    );
    assert!(
        git(&ord, ["ls-files", "--error-unmatch", "manual.txt"])
            .status
            .success(),
        "manual.txt must remain staged in .git/index"
    );
}

#[test]
fn rollback_defers_index_reset_while_foreign_index_lock_is_held_and_completes_after_unlock() {
    let ord = colocated_with_save_repo("export-fault-rollback-foreign-lock");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let before_tree = git_text(&ord, &["rev-parse", "HEAD^{tree}"]);

    fs::write(ord.work().join("aborted.txt"), "aborted save\n").unwrap();
    let out = faulted(&ord, "index-done", &["save", "-m", "aborted"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-done");
    let aborted_tree = git_text(&ord, &["write-tree"]);
    assert_ne!(aborted_tree, before_tree);

    let lock_path = ord.work().join(".git/index.lock");
    let foreign_bytes = b"DIRC\0\0\0\x02foreign-lock";
    fs::write(&lock_path, foreign_bytes).unwrap();

    {
        let mut env = isolate_in_process_env(&ord);
        env.set("ORD_TEST_INDEX_RETRY_MS", "0");
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    assert_eq!(
        fs::read(&lock_path).unwrap(),
        foreign_bytes,
        "foreign index.lock must not be removed or altered"
    );
    assert!(
        ord.work().join(MARKER).is_file(),
        ".ord/git/export-pending must remain while foreign index.lock blocks rollback"
    );
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main,
        "refs/heads/main should already be rolled back"
    );

    // Clear the foreign lock and run recovery again.
    fs::remove_file(&lock_path).unwrap();
    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main
    );
    assert_eq!(git_text(&ord, &["write-tree"]), before_tree);
    assert!(git_text(&ord, &["diff", "--cached"]).is_empty());
    let state_text = fs::read_to_string(ord.work().join(LAST_INDEX_STATE)).unwrap();
    assert!(
        state_text.contains(&format!("tree = {before_tree}")),
        "expected last-index-state to bind to restored commit tree {before_tree}, got:\n{state_text}"
    );
}

#[test]
fn rollback_removes_last_index_state_when_replacement_refs_exist() {
    let ord = colocated_with_save_repo("export-fault-rollback-replacement-refs");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let before_tree = git_text(&ord, &["rev-parse", "HEAD^{tree}"]);

    fs::write(ord.work().join("aborted.txt"), "aborted save\n").unwrap();
    let out = faulted(&ord, "index-renamed", &["save", "-m", "aborted"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-renamed");

    // Add a replacement ref and ensure last-index-state exists before rollback.
    let replace_dir = ord.work().join(".git/refs/replace");
    fs::create_dir_all(&replace_dir).unwrap();
    fs::write(
        replace_dir.join("0000000000000000000000000000000000000001"),
        format!("{before_main}\n"),
    )
    .unwrap();
    fs::write(ord.work().join(LAST_INDEX_STATE), "format = 2\n").unwrap();

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }

    verify_clean_repo(&ord);
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main
    );
    assert_eq!(git_text(&ord, &["write-tree"]), before_tree);
    assert!(git_text(&ord, &["diff", "--cached"]).is_empty());
    assert!(
        !ord.work().join(LAST_INDEX_STATE).exists(),
        ".ord/git/last-index-state must be removed when replacement refs disable caching"
    );
}
