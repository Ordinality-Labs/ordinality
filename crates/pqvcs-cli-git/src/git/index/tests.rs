//! Tests for the Git index update: in-progress detection, the rescue
//! capture, the reset, skip-worktree marking and lock contention.
//!
//! Capture and marking tests inject short retry schedules. Reset tests
//! exercise a single attempt; the Bridge retries the whole reset cycle.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::HashAlgorithm;

use super::*;
use crate::git::binary::test_support::{fake_git, isolate_git_env, EnvGuard};
use crate::git::config::{AutoCrlf, Eol, RefStorage};

/// Retry waits of 1 ms keep the lock tests fast; the production schedule
/// is a default argument, so the tests exercise the same code paths with
/// an injected schedule.
const FAST: [u64; 5] = [1, 1, 1, 1, 1];

struct Scratch {
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = pqvcs_cli_core::test_tmp::temp_root()
            .join(format!("ord-index-{name}-{}-{stamp}", std::process::id()));
        let home = root.join("home");
        let work = root.join("work");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&work).unwrap();
        Scratch { root, home, work }
    }

    fn git_dir(&self) -> PathBuf {
        self.work.join(".git")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn isolate(command: &mut Command, scratch: &Scratch) {
    command
        .env("HOME", &scratch.home)
        .env("USERPROFILE", &scratch.home)
        .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
    ] {
        command.env_remove(variable);
    }
}

fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    command.current_dir(&scratch.work).args(args);
    isolate(&mut command, scratch);
    command.output().unwrap()
}

fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
    let out = run_git(scratch, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

fn init_scratch(name: &str) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let init = run_git(&scratch, &["init", "--quiet", "--template=", "-b", "main"]);
    if !init.status.success() {
        eprintln!("skipping Git-dependent index test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn find_git(scratch: &Scratch) -> Option<Git> {
    match Git::find(&scratch.work) {
        Ok(git) => Some(git),
        Err(unavailable) => {
            eprintln!("skipping Git-dependent index test: {}", unavailable.0);
            None
        }
    }
}

fn test_config(sparse_checkout: bool) -> GitConfig {
    GitConfig {
        autocrlf: AutoCrlf::False,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
        lfs_storage: None,
        hooks_path: None,
    }
}

fn output_text(out: &Output) -> String {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

fn id_from_hex(text: &str) -> GitId {
    let bytes = hex::decode(text).unwrap();
    let format = match bytes.len() {
        20 => ObjectFormat::Sha1,
        32 => ObjectFormat::Sha256,
        other => panic!("unexpected hex length {other}"),
    };
    GitId::new(format, &bytes).unwrap()
}

fn head_tree(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(
        scratch,
        &["rev-parse", "HEAD^{tree}"],
    )))
}

fn head_id(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["rev-parse", "HEAD"])))
}

fn commit_file(scratch: &Scratch, path: &str, content: &str) {
    fs::write(scratch.work.join(path), content).unwrap();
    git_ok(scratch, &["add", path]);
    git_ok(scratch, &["commit", "--quiet", "-m", path]);
}

fn write_tree(scratch: &Scratch) -> GitId {
    id_from_hex(&output_text(&git_ok(scratch, &["write-tree"])))
}

fn ls_files_t(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["ls-files", "-t"]))
}

fn status_porcelain(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["status", "--porcelain"]))
}

#[test]
fn in_progress_reports_each_marker() {
    let scratch = Scratch::new("markers");
    let git_dir = scratch.work.join("gitdir");
    fs::create_dir_all(&git_dir).unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);

    for (name, is_dir, operation) in [
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("MERGE_HEAD", false, "merge"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
        ("sequencer", true, "sequencer"),
    ] {
        let path = git_dir.join(name);
        if is_dir {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, b"0123456789012345678901234567890123456789\n").unwrap();
        }
        assert_eq!(
            in_progress(&git_dir).unwrap(),
            Some(operation),
            "marker {name}"
        );
        if is_dir {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(in_progress(&git_dir).unwrap(), None, "cleared {name}");
    }

    // A file where a directory is expected is not an operation.
    fs::write(git_dir.join("rebase-merge"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), None);
    fs::remove_file(git_dir.join("rebase-merge")).unwrap();

    // A rebase that stopped at a merge conflict leaves both rebase-merge/
    // and MERGE_HEAD; the operation is the rebase.
    fs::create_dir(git_dir.join("rebase-merge")).unwrap();
    fs::write(git_dir.join("MERGE_HEAD"), b"x").unwrap();
    assert_eq!(in_progress(&git_dir).unwrap(), Some("rebase"));
}

#[test]
fn capture_is_clean_when_staged_matches_head() {
    let Some(scratch) = init_scratch("capture-clean") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

#[test]
fn capture_is_clean_for_empty_index_on_unborn_head() {
    let Some(scratch) = init_scratch("capture-unborn-empty") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    assert_eq!(output_text(&git_ok(&scratch, &["ls-files"])), "");
    let outcome = capture_staged_with(&git, None, None, &FAST).unwrap();
    match outcome {
        CaptureOutcome::Clean(captured) => {
            assert_eq!(captured.staged, empty_tree(captured.staged.format()));
        }
        other => panic!("expected clean empty unborn index, got {other:?}"),
    }
}

#[test]
fn capture_rescues_staged_tree_differing_from_both() {
    let Some(scratch) = init_scratch("capture-rescue") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    let staged = write_tree(&scratch);
    assert_ne!(staged, tree);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    match outcome {
        CaptureOutcome::Rescue(captured) => assert_eq!(captured.staged, staged),
        other => panic!("expected rescue, got {other:?}"),
    }
}

#[test]
fn capture_is_clean_when_staged_matches_working_copy() {
    let Some(scratch) = init_scratch("capture-wc") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    // The working copy's Clean_Conversion holds the same content as the
    // index: the staged work is already snapshotted, nothing to rescue.
    let staged = write_tree(&scratch);
    let outcome = capture_staged_with(&git, Some(&tree), Some(&staged), &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

fn capture_with_write_tree_output(name: &str, output: &str) -> Result<CaptureOutcome, CliError> {
    let scratch = Scratch::new(name);
    fs::create_dir_all(scratch.git_dir()).unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = write-tree ]; then\n        printf '%s' '{output}'\n        exit 0\n    fi\ndone\nexit 0\n"
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"write-tree\" (\r\n  <nul set /p\"={output}\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto scan\r\n"
    );
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("index-write-tree");
    let fake = fake_git(_bin_dir.path(), "git-write-tree", &unix, &windows);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let git = Git::find(&scratch.work).unwrap();
    capture_staged_with(&git, None, None, &FAST)
}

#[test]
fn malformed_write_tree_output_is_a_hard_git_data_error() {
    for (name, output) in [("nonhex", "zz"), ("short", &"a".repeat(20)), ("empty", "")] {
        let result = capture_with_write_tree_output(name, output);
        assert!(
            matches!(
                result,
                Err(CliError::GitData("malformed git write-tree output"))
            ),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn write_tree_output_accepts_a_sha256_length_id() {
    let result = capture_with_write_tree_output("sha256", &"a".repeat(64)).unwrap();
    match result {
        CaptureOutcome::Rescue(captured) => {
            assert_eq!(captured.staged.format(), ObjectFormat::Sha256);
            assert_eq!(captured.staged.bytes(), &[0xaa; 32]);
        }
        other => panic!("expected rescue, got {other:?}"),
    }
}

#[test]
fn reset_makes_git_status_clean() {
    let Some(scratch) = init_scratch("reset-clean") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let head = head_id(&scratch);
    // Diverge the index from HEAD, as a HEAD change would leave it.
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);
    assert_ne!(status_porcelain(&scratch), "");

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    assert_eq!(
        status_porcelain(&scratch),
        "",
        "git status must be clean after the reset"
    );
}

#[test]
fn sparse_marks_survive_reset() {
    let Some(scratch) = init_scratch("reset-sparse") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    let before = ls_files_t(&scratch);
    assert!(
        before.contains("S dir2/b.txt"),
        "setup sparse marks: {before}"
    );

    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(
        after.contains("S dir2/b.txt"),
        "skip-worktree mark must survive the reset: {after}"
    );
    assert_eq!(
        status_porcelain(&scratch),
        "",
        "git status must stay clean in the sparse checkout"
    );
}

#[test]
fn lock_makes_reset_pending_and_retry_remembers_sparse() {
    let Some(scratch) = init_scratch("reset-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();

    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    let ResetOutcome::Pending(pending) = outcome else {
        panic!("locked index must be pending: {outcome:?}");
    };
    assert_eq!(pending.target, ResetTarget::Commit(head.clone()));
    assert!(
        pending.sparse.iter().any(|p| p == b"dir2/b.txt"),
        "the sparse marks must be captured in the pending state: {:?}",
        pending.sparse
    );

    fs::remove_file(&lock).unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = retry_pending_reset(&git, &test_config(true), &pending, &expected, None).unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(
        after.contains("S dir2/b.txt"),
        "the retried reset must re-apply the remembered sparse marks: {after}"
    );
    assert_eq!(status_porcelain(&scratch), "");
}

#[test]
fn reset_goes_pending_instead_of_waiting_for_the_index_lock() {
    let Some(scratch) = init_scratch("reset-no-wait") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let target = ResetTarget::Commit(head_id(&scratch));
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);
    let before = ls_files_t(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();

    let outcome = reset_to_head(&git, &test_config(false), &target, &expected, None).unwrap();
    fs::remove_file(&lock).unwrap();

    assert_eq!(
        outcome,
        ResetOutcome::Pending(PendingReset {
            target,
            sparse: Vec::new(),
        })
    );
    assert_eq!(
        snapshot_index(&scratch.git_dir()).unwrap(),
        expected,
        "the index bytes must be untouched"
    );
    assert_eq!(ls_files_t(&scratch), before, "the index must be untouched");
}

#[test]
fn bridge_owned_lock_is_unique_and_explicitly_removable() {
    let scratch = Scratch::new("owned-lock");
    let git_dir = scratch.git_dir();
    fs::create_dir_all(&git_dir).unwrap();

    let first = OwnedIndexLock::acquire(&git_dir).unwrap().unwrap();
    assert!(fs::read(git_dir.join("index.lock"))
        .unwrap()
        .starts_with(INDEX_LOCK_OWNER_MAGIC));
    assert!(OwnedIndexLock::acquire(&git_dir).unwrap().is_none());

    first.remove().unwrap();
    assert!(!git_dir.join("index.lock").exists());
    assert!(OwnedIndexLock::acquire(&git_dir).unwrap().is_some());
}

#[test]
fn crashed_bridge_lock_and_temp_files_are_recovered_before_reset() {
    let Some(scratch) = init_scratch("recover-owned-index-artifacts") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let target = ResetTarget::Commit(head_id(&scratch));
    let expected = snapshot_index(&scratch.git_dir()).unwrap();

    // Forgetting the guard reproduces the artifacts a process exit leaves:
    // the owned lock remains, and no destructor removes temporary files.
    let crashed = OwnedIndexLock::acquire(&scratch.git_dir())
        .unwrap()
        .unwrap();
    std::mem::forget(crashed);
    let temps = [
        "ord-index.999999.0.tmp",
        "ord-index.999999.0.tmp.lock",
        "ord-index-lock.999999.0.tmp",
        "sor-index.999999.0.tmp",
        "sor-index.999999.0.tmp.lock",
        "sor-index-lock.999999.0.tmp",
    ];
    for name in temps {
        fs::write(scratch.git_dir().join(name), b"interrupted").unwrap();
    }
    let decoys = ["ord-index-notes", "sor-index-notes"];
    for name in decoys {
        fs::write(scratch.git_dir().join(name), b"not a temporary index").unwrap();
    }
    // Alternate GIT_INDEX_FILE indexes that share either the current or legacy
    // prefix and suffix but not the exact generated pid.seq grammar are user-owned.
    let alternates = [
        "ord-index.backup.tmp",
        "ord-index.backup.tmp.lock",
        "ord-index.1.tmp",
        "ord-index.1.2.3.tmp",
        "ord-index-lock.mine.tmp",
        "ord-index-lock.999999.0.tmp.lock",
        "sor-index.backup.tmp",
        "sor-index.backup.tmp.lock",
        "sor-index.1.tmp",
        "sor-index.1.2.3.tmp",
        "sor-index-lock.mine.tmp",
        "sor-index-lock.999999.0.tmp.lock",
    ];
    for name in alternates {
        fs::write(scratch.git_dir().join(name), b"user staging").unwrap();
    }

    let outcome = reset_to_head(&git, &test_config(false), &target, &expected, None).unwrap();

    assert_eq!(outcome, ResetOutcome::Updated);
    assert!(
        !scratch.git_dir().join("index.lock").exists(),
        "the crashed bridge lock was not recovered"
    );
    for name in temps {
        assert!(
            !scratch.git_dir().join(name).exists(),
            "interrupted temporary file {name} was not removed"
        );
    }
    for name in decoys {
        assert_eq!(
            fs::read(scratch.git_dir().join(name)).unwrap(),
            b"not a temporary index",
            "decoy {name} was modified or deleted"
        );
    }
    for name in alternates {
        assert_eq!(
            fs::read(scratch.git_dir().join(name)).unwrap(),
            b"user staging",
            "alternate index {name} was deleted"
        );
    }
    assert_eq!(status_porcelain(&scratch), "");
}

#[test]
fn temp_index_uses_ord_prefix_and_matcher_accepts_only_strict_ord_and_legacy_sor_names() {
    let scratch = Scratch::new("temp-index-name");
    let temp = TempIndex::new(&scratch.git_dir());
    let name = temp.path.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with(&format!("ord-index.{}.", std::process::id())),
        "expected ord-index.<pid>.<seq>.tmp, got {name}"
    );
    assert!(name.ends_with(".tmp"));
    assert!(is_index_temp_name(name));

    for valid in [
        "ord-index.123.0.tmp",
        "ord-index.123.0.tmp.lock",
        "ord-index-lock.123.0.tmp",
        "sor-index.123.0.tmp",
        "sor-index.123.0.tmp.lock",
        "sor-index-lock.123.0.tmp",
    ] {
        assert!(is_index_temp_name(valid), "{valid} should match");
    }
    for invalid in [
        "ord-index-notes",
        "sor-index-notes",
        "ord-index.backup.tmp",
        "ord-index.1.tmp",
        "ord-index.1.2.3.tmp",
        "ord-index-lock.123.0.tmp.lock",
        "sor-index.backup.tmp",
        "sor-index.1.tmp",
        "sor-index.1.2.3.tmp",
        "sor-index-lock.123.0.tmp.lock",
        "index.lock",
    ] {
        assert!(!is_index_temp_name(invalid), "{invalid} should not match");
    }
}

#[test]
fn reset_reports_changed_without_overwriting_newly_staged_content() {
    let Some(scratch) = init_scratch("reset-changed") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "a.txt", "two\n");
    let head = head_id(&scratch);
    let previous = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    git_ok(&scratch, &["read-tree", &previous]);

    let captured = snapshot_index(&scratch.git_dir()).unwrap();
    fs::write(scratch.work.join("staged.txt"), "brand new hunk\n").unwrap();
    git_ok(&scratch, &["add", "staged.txt"]);
    let staged_tree = write_tree(&scratch);

    let outcome = reset_to_head(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &captured,
        None,
    )
    .unwrap();
    assert!(matches!(outcome, ResetOutcome::Changed(_)), "{outcome:?}");
    assert_eq!(
        write_tree(&scratch),
        staged_tree,
        "newly staged content must remain untouched"
    );
}

#[test]
fn lock_makes_capture_pending_then_succeeds() {
    let Some(scratch) = init_scratch("capture-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let tree = head_tree(&scratch);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert_eq!(outcome, CaptureOutcome::Pending);
    fs::remove_file(&lock).unwrap();
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
}

#[test]
fn in_progress_leaves_everything_alone() {
    let Some(scratch) = init_scratch("in-progress") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    fs::write(scratch.work.join("a.txt"), "two\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    fs::write(
        scratch.git_dir().join("MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();
    let before = ls_files_t(&scratch);

    let capture = capture_staged_with(&git, None, None, &FAST).unwrap();
    assert_eq!(capture, CaptureOutcome::InProgress("merge"));
    let head = head_id(&scratch);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let reset = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(reset, ResetOutcome::InProgress("merge"));

    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let mark = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(mark, MarkOutcome::InProgress("merge"));

    assert_eq!(
        ls_files_t(&scratch),
        before,
        "the index must be untouched while an operation is in progress"
    );
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "no bridge state may be written while an operation is in progress"
    );
}

#[test]
fn mark_and_unmark_roundtrip_with_state_file() {
    let Some(scratch) = init_scratch("mark-roundtrip") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("S a.txt"), "a.txt must be marked: {tags}");
    assert!(tags.contains("H b.txt"), "b.txt must stay normal: {tags}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"a.txt".to_vec()].into_iter().collect()
    );

    let outcome = mark_with(&git, &repo, &[], &[b"a.txt".to_vec()], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("H a.txt"), "a.txt must be unmarked: {tags}");
    assert!(bridge_marked(&repo).unwrap().is_empty());
}

#[test]
fn mark_drops_paths_missing_from_the_index() {
    let Some(scratch) = init_scratch("mark-missing") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // `git update-index --skip-worktree` fails on paths outside the
    // index; the bridge drops them instead.
    let outcome = mark_with(&git, &repo, &[b"gone.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(bridge_marked(&repo).unwrap().is_empty());
    let tags = ls_files_t(&scratch);
    assert!(!tags.contains("S "), "nothing may be marked: {tags}");
}

#[test]
fn lock_makes_mark_pending_then_succeeds() {
    let Some(scratch) = init_scratch("mark-pending") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "a pending marking must not write state yet"
    );
    fs::remove_file(&lock).unwrap();
    let outcome = mark_with(&git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S a.txt"));
}

/// Removes Windows' verbatim canonical-path prefix for batch files.
#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

/// Resolves the real Git binary on PATH.
fn which_git() -> Option<PathBuf> {
    let out = if cfg!(windows) {
        Command::new("where").arg("git").output().ok()?
    } else {
        Command::new("which").arg("git").output().ok()?
    };
    let text = String::from_utf8(out.stdout).ok()?;
    let first = text.lines().next()?.trim().to_owned();
    let path = PathBuf::from(first);
    path.exists().then_some(path)
}

/// A logging wrapper around the real Git: every invocation appends its
/// arguments to `log`, then runs the real binary.
fn logging_git(log: &Path) -> Option<(crate::git::binary::test_support::TestDir, PathBuf)> {
    let real = which_git()?;
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\necho \"$@\" >> {}\nexec {} \"$@\"\n",
        crate::git::binary::test_support::shell_quote(log),
        crate::git::binary::test_support::shell_quote(&real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log),
        batch_path(&real)
    );
    let bin_dir = crate::git::binary::test_support::TestDir::new_executable("index-logging-git");
    let shim = fake_git(bin_dir.path(), "git-logging", &unix, &windows);
    Some((bin_dir, shim))
}

#[test]
fn sparse_listing_starts_no_git_process_when_sparse_is_off() {
    let Some(scratch) = init_scratch("sparse-noop") else {
        return;
    };
    let log = scratch.root.join("git-invocations.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);

    let Some(git) = find_git(&scratch) else {
        return;
    };
    // The construction runs `git version`; the log measurement starts now.
    let _ = fs::remove_file(&log);

    let cfg = test_config(false);
    let paths = sparse_paths(&git, &cfg).unwrap();
    assert!(paths.is_empty());
    assert!(
        !log.exists(),
        "no Git process may start when sparse checkout is off: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    // With sparse checkout configured, the listing does run.
    let cfg = test_config(true);
    let _ = sparse_paths(&git, &cfg).unwrap();
    assert!(
        log.exists(),
        "sparse checkout on must list the marks through Git"
    );

    // Same when only `.git/info/sparse-checkout` exists. The empty
    // `--template=` init never made the info directory.
    let _ = fs::remove_file(&log);
    fs::create_dir_all(scratch.git_dir().join("info")).unwrap();
    fs::write(
        scratch.git_dir().join("info").join("sparse-checkout"),
        b"/*\n",
    )
    .unwrap();
    let cfg = test_config(false);
    let _ = sparse_paths(&git, &cfg).unwrap();
    assert!(
        log.exists(),
        "an info/sparse-checkout file must list the marks through Git"
    );
}

#[test]
fn update_index_stdin_accepts_multiple_nul_paths() {
    let Some(scratch) = init_scratch("mark-multi") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"a.txt".to_vec(), b"b.txt".to_vec()],
        &[],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("S a.txt"), "{tags}");
    assert!(tags.contains("S b.txt"), "{tags}");
}

#[cfg(unix)]
fn debug_entry(scratch: &Scratch, path: &str) -> String {
    let text = output_text(&git_ok(scratch, &["ls-files", "--debug"]));
    let start = text
        .find(&format!("{path}\n"))
        .unwrap_or_else(|| panic!("missing {path} in {text}"));
    let tail = &text[start..];
    let end = tail[1..]
        .find("\n  ctime:")
        .map_or(tail.len(), |next| next + 1);
    tail[..end].to_owned()
}

#[cfg(unix)]
#[test]
fn reset_preserves_the_stat_cache_for_unchanged_entries() {
    use std::os::unix::fs::PermissionsExt;

    let Some(scratch) = init_scratch("reset-stat-cache") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let first = output_text(&git_ok(&scratch, &["rev-parse", "HEAD~1"]));
    let head = head_id(&scratch);
    git_ok(&scratch, &["read-tree", &first]);
    git_ok(&scratch, &["update-index", "--refresh", "--", "a.txt"]);
    let before = debug_entry(&scratch, "a.txt");
    assert!(!before.contains("ctime: 0:0"), "{before}");

    let file = scratch.work.join("a.txt");
    let original = fs::metadata(&file).unwrap().permissions();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = fs::read(&file).is_err();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    fs::set_permissions(&file, original).unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    if !unreadable {
        eprintln!("running with permission to read mode-000 files; stat assertion is weaker");
    }

    let after = debug_entry(&scratch, "a.txt");
    assert!(
        !after.contains("ctime: 0:0"),
        "the unchanged entry's stat cache was not preserved: before {before}, after {after}"
    );
}

#[test]
fn capture_reuses_the_last_index_cache_and_git_add_invalidates_it() {
    let Some(scratch) = init_scratch("capture-index-cache") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let head = head_id(&scratch);
    let tree = head_tree(&scratch);
    let log = scratch.root.join("git-invocations.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head.clone()),
        &expected,
        ResetPlan::Fresh,
        Some(&tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let _ = fs::remove_file(&log);

    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !starts.lines().any(|line| line.contains("write-tree")),
        "clean capture spawned write-tree: {starts}"
    );

    let state = scratch.work.join(".ord/git/last-index-state");
    let text = fs::read_to_string(&state).unwrap();
    let tree_line = text
        .lines()
        .find(|line| line.starts_with("tree = "))
        .unwrap();
    let value = tree_line.strip_prefix("tree = ").unwrap();
    let digit = value
        .chars()
        .find(|c| c.is_ascii_hexdigit() && *c != '0')
        .unwrap();
    let replacement = if digit == '1' { '0' } else { '1' };
    let replacement = replacement.to_string();
    let tampered_value = value.replacen(digit, &replacement, 1);
    let tampered = text.replacen(value, &tampered_value, 1);
    assert_ne!(tampered, text);
    fs::write(&state, tampered).unwrap();
    let _ = fs::remove_file(&log);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Clean(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        starts.lines().any(|line| line.contains("write-tree")),
        "a tampered cache tree was trusted: {starts}"
    );

    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(head),
        &snapshot_index(&scratch.git_dir()).unwrap(),
        ResetPlan::Fresh,
        Some(&tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    fs::write(scratch.work.join("a.txt"), "staged\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);
    let _ = fs::remove_file(&log);
    let outcome = capture_staged_with(&git, Some(&tree), None, &FAST).unwrap();
    assert!(matches!(outcome, CaptureOutcome::Rescue(_)), "{outcome:?}");
    let starts = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        starts.lines().any(|line| line.contains("write-tree")),
        "index mutation did not invalidate the cache: {starts}"
    );
}

#[test]
fn parse_ls_files_t_output() {
    let output = b"H a.txt\0S dir2/b.txt\0H root.txt\0";
    assert_eq!(
        parse_ls_files_t(output).unwrap(),
        vec![b"dir2/b.txt".to_vec()]
    );
    assert!(parse_ls_files_t(b"").unwrap().is_empty());
    assert!(parse_ls_files_t(b"no-space-here\0").is_err());
    assert!(parse_ls_files_t(b"S \0").is_err());
}

#[test]
fn git_failure_is_lock_contention_only_with_lock_evidence() {
    let git_dir = Path::new("nonexistent-git-dir");
    let error = CliError::Git {
        command: "write-tree".into(),
        status: Some(128),
        stderr: "fatal: some other problem".into(),
    };
    assert!(!is_lock_contention(git_dir, &error));
    let locked = CliError::Git {
        command: "read-tree".into(),
        status: Some(128),
        stderr: "fatal: Unable to create '/x/.git/index.lock': File exists.".into(),
    };
    assert!(is_lock_contention(git_dir, &locked));
}

#[test]
fn reset_drops_sparse_paths_removed_from_target_tree() {
    let Some(scratch) = init_scratch("reset-removed-sparse") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/a.txt", "a\n");
    let first = head_id(&scratch);
    commit_file(&scratch, "dir2/b.txt", "b\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse test: {sparse:?}");
        return;
    }
    assert!(ls_files_t(&scratch).contains("S dir2/b.txt"));

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(first.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let after = ls_files_t(&scratch);
    assert!(!after.contains("dir2/b.txt"), "{after}");

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let resumed = reset_with(
        &git,
        &test_config(true),
        &ResetTarget::Commit(first),
        &expected,
        ResetPlan::Resume(&[b"dir2/b.txt".to_vec()]),
        None,
    )
    .unwrap();
    assert_eq!(resumed, ResetOutcome::Updated);
}

#[test]
fn mark_skip_worktree_noop_does_not_rewrite_state_file() {
    let Some(scratch) = init_scratch("mark-noop-mtime") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "a\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let state = state_path(&repo);
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    fs::write(&state, b"").unwrap();
    let past = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options()
        .write(true)
        .open(&state)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let before = fs::metadata(&state).unwrap().modified().unwrap();

    let outcome = mark_with(&git, &repo, &[], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let after = fs::metadata(&state).unwrap().modified().unwrap();
    assert_eq!(
        before, after,
        "no-op mark_skip_worktree must not rewrite .ord/git/skip-worktree"
    );
}

#[cfg(unix)]
#[test]
fn reset_refreshes_dirc_v2_v3_in_process_and_reports_dirty_edits() {
    let Some(scratch) = init_scratch("reset-targeted-refresh") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let first_head = head_id(&scratch);
    commit_file(&scratch, "a.txt", "three\n");
    let second_head = head_id(&scratch);
    // Point index back to first_head while working tree holds second_head's content.
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");

    let log_path = scratch.root.join("index-spawns.log");
    let real_git_path = crate::git::binary::find_on_path().unwrap();
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("index-spawns-log");
    let wrapper = crate::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-index-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            crate::git::binary::test_support::shell_quote(&log_path),
            crate::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    fs::write(&log_path, b"").unwrap();

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("update-index"),
        "DIRC v2/v3 targeted refresh should skip git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.status.success(), "{status:?}");
    assert!(
        status.stdout.is_empty(),
        "expected clean working tree, got: {}",
        String::from_utf8_lossy(&status.stdout)
    );

    // Dirtying a tracked file must never be marked stat-clean.
    fs::write(scratch.work.join("a.txt"), "dirty\n").unwrap();
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.status.success(), "{status:?}");
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(
        text.contains(" M a.txt"),
        "expected dirty a.txt, got: {text}"
    );
}

#[cfg(unix)]
#[test]
fn reset_falls_back_to_git_refresh_for_dirc_v4_and_filtered_repos() {
    let Some(scratch) = init_scratch("reset-fallback-v4-filter") else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    let first_head = head_id(&scratch);
    commit_file(&scratch, "a.txt", "two\n");
    let second_head = head_id(&scratch);

    let log_path = scratch.root.join("fallback-spawns.log");
    let real_git_path = crate::git::binary::find_on_path().unwrap();
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("index-fallback-log");
    let wrapper = crate::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-fallback-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            crate::git::binary::test_support::shell_quote(&log_path),
            crate::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();

    // Case 1: DIRC v4 index must fall back to git update-index -q --refresh.
    let v4 = run_git(&scratch, &["update-index", "--index-version", "4"]);
    assert!(v4.status.success(), "{v4:?}");
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        spawns.contains("update-index -q --refresh"),
        "DIRC v4 index must fall back to git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");

    // Case 2: DIRC v2 index with `*.txt text` in `.gitattributes` refreshes in
    // process without spawning `git update-index -q --refresh`.
    let v2 = run_git(&scratch, &["update-index", "--index-version", "2"]);
    assert!(v2.status.success(), "{v2:?}");
    commit_file(&scratch, ".gitattributes", "*.txt text\n");
    commit_file(&scratch, "a.txt", "three\n");
    let third_head = head_id(&scratch);
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(third_head.clone()),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        !spawns.contains("update-index"),
        "non-delegated .gitattributes repo should refresh in process: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");

    // Case 3: DIRC v2 index with a delegated filter on a zeroed path must fall
    // back to `git update-index -q --refresh`.
    commit_file(
        &scratch,
        ".gitattributes",
        "*.txt text\n*.filt filter=custom\n",
    );
    commit_file(&scratch, "f.filt", "filtered\n");
    let fourth_head = head_id(&scratch);
    let reset = run_git(
        &scratch,
        &["read-tree", "--reset", &hex::encode(third_head.bytes())],
    );
    assert!(reset.status.success(), "{reset:?}");
    fs::write(&log_path, b"").unwrap();
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(fourth_head),
        &expected,
        ResetPlan::Fresh,
        None,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    let spawns = fs::read_to_string(&log_path).unwrap();
    assert!(
        spawns.contains("update-index -q --refresh"),
        "delegated filter repo must fall back to git update-index -q --refresh: {spawns}"
    );
    let status = run_git(&scratch, &["status", "--porcelain"]);
    assert!(status.stdout.is_empty(), "{status:?}");
}

#[test]
fn unmark_retains_tracking_on_lock_contention_and_clears_on_retry() {
    let Some(scratch) = init_scratch("unmark-lock-retry") else {
        return;
    };
    let Some(real_git_bin) = which_git() else {
        eprintln!("skipping shim test: no real git on PATH");
        return;
    };
    let Some(real_git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "one\n");
    commit_file(&scratch, "b.txt", "two\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // First mark a.txt as skip-worktree.
    let outcome = mark_with(&real_git, &repo, &[b"a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S a.txt"));
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"a.txt".to_vec()].into_iter().collect()
    );

    // Shim Git so `update-index --no-skip-worktree` fails with an index.lock contention
    // error after `mark_with` has already entered the retry closure and written its pre-update
    // tracking file.
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--no-skip-worktree\" ]; then\n    echo \"fatal: Unable to create '.git/index.lock': File exists.\" >&2\n    exit 128\n  fi\ndone\nexec {} \"$@\"\n",
        crate::git::binary::test_support::shell_quote(&real_git_bin)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* | findstr /C:\"--no-skip-worktree\" >nul\r\nif not errorlevel 1 (\r\n  echo fatal: Unable to create '.git/index.lock': File exists. 1>&2\r\n  exit /b 128\r\n)\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(&real_git_bin)
    );
    let _bin_dir = crate::git::binary::test_support::TestDir::new_executable("index-lock-unmark");
    let shim = fake_git(_bin_dir.path(), "git-lock-unmark", &unix, &windows);
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(shimmed_git) = find_git(&scratch) else {
        return;
    };

    let outcome = mark_with(
        &shimmed_git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    // `a.txt` must remain in `bridge_marked` so the retry still knows to unmark it,
    // and `b.txt` is overstated safely.
    let remembered = bridge_marked(&repo).unwrap();
    assert!(
        remembered.contains(b"a.txt".as_slice()),
        "unmark path must remain tracked after --no-skip-worktree lock contention: {remembered:?}"
    );
    assert!(
        remembered.contains(b"b.txt".as_slice()),
        "mark path must be recorded before update-index: {remembered:?}"
    );
    assert!(
        ls_files_t(&scratch).contains("S a.txt"),
        "a.txt must still have skip-worktree set in Git"
    );

    // Retry with the real Git binary: `a.txt` is unmarked and dropped from tracking,
    // and `b.txt` is marked and kept in tracking.
    drop(guard);
    let outcome = mark_with(
        &real_git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("H a.txt"), "a.txt must be unmarked: {tags}");
    assert!(tags.contains("S b.txt"), "b.txt must be marked: {tags}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"b.txt".to_vec()].into_iter().collect()
    );
}

#[test]
fn unmark_prunes_deleted_path_from_state_and_preserves_later_sparse_mark() {
    let Some(scratch) = init_scratch("unmark-deleted-prune") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    fs::create_dir_all(scratch.work.join("dir1")).unwrap();
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir1/keep.txt", "keep\n");
    commit_file(&scratch, "dir2/gone.txt", "gone\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Mark dir2/gone.txt via the bridge.
    let outcome = mark_with(&git, &repo, &[b"dir2/gone.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(ls_files_t(&scratch).contains("S dir2/gone.txt"));
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"dir2/gone.txt".to_vec()].into_iter().collect()
    );

    // Delete dir2/gone.txt from the Git index so `git ls-files` no longer lists it.
    git_ok(
        &scratch,
        &["update-index", "--force-remove", "dir2/gone.txt"],
    );
    let _ = fs::remove_file(scratch.work.join("dir2/gone.txt"));
    git_ok(&scratch, &["commit", "--quiet", "-m", "remove gone.txt"]);

    // Before pruning, sync sees a mismatch between bridge_marked and WcState.
    assert!(
        crate::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap(),
        "stale bridge_marked entry should report marks_need_update = true"
    );

    // Pruning a stale-only unmark must not acquire `.git/index.lock` and must
    // remove the deleted path from `.ord/git/skip-worktree`.
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(&git, &repo, &[], &[b"dir2/gone.txt".to_vec()], &FAST).unwrap();
    fs::remove_file(&lock).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        bridge_marked(&repo).unwrap().is_empty(),
        "deleted path must be pruned from .ord/git/skip-worktree"
    );
    assert!(
        !crate::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap(),
        "pruning deleted path must restore marks_need_update = false for NoWrite fast path"
    );

    // If the path later returns and Git's own sparse-checkout marks it, the
    // bridge no longer remembers it and must not clear Git's sparse mark.
    fs::create_dir_all(scratch.work.join("dir2")).unwrap();
    commit_file(&scratch, "dir2/gone.txt", "returned\n");
    let sparse = run_git(&scratch, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        eprintln!("skipping sparse-checkout return check: {sparse:?}");
        return;
    }
    assert!(
        ls_files_t(&scratch).contains("S dir2/gone.txt"),
        "setup: Git sparse-checkout should mark dir2/gone.txt"
    );
    assert!(!crate::git::sync::marks_need_update_with_cache(&repo, None, None).unwrap());
    let outcome = mark_with(&git, &repo, &[], &[], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        ls_files_t(&scratch).contains("S dir2/gone.txt"),
        "Git sparse-checkout mark on returned path must remain intact"
    );
}

#[test]
fn unmark_prunes_deleted_path_alongside_indexed_updates_and_lock_retry() {
    let Some(scratch) = init_scratch("unmark-deleted-mixed") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };
    commit_file(&scratch, "a.txt", "a\n");
    commit_file(&scratch, "b.txt", "b\n");
    commit_file(&scratch, "gone.txt", "gone\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let outcome = mark_with(
        &git,
        &repo,
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
        &[],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);

    git_ok(&scratch, &["update-index", "--force-remove", "gone.txt"]);
    let _ = fs::remove_file(scratch.work.join("gone.txt"));
    git_ok(&scratch, &["commit", "--quiet", "-m", "remove gone.txt"]);

    // With index.lock held and real index work pending, mark_with returns Pending
    // and keeps tracking intact for retry.
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Pending);
    let remembered = bridge_marked(&repo).unwrap();
    assert!(remembered.contains(b"a.txt".as_slice()));
    assert!(remembered.contains(b"gone.txt".as_slice()));

    // Once the lock clears, retry unmarks a.txt, marks b.txt, and prunes both
    // a.txt and gone.txt from `.ord/git/skip-worktree`.
    fs::remove_file(&lock).unwrap();
    let outcome = mark_with(
        &git,
        &repo,
        &[b"b.txt".to_vec()],
        &[b"a.txt".to_vec(), b"gone.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let tags = ls_files_t(&scratch);
    assert!(tags.contains("H a.txt"), "a.txt must be unmarked: {tags}");
    assert!(tags.contains("S b.txt"), "b.txt must be marked: {tags}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"b.txt".to_vec()].into_iter().collect()
    );
}
