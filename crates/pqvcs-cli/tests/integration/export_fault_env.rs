//! The `ORD_TEST_FAULT` process faults Experiment 2 uses to stop a real `ord`
//! binary at an export point (built only with `fault-injection`).

use std::fs;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli::commands;
use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::verify::verify_repo;
use pqvcs_cli::git::sync::fault::process::{parse, Action};
use pqvcs_cli::git::sync::fault::Point;
use pqvcs_cli::git::{colocate, mapping, sync};
use pqvcs_cli::keys::ensure_key_store_outside_repo;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;

use crate::in_process_runner::ok_ord_in_process;
use pqvcs_cli_test_support as common;
use pqvcs_cli_test_support::git::{
    colocated_with_save_repo, git, git_ok, git_text, init_git, ok, ord_command,
};
use pqvcs_cli_test_support::OrdHarness;

const FAULT_EXIT: i32 = 86;
const MARKER: &str = ".ord/git/export-pending";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);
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

fn colocated(name: &str) -> OrdHarness {
    colocated_with_save_repo(name)
}

pub(super) fn faulted(ord: &OrdHarness, spec: &str, args: &[&str]) -> Command {
    let mut command = ord_command(ord, args);
    command
        .env("ORD_TEST_FAULT", spec)
        .env("ORD_TEST_FAULT_DIR", ord.dir());
    command
}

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

fn verify_recovered_repo(ord: &OrdHarness) {
    assert!(!ord.work().join(MARKER).exists());
    git_ok(ord, STRICT_FSCK_ARGS);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(
        summary.report.unrecovered_tail_bytes, 0,
        "unexpected unrecovered operation log tail"
    );
}

fn recover(ord: &OrdHarness) {
    {
        let _env = isolate_in_process_env(ord);
        common::with_write_repo(ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }
    verify_recovered_repo(ord);
}

fn assert_exited_at(ord: &OrdHarness, out: &Output, point: &str) {
    assert_eq!(out.status.code(), Some(FAULT_EXIT), "{out:?}");
    assert!(ord.dir().join(format!("{point}.reached")).is_file());
    assert!(
        ord.work().join(MARKER).is_file(),
        "the export was not interrupted"
    );
}

#[test]
fn index_done_exits_after_the_replacement_index_is_installed() {
    let ord = colocated("export-fault-env-index-done");
    fs::write(ord.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&ord, "index-done", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-done");
    assert!(git(&ord, ["ls-files", "--error-unmatch", "fault.txt"])
        .status
        .success());
    assert_eq!(
        git_text(&ord, &["write-tree"]),
        git_text(&ord, &["rev-parse", "HEAD^{tree}"])
    );
    recover(&ord);
}

#[test]
fn external_ord_git_sync_recovers_after_export_crash() {
    let ord = colocated("export-fault-env-cli-sync-smoke");
    fs::write(ord.work().join("fault.txt"), "cli smoke\n").unwrap();
    let out = faulted(&ord, "index-done", &["save", "-m", "cli smoke"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "index-done");

    ok(ord_command(&ord, &["git", "sync"]));
    verify_recovered_repo(&ord);
    assert!(
        !git(&ord, ["ls-files", "--error-unmatch", "fault.txt"])
            .status
            .success(),
        "uncommitted save rollback must remove fault.txt from .git/index"
    );
    assert!(git_text(&ord, &["diff", "--cached"]).is_empty());
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move() {
    let ord = colocated("export-fault-env-head-written");
    fs::write(ord.work().join("note2.txt"), "second\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "second"]);
    git_ok(&ord, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
    ok_ord_in_process(&ord, &["git", "sync"]);

    // Undoing the import of that Git-side HEAD move exports a return to main.
    // An ordinary save on fault-feature now moves fault-feature itself, so it
    // no longer exercises the HEAD write.
    let out = faulted(&ord, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&ord, &out, "head-written");
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&ord);
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move_with_autocrlf() {
    let ord = OrdHarness::shared("export-fault-env-head-written-autocrlf");
    init_git(&ord, "true");
    {
        let _env = isolate_in_process_env(&ord);
        let ctx = ord.run_context();
        let key_store = common::key_store(&ord);
        common::init_repo(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            colocate::colocate(repo).unwrap();
            let verified_key_store =
                ensure_key_store_outside_repo(repo.root(), &key_store).unwrap();
            commands::prepare(repo, idx, signer, &verified_key_store, &[]).unwrap();
            commands::finish(repo, idx, signer).unwrap();
        });
        fs::write(ord.work().join("note.txt"), "first\n").unwrap();
        fs::write(ord.work().join("stable.txt"), "stable\n").unwrap();
        save_with_terminal_for_test(
            &SaveArgs {
                message: (Some("first".to_owned())).into(),
                include: Vec::new(),
                allow_empty: false,
                no_verify: false,
                amend: false,
                fixup: None,
                squash: None,
                no_rebase: false,
                verbose: false,
                patch: false,
                dry_run: false,
                paths: Vec::new(),
            },
            &ctx,
            &key_store,
            false,
        )
        .unwrap();
        fs::write(ord.work().join("note.txt"), "first\nsecond\n").unwrap();
        save_with_terminal_for_test(
            &SaveArgs {
                message: (Some("second".to_owned())).into(),
                include: Vec::new(),
                allow_empty: false,
                no_verify: false,
                amend: false,
                fixup: None,
                squash: None,
                no_rebase: false,
                verbose: false,
                patch: false,
                dry_run: false,
                paths: Vec::new(),
            },
            &ctx,
            &key_store,
            false,
        )
        .unwrap();
        git_ok(&ord, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
        common::with_write_repo(&ord, |repo, idx, signer| {
            let verified_key_store =
                ensure_key_store_outside_repo(repo.root(), &key_store).unwrap();
            commands::prepare(repo, idx, signer, &verified_key_store, &[]).unwrap();
            let mapping = mapping::load(repo, idx).unwrap();
            sync::export(repo, idx, signer, &mapping).unwrap();
        });
    }

    // With Git's Windows Installer default conversion on, importing the HEAD
    // move must record the bytes Git checked out for note.txt without
    // converting unchanged stable.txt. Otherwise the following working-copy
    // snapshot shadows the import and undo never exercises the HEAD write.
    let out = faulted(&ord, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&ord, &out, "head-written");
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&ord);
}

fn is_pid_seq_tmp(rest: &str) -> bool {
    let Some(core) = rest.strip_suffix(".tmp") else {
        return false;
    };
    let is_decimal = |part: Option<&str>| {
        part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut parts = core.split('.');
    is_decimal(parts.next()) && is_decimal(parts.next()) && parts.next().is_none()
}

fn matching_index_temps(ord: &OrdHarness, index_prefix: &str, lock_prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(ord.work().join(".git"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            if let Some(rest) = name.strip_prefix(index_prefix) {
                return is_pid_seq_tmp(rest.strip_suffix(".lock").unwrap_or(rest));
            }
            if let Some(rest) = name.strip_prefix(lock_prefix) {
                return is_pid_seq_tmp(rest);
            }
            false
        })
        .collect();
    names.sort();
    names
}

fn ord_index_temps(ord: &OrdHarness) -> Vec<String> {
    matching_index_temps(ord, "ord-index.", "ord-index-lock.")
}

fn legacy_sor_index_temps(ord: &OrdHarness) -> Vec<String> {
    matching_index_temps(ord, "sor-index.", "sor-index-lock.")
}

fn assert_interrupted_index_recovery(ord: &OrdHarness, point: &str, expect_temps: bool) {
    fs::write(ord.work().join("fault.txt"), format!("fault at {point}\n")).unwrap();
    let out = faulted(ord, point, &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(ord, &out, point);

    let lock = ord.work().join(".git/index.lock");
    if point == "index-replacement-staged" {
        assert!(!lock.exists(), "the index lock exists before acquisition");
    } else {
        assert!(
            fs::read(&lock)
                .unwrap_or_else(|_| panic!("owned index lock missing after {point}"))
                .starts_with(b"ord-index-lock/v1\n"),
            "the interrupted index lock is not bridge-owned"
        );
    }
    let temps = ord_index_temps(ord);
    assert_eq!(
        !temps.is_empty(),
        expect_temps,
        "temporary ord-index files after {point}: {temps:?}"
    );
    assert_eq!(
        legacy_sor_index_temps(ord),
        Vec::<String>::new(),
        "new binary must not create legacy sor-index temporary files after {point}"
    );

    // Seed leftover legacy sor-index* files and user decoys to verify that
    // recovery removes both current ord-index* and orphaned sor-index* files
    // without touching user-owned decoys.
    let git_dir = ord.work().join(".git");
    let legacy = [
        "sor-index.999999.0.tmp",
        "sor-index.999999.0.tmp.lock",
        "sor-index-lock.999999.0.tmp",
    ];
    for name in legacy {
        fs::write(git_dir.join(name), b"legacy interrupted").unwrap();
    }
    let decoys = [
        "ord-index-notes",
        "sor-index-notes",
        "ord-index.backup.tmp",
        "sor-index.backup.tmp",
    ];
    for name in decoys {
        fs::write(git_dir.join(name), b"user decoy").unwrap();
    }

    recover(ord);
    assert!(
        !lock.exists(),
        "bridge-owned index.lock survived recovery at {point}"
    );
    assert_eq!(
        ord_index_temps(ord),
        Vec::<String>::new(),
        "temporary ord-index files survived recovery at {point}"
    );
    assert_eq!(
        legacy_sor_index_temps(ord),
        Vec::<String>::new(),
        "legacy sor-index files survived recovery at {point}"
    );
    for name in decoys {
        assert_eq!(
            fs::read(git_dir.join(name)).unwrap(),
            b"user decoy",
            "user decoy {name} was modified or removed during recovery at {point}"
        );
    }
}

#[test]
fn index_replacement_staged_exit_leaves_only_recoverable_temp_files() {
    let ord = colocated("export-fault-env-index-staged");
    assert_interrupted_index_recovery(&ord, "index-replacement-staged", true);
}

#[test]
fn index_lock_acquired_exit_leaves_owned_lock_and_recovery_removes_it() {
    let ord = colocated("export-fault-env-index-lock");
    assert_interrupted_index_recovery(&ord, "index-lock-acquired", true);
}

#[test]
fn index_renamed_exit_leaves_owned_lock_after_installing_the_index() {
    let ord = colocated("export-fault-env-index-renamed");
    assert_interrupted_index_recovery(&ord, "index-renamed", false);
    assert!(
        !git(&ord, ["ls-files", "--error-unmatch", "fault.txt"])
            .status
            .success(),
        "uncommitted save rollback must reset .git/index back to prior head"
    );
    assert!(git_text(&ord, &["diff", "--cached"]).is_empty());
}

#[test]
fn pause_waits_at_the_point_until_released() {
    let ord = colocated("export-fault-env-pause");
    fs::write(ord.work().join("paused.txt"), "paused\n").unwrap();
    let mut child = faulted(&ord, "marker-written:pause", &["save", "-m", "paused"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let reached = ord.dir().join("marker-written.reached");
    let start = Instant::now();
    while !reached.exists() {
        assert!(child.try_wait().unwrap().is_none(), "ord exited early");
        assert!(start.elapsed() < CHILD_TIMEOUT, "never reached the marker");
        thread::sleep(Duration::from_millis(2));
    }
    assert!(ord.work().join(MARKER).is_file());
    let hold_deadline = Instant::now() + Duration::from_millis(20);
    while Instant::now() < hold_deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "the pause did not hold"
        );
        thread::sleep(Duration::from_millis(2));
    }
    fs::write(ord.dir().join("marker-written.release"), "").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!ord.work().join(MARKER).exists());
}

#[test]
fn an_unknown_point_fails_instead_of_running_unfaulted() {
    let ord = colocated("export-fault-env-unknown");
    fs::write(ord.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&ord, "index-finished", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert_ne!(out.status.code(), Some(FAULT_EXIT));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ORD_TEST_FAULT"));
    recover(&ord);
}

fn read_op_counts(ord: &OrdHarness) -> (usize, usize) {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = pqvcs_cli::ops::OpIndex::open_read_only(&repo).unwrap();
    let exports = idx
        .ops()
        .iter()
        .filter(|op| op.op_type == pqvcs_kernel::record::op_type::GIT_EXPORT)
        .count();
    (idx.ops().len(), exports)
}

#[test]
fn colocated_save_crash_after_refs_written_before_oplog_commit_rolls_back_git_refs_and_head() {
    let ord = colocated("export-fault-env-coalesced-refs-rollback");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let before_head = git_text(&ord, &["symbolic-ref", "HEAD"]);
    let (ops_before, exports_before) = read_op_counts(&ord);

    fs::write(ord.work().join("note.txt"), "uncommitted\n").unwrap();
    let out = faulted(&ord, "refs-written", &["save", "-m", "uncommitted"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "refs-written");

    // Git refs moved to the new commit before the crash, while .ord/oplog was not committed yet.
    let moved_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    assert_ne!(
        moved_main, before_main,
        "refs/heads/main should have moved before the crash"
    );
    let (ops_after_crash, _) = read_op_counts(&ord);
    assert_eq!(
        ops_after_crash, ops_before,
        "oplog must not have committed before refs-written crash"
    );

    // Calling resume_export directly must roll back Git refs and HEAD to pre-save state.
    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }
    assert!(
        !ord.work().join(MARKER).exists(),
        "marker must be removed after rollback"
    );
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        before_main,
        "refs/heads/main must be restored to pre-save commit"
    );
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "HEAD"]),
        before_head,
        "HEAD must be restored to pre-save symbolic ref"
    );
    let (ops_after, exports_after) = read_op_counts(&ord);
    assert_eq!(ops_after, ops_before);
    assert_eq!(exports_after, exports_before);
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(summary.report.unrecovered_tail_bytes, 0);
    git_ok(&ord, STRICT_FSCK_ARGS);
}

#[test]
fn colocated_save_crash_after_oplog_commit_before_marker_removal_does_not_duplicate_git_export() {
    let ord = colocated("export-fault-env-coalesced-op-recorded");
    let before_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let (_, exports_before) = read_op_counts(&ord);

    fs::write(ord.work().join("note.txt"), "committed\n").unwrap();
    let out = faulted(&ord, "operation-recorded", &["save", "-m", "committed"])
        .output()
        .unwrap();
    assert_exited_at(&ord, &out, "operation-recorded");

    let after_main = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    assert_ne!(after_main, before_main);
    let (_, exports_after_crash) = read_op_counts(&ord);
    assert_eq!(
        exports_after_crash,
        exports_before + 1,
        "coalesced oplog commit should have recorded exactly one GIT_EXPORT"
    );

    {
        let _env = isolate_in_process_env(&ord);
        common::with_write_repo(&ord, |repo, idx, signer| {
            sync::resume_export(repo, idx, signer).unwrap();
        });
    }
    assert!(
        !ord.work().join(MARKER).exists(),
        "marker must be removed after resume_export"
    );
    assert_eq!(
        git_text(&ord, &["rev-parse", "refs/heads/main"]),
        after_main,
        "refs/heads/main must remain at the committed save"
    );
    let (_, exports_after_resume) = read_op_counts(&ord);
    assert_eq!(
        exports_after_resume,
        exports_before + 1,
        "resume_export must not duplicate GIT_EXPORT"
    );
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(summary.report.unrecovered_tail_bytes, 0);
    git_ok(&ord, STRICT_FSCK_ARGS);
}

#[test]
fn export_fault_env_specs_parse() {
    assert_eq!(parse("index-done"), Some((Point::IndexDone, Action::Exit)));
    assert_eq!(
        parse("head-written:exit"),
        Some((Point::HeadWritten, Action::Exit))
    );
    assert_eq!(
        parse("marker-written:pause"),
        Some((Point::MarkerWritten, Action::Pause))
    );
    assert_eq!(parse("index-done:later"), None);
    assert_eq!(parse("checkout"), None);
    assert_eq!(parse(""), None);
}

#[test]
fn export_fault_env_names_round_trip() {
    for point in [
        Point::MarkerWritten,
        Point::BeforeRefsTransaction,
        Point::BeforeRefsBarrier,
        Point::RefsWritten,
        Point::BeforeHeadBarrier,
        Point::HeadWritten,
        Point::RescueRecorded,
        Point::IndexCaptured,
        Point::IndexReplacementStaged,
        Point::IndexLockAcquired,
        Point::IndexRenamed,
        Point::IndexDone,
        Point::OperationRecorded,
    ] {
        assert_eq!(Point::from_name(point.name()), Some(point));
    }
}
