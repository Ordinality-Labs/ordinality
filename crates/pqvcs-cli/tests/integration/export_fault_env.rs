//! The `ORD_TEST_FAULT` process faults Experiment 2 uses to stop a real `ord`
//! binary at an export point (built only with `fault-injection`).

use std::fs;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli::git::sync::fault::process::{parse, Action};
use pqvcs_cli::git::sync::fault::Point;

use crate::common::git::{git, git_ok, init_git, ok, sor_command};
use crate::common::Sor;

const FAULT_EXIT: i32 = 86;
const MARKER: &str = ".sor/git/export-pending";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

fn colocated(name: &str) -> Sor {
    let sor = Sor::new(name);
    init_git(&sor, "false");
    ok(sor_command(&sor, &["init"]));
    fs::write(sor.work().join("note.txt"), "first\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "first"]));
    sor
}

fn faulted(sor: &Sor, spec: &str, args: &[&str]) -> Command {
    let mut command = sor_command(sor, args);
    command
        .env("ORD_TEST_FAULT", spec)
        .env("ORD_TEST_FAULT_DIR", sor.dir());
    command
}

fn git_text(sor: &Sor, args: &[&str]) -> String {
    String::from_utf8(git_ok(sor, args))
        .unwrap()
        .trim()
        .to_owned()
}

fn recover(sor: &Sor) {
    ok(sor_command(sor, &["git", "sync"]));
    assert!(!sor.work().join(MARKER).exists());
    git_ok(sor, &["fsck", "--strict"]);
    ok(sor_command(sor, &["verify"]));
}

fn assert_exited_at(sor: &Sor, out: &Output, point: &str) {
    assert_eq!(out.status.code(), Some(FAULT_EXIT), "{out:?}");
    assert!(sor.dir().join(format!("{point}.reached")).is_file());
    assert!(
        sor.work().join(MARKER).is_file(),
        "the export was not interrupted"
    );
}

#[test]
fn index_done_exits_after_the_replacement_index_is_installed() {
    let sor = colocated("export-fault-env-index-done");
    fs::write(sor.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&sor, "index-done", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(&sor, &out, "index-done");
    assert!(git(&sor, ["ls-files", "--error-unmatch", "fault.txt"])
        .status
        .success());
    assert_eq!(
        git_text(&sor, &["write-tree"]),
        git_text(&sor, &["rev-parse", "HEAD^{tree}"])
    );
    recover(&sor);
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move() {
    let sor = colocated("export-fault-env-head-written");
    fs::write(sor.work().join("note2.txt"), "second\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "second"]));
    git_ok(&sor, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
    ok(sor_command(&sor, &["git", "sync"]));

    // Undoing the import of that Git-side HEAD move exports a return to main.
    // An ordinary save on fault-feature now moves fault-feature itself, so it
    // no longer exercises the HEAD write.
    let out = faulted(&sor, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&sor, &out, "head-written");
    assert_eq!(git_text(&sor, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&sor);
}

#[test]
fn head_written_exits_after_undoing_a_git_head_move_with_autocrlf() {
    let sor = Sor::new("export-fault-env-head-written-autocrlf");
    init_git(&sor, "true");
    ok(sor_command(&sor, &["init"]));
    fs::write(sor.work().join("note.txt"), "first\n").unwrap();
    fs::write(sor.work().join("stable.txt"), "stable\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "first"]));
    fs::write(sor.work().join("note.txt"), "first\nsecond\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "second"]));
    git_ok(&sor, &["checkout", "-q", "-b", "fault-feature", "HEAD~1"]);
    ok(sor_command(&sor, &["git", "sync"]));

    // With Git's Windows Installer default conversion on, importing the HEAD
    // move must record the bytes Git checked out for note.txt without
    // converting unchanged stable.txt. Otherwise the following working-copy
    // snapshot shadows the import and undo never exercises the HEAD write.
    let out = faulted(&sor, "head-written", &["undo"]).output().unwrap();
    assert_exited_at(&sor, &out, "head-written");
    assert_eq!(git_text(&sor, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    recover(&sor);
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

fn matching_index_temps(sor: &Sor, index_prefix: &str, lock_prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(sor.work().join(".git"))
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

fn ord_index_temps(sor: &Sor) -> Vec<String> {
    matching_index_temps(sor, "ord-index.", "ord-index-lock.")
}

fn legacy_sor_index_temps(sor: &Sor) -> Vec<String> {
    matching_index_temps(sor, "sor-index.", "sor-index-lock.")
}

fn assert_interrupted_index_recovery(sor: &Sor, point: &str, expect_temps: bool) {
    fs::write(sor.work().join("fault.txt"), format!("fault at {point}\n")).unwrap();
    let out = faulted(sor, point, &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert_exited_at(sor, &out, point);

    let lock = sor.work().join(".git/index.lock");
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
    let temps = ord_index_temps(sor);
    assert_eq!(
        !temps.is_empty(),
        expect_temps,
        "temporary ord-index files after {point}: {temps:?}"
    );
    assert_eq!(
        legacy_sor_index_temps(sor),
        Vec::<String>::new(),
        "new binary must not create legacy sor-index temporary files after {point}"
    );

    // Seed leftover legacy sor-index* files and user decoys to verify that
    // recovery removes both current ord-index* and orphaned sor-index* files
    // without touching user-owned decoys.
    let git_dir = sor.work().join(".git");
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

    recover(sor);
    assert!(
        !lock.exists(),
        "bridge-owned index.lock survived recovery at {point}"
    );
    assert_eq!(
        ord_index_temps(sor),
        Vec::<String>::new(),
        "temporary ord-index files survived recovery at {point}"
    );
    assert_eq!(
        legacy_sor_index_temps(sor),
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
    let sor = colocated("export-fault-env-index-staged");
    assert_interrupted_index_recovery(&sor, "index-replacement-staged", true);
}

#[test]
fn index_lock_acquired_exit_leaves_owned_lock_and_recovery_removes_it() {
    let sor = colocated("export-fault-env-index-lock");
    assert_interrupted_index_recovery(&sor, "index-lock-acquired", true);
}

#[test]
fn index_renamed_exit_leaves_owned_lock_after_installing_the_index() {
    let sor = colocated("export-fault-env-index-renamed");
    assert_interrupted_index_recovery(&sor, "index-renamed", false);
    assert!(git(&sor, ["ls-files", "--error-unmatch", "fault.txt"])
        .status
        .success());
}

#[test]
fn pause_waits_at_the_point_until_released() {
    let sor = colocated("export-fault-env-pause");
    fs::write(sor.work().join("paused.txt"), "paused\n").unwrap();
    let mut child = faulted(&sor, "marker-written:pause", &["save", "-m", "paused"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let reached = sor.dir().join("marker-written.reached");
    let start = Instant::now();
    while !reached.exists() {
        assert!(child.try_wait().unwrap().is_none(), "ord exited early");
        assert!(start.elapsed() < CHILD_TIMEOUT, "never reached the marker");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sor.work().join(MARKER).is_file());
    thread::sleep(Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the pause did not hold"
    );
    fs::write(sor.dir().join("marker-written.release"), "").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!sor.work().join(MARKER).exists());
}

#[test]
fn an_unknown_point_fails_instead_of_running_unfaulted() {
    let sor = colocated("export-fault-env-unknown");
    fs::write(sor.work().join("fault.txt"), "fault\n").unwrap();
    let out = faulted(&sor, "index-finished", &["save", "-m", "fault"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert_ne!(out.status.code(), Some(FAULT_EXIT));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ORD_TEST_FAULT"));
    recover(&sor);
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
