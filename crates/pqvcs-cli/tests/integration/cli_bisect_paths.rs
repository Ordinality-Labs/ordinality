//! End-to-end integration tests for path-scoped `ord bisect`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::process::Output;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::{current_view, key_store, stderr, stdout, OrdHarness};

trait InProcess {
    fn ip<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(&self, args: I) -> Output;
}
impl InProcess for OrdHarness {
    fn ip<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(&self, args: I) -> Output {
        self.run_in_process(args)
    }
}

fn last_saved_rev(ord: &OrdHarness) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].render()
}

fn save_file(ord: &OrdHarness, rel: &str, body: &str, msg: &str) -> String {
    let path = ord.work().join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
    let save = ord.ip(["save", "-m", msg]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));
    last_saved_rev(ord)
}

#[test]
fn bisect_path_scoped_interactive_prunes_unrelated_revisions_and_shows_paths() {
    let ord = OrdHarness::shared("bisect-paths-interactive");
    let _ = key_store(&ord);
    assert_eq!(ord.ip(["init", "--no-git"]).status.code(), Some(0));

    let r0 = save_file(&ord, "crates/a/lib.rs", "ok 0\n", "init a");
    let _u1 = save_file(&ord, "crates/b/lib.rs", "b 1\n", "unrelated b 1");
    let _u2 = save_file(&ord, "crates/b/lib.rs", "b 2\n", "unrelated b 2");
    let _a1 = save_file(&ord, "crates/a/lib.rs", "ok 1\n", "touch a good");
    let _u3 = save_file(&ord, "crates/b/lib.rs", "b 3\n", "unrelated b 3");
    let culprit = save_file(&ord, "crates/a/lib.rs", "BROKEN\n", "touch a culprit");
    let _u4 = save_file(&ord, "crates/b/lib.rs", "b 4\n", "unrelated b 4");
    let _u5 = save_file(&ord, "crates/b/lib.rs", "b 5\n", "unrelated b 5");

    // Pass duplicate and unnormalized path specs to verify normalization + dedup.
    let start = ord.ip([
        "bisect",
        "start",
        "--bad",
        "@",
        "--good",
        &r0,
        "--",
        "./crates/a",
        "crates/a/",
    ]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    let start_out = stdout(&start);
    assert!(
        start_out.contains("2 testable revisions left"),
        "expected only 2 relevant candidates, got:\n{start_out}"
    );

    // Status text and JSON both report the deduplicated canonical path.
    let status_text = ord.ip(["bisect", "status"]);
    assert_eq!(
        status_text.status.code(),
        Some(0),
        "{}",
        stderr(&status_text)
    );
    assert!(
        stdout(&status_text).contains("  paths: crates/a\n"),
        "expected paths line in status text:\n{}",
        stdout(&status_text)
    );

    let status_json = ord.ip(["bisect", "status", "--json"]);
    assert_eq!(
        status_json.status.code(),
        Some(0),
        "{}",
        stderr(&status_json)
    );
    assert!(
        stdout(&status_json).contains(r#""paths":["crates/a"]"#),
        "expected paths array in status JSON:\n{}",
        stdout(&status_json)
    );

    // Step interactively until isolated; should take at most 2 steps.
    let mut final_output = start_out;
    let mut steps = 0usize;
    while !final_output.contains("first bad revision:") {
        steps += 1;
        assert!(steps <= 2, "expected <= 2 steps, got:\n{final_output}");
        let content = fs::read_to_string(ord.work().join("crates/a/lib.rs")).unwrap();
        let verdict = if content.contains("BROKEN") {
            "bad"
        } else {
            "good"
        };
        let step = ord.ip(["bisect", verdict]);
        assert_eq!(step.status.code(), Some(0), "{}", stderr(&step));
        final_output = stdout(&step);
    }

    assert!(
        final_output.contains(&culprit),
        "expected culprit {culprit} in:\n{final_output}"
    );
    assert!(
        final_output.contains("description: touch a culprit"),
        "{final_output}"
    );

    let reset = ord.ip(["bisect", "reset"]);
    assert_eq!(reset.status.code(), Some(0), "{}", stderr(&reset));
}

#[cfg(unix)]
#[test]
fn bisect_path_scoped_run_isolated_only_tests_matching_revisions() {
    let ord = OrdHarness::shared("bisect-paths-run");
    let _ = key_store(&ord);
    assert_eq!(ord.ip(["init", "--no-git"]).status.code(), Some(0));

    let r0 = save_file(&ord, "pkg/foo.txt", "ok\n", "init foo");
    for i in 1..=6 {
        save_file(
            &ord,
            "other/noise.txt",
            &format!("noise {i}\n"),
            &format!("noise {i}"),
        );
    }
    let culprit = save_file(&ord, "pkg/foo.txt", "BROKEN\n", "break foo");
    for i in 7..=10 {
        save_file(
            &ord,
            "other/noise.txt",
            &format!("noise {i}\n"),
            &format!("noise {i}"),
        );
    }

    let start = ord.ip([
        "bisect",
        "start",
        "--no-checkout",
        "--bad",
        "@",
        "--good",
        &r0,
        "--",
        "pkg/foo.txt",
    ]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let run = ord.ip([
        "bisect",
        "run",
        "--isolated",
        "--json",
        "--",
        "/bin/sh",
        "-c",
        "if grep -q BROKEN pkg/foo.txt; then exit 1; fi; exit 0",
    ]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    let out = stdout(&run);
    assert!(
        out.contains(&culprit),
        "expected culprit {culprit} in JSON:\n{out}"
    );
    assert!(
        out.contains(r#""paths":["pkg/foo.txt"]"#),
        "expected paths in JSON:\n{out}"
    );
    // Only 1 relevant candidate existed, so bisect run executes the script once.
    assert_eq!(
        out.matches(r#""verdict":"#).count(),
        1,
        "expected exactly 1 automated step, got:\n{out}"
    );

    assert_eq!(ord.ip(["bisect", "reset"]).status.code(), Some(0));
}

#[test]
fn bisect_path_scoped_rejects_empty_match_range_and_outside_paths() {
    let ord = OrdHarness::shared("bisect-paths-errors");
    let _ = key_store(&ord);
    assert_eq!(ord.ip(["init", "--no-git"]).status.code(), Some(0));

    let r0 = save_file(&ord, "a.txt", "v0\n", "init a");
    let _r1 = save_file(&ord, "b.txt", "v1\n", "only b");

    // Path outside repository is rejected without creating bisect state.
    let outside = ord.ip([
        "bisect",
        "start",
        "--bad",
        "@",
        "--good",
        &r0,
        "--",
        "../escape",
    ]);
    assert_ne!(outside.status.code(), Some(0));
    assert!(!ord.work().join(".ord/bisect-state.json").exists());

    // Zero revisions touching `a.txt` in range returns a clear error without creating state.
    let empty = ord.ip([
        "bisect", "start", "--bad", "@", "--good", &r0, "--", "a.txt",
    ]);
    assert_ne!(empty.status.code(), Some(0));
    let err = stderr(&empty);
    assert!(
        err.contains("no revisions in this range modify"),
        "unexpected error:\n{err}"
    );
    assert!(!ord.work().join(".ord/bisect-state.json").exists());
}
