//! Integration tests for live read-only `ScanOverlayStore` resolution across
//! `ord file {annotate, show, list, search}` and `ord blame`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn count_files_recursive(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count = count.saturating_add(count_files_recursive(&path));
        } else {
            count = count.saturating_add(1);
        }
    }
    count
}

#[test]
fn live_working_copy_file_commands_reflect_unsaved_edits_additions_deletions_and_ignores_without_mutating_repo(
) {
    let ord = OrdHarness::shared("file-live-wc-overlay");
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join(".gitignore"), b"ignored.txt\n").unwrap();
    fs::write(ord.work().join("tracked.txt"), b"line one\nline two\n").unwrap();
    fs::write(ord.work().join("deleted.txt"), b"obsolete token\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(
        ord.work().join("tracked.txt"),
        b"line one\nsaved middle\nline two\n",
    )
    .unwrap();
    let save2 = ord.run_in_process(["save", "-m", "second"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));

    // Capture historical revision prefixes (`@--` is r1, `@-` is r2) before making unsaved edits.
    let hist_blame_r1 = ord.run_in_process(["blame", "-r", "@--", "tracked.txt"]);
    assert_eq!(
        hist_blame_r1.status.code(),
        Some(0),
        "{}",
        stderr(&hist_blame_r1)
    );
    let r1_rev_prefix = stdout(&hist_blame_r1)
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    let hist_blame_before = ord.run_in_process(["blame", "-r", "@-", "tracked.txt"]);
    assert_eq!(
        hist_blame_before.status.code(),
        Some(0),
        "{}",
        stderr(&hist_blame_before)
    );
    let r2_rev_prefix = stdout(&hist_blame_before)
        .lines()
        .nth(1)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();

    // Make unsaved working-copy edits without running `ord save`.
    let live_tracked = b"line one\nsaved middle\nunsaved live line\nline two\n";
    let live_new = b"brand new live file\n";
    let live_ignored = b"ignored live secret\n";
    fs::write(ord.work().join("tracked.txt"), live_tracked).unwrap();
    fs::write(ord.work().join("new_file.txt"), live_new).unwrap();
    fs::write(ord.work().join("ignored.txt"), live_ignored).unwrap();
    fs::remove_file(ord.work().join("deleted.txt")).unwrap();

    // Snapshot `.ord` state before running read-only `ord file` commands.
    let objects_dir = ord.work().join(".ord").join("objects");
    let wc_state_path = ord.work().join(".ord").join("wc-state");
    let objects_before = count_files_recursive(&objects_dir);
    let wc_state_before = fs::read(&wc_state_path).ok();
    let op_count_before = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };

    // 1. `ord file show` reflects live edited/new bytes and rejects deleted/ignored paths.
    for args in [
        vec!["file", "show", "tracked.txt"],
        vec!["file", "show", "-r", "@", "tracked.txt"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(out.stdout, live_tracked);
    }
    let show_new = ord.run_in_process(["file", "show", "new_file.txt"]);
    assert_eq!(show_new.status.code(), Some(0), "{}", stderr(&show_new));
    assert_eq!(show_new.stdout, live_new);

    let show_deleted = ord.run_in_process(["file", "show", "deleted.txt"]);
    assert_eq!(show_deleted.status.code(), Some(1));
    let show_ignored = ord.run_in_process(["file", "show", "ignored.txt"]);
    assert_eq!(show_ignored.status.code(), Some(1));

    // Historical `-r @-` and `-r @--` ignore unsaved edits and return persisted history.
    let show_hist = ord.run_in_process(["file", "show", "-r", "@-", "tracked.txt"]);
    assert_eq!(show_hist.status.code(), Some(0), "{}", stderr(&show_hist));
    assert_eq!(show_hist.stdout, b"line one\nsaved middle\nline two\n");
    let show_hist_r1 = ord.run_in_process(["file", "show", "-r", "@--", "tracked.txt"]);
    assert_eq!(
        show_hist_r1.status.code(),
        Some(0),
        "{}",
        stderr(&show_hist_r1)
    );
    assert_eq!(show_hist_r1.stdout, b"line one\nline two\n");

    // 2. `ord file list` includes new unignored file and omits deleted & ignored files.
    for args in [vec!["file", "list"], vec!["file", "list", "-r", "@"]] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stdout(&out), ".gitignore\nnew_file.txt\ntracked.txt\n");
    }
    let list_json = ord.run_in_process(["file", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.contains("\"files\":[\".gitignore\",\"new_file.txt\",\"tracked.txt\"]"),
        "{list_json_text}"
    );
    let list_hist = ord.run_in_process(["file", "list", "-r", "@-"]);
    assert_eq!(list_hist.status.code(), Some(0), "{}", stderr(&list_hist));
    assert_eq!(stdout(&list_hist), ".gitignore\ndeleted.txt\ntracked.txt\n");

    // 3. `ord file search` matches unsaved lines & new files, skips deleted & ignored files.
    for args in [
        vec!["file", "search", "live"],
        vec!["file", "search", "-r", "@", "live"],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            "new_file.txt:1:brand new live file\ntracked.txt:3:unsaved live line\n"
        );
    }
    let search_json = ord.run_in_process(["file", "search", "--json", "live"]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let search_json_text = stdout(&search_json);
    assert!(
        search_json_text.contains("\"path\":\"new_file.txt\"")
            && search_json_text.contains("\"path\":\"tracked.txt\"")
            && !search_json_text.contains("ignored.txt"),
        "{search_json_text}"
    );
    let search_deleted = ord.run_in_process(["file", "search", "obsolete"]);
    assert_eq!(
        search_deleted.status.code(),
        Some(0),
        "{}",
        stderr(&search_deleted)
    );
    assert!(
        stdout(&search_deleted).is_empty(),
        "{}",
        stdout(&search_deleted)
    );
    let search_hist = ord.run_in_process(["file", "search", "-r", "@-", "obsolete"]);
    assert_eq!(
        search_hist.status.code(),
        Some(0),
        "{}",
        stderr(&search_hist)
    );
    assert_eq!(stdout(&search_hist), "deleted.txt:1:obsolete token\n");

    // 4. `ord file annotate` / `ord blame` reflects unsaved lines with valid signer provenance.
    let blame = ord.run_in_process(["blame", "tracked.txt"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    let annotate = ord.run_in_process(["file", "annotate", "-r", "@", "tracked.txt"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    assert_eq!(blame.stdout, annotate.stdout);

    let blame_text = stdout(&blame);
    assert!(
        !blame_text.contains("unknown signer"),
        "unsaved blame must not fall back to unknown signer: {blame_text}"
    );
    let blame_lines: Vec<&str> = blame_text.lines().collect();
    assert_eq!(blame_lines.len(), 4, "{blame_text}");
    assert!(
        blame_lines[0].contains(&r1_rev_prefix) && blame_lines[0].ends_with("1: line one"),
        "{}",
        blame_lines[0]
    );
    assert!(
        blame_lines[1].contains(&r2_rev_prefix) && blame_lines[1].ends_with("2: saved middle"),
        "{}",
        blame_lines[1]
    );
    assert!(
        blame_lines[2].contains("you ") && blame_lines[2].ends_with("3: unsaved live line"),
        "{}",
        blame_lines[2]
    );
    assert!(
        blame_lines[3].contains(&r1_rev_prefix) && blame_lines[3].ends_with("4: line two"),
        "{}",
        blame_lines[3]
    );

    let blame_json = ord.run_in_process(["blame", "--json", "tracked.txt"]);
    assert_eq!(blame_json.status.code(), Some(0), "{}", stderr(&blame_json));
    let blame_json_text = stdout(&blame_json);
    assert!(
        !blame_json_text.contains("unknown signer")
            && blame_json_text.contains("\"content\":\"unsaved live line\""),
        "{blame_json_text}"
    );

    let blame_new = ord.run_in_process(["blame", "new_file.txt"]);
    assert_eq!(blame_new.status.code(), Some(0), "{}", stderr(&blame_new));
    assert!(
        !stdout(&blame_new).contains("unknown signer")
            && stdout(&blame_new).contains("brand new live file"),
        "{}",
        stdout(&blame_new)
    );

    let blame_hist = ord.run_in_process(["blame", "-r", "@-", "tracked.txt"]);
    assert_eq!(blame_hist.status.code(), Some(0), "{}", stderr(&blame_hist));
    assert_eq!(blame_hist.stdout, hist_blame_before.stdout);

    // 5. `.ord/objects`, `.ord/wc-state`, operation log, and working-copy files are untouched.
    assert_eq!(count_files_recursive(&objects_dir), objects_before);
    assert_eq!(fs::read(&wc_state_path).ok(), wc_state_before);
    let op_count_after = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    assert_eq!(op_count_after, op_count_before);
    assert_eq!(
        fs::read(ord.work().join("tracked.txt")).unwrap(),
        live_tracked
    );
    assert_eq!(fs::read(ord.work().join("new_file.txt")).unwrap(), live_new);
    assert_eq!(
        fs::read(ord.work().join("ignored.txt")).unwrap(),
        live_ignored
    );
    assert!(!ord.work().join("deleted.txt").exists());
}
