//! Integration tests for `ord file {untrack, track, check-ignore}`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use crate::in_process_runner::ok_ord_in_process;
use pqvcs_cli::ops::open_index_read_only;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::WcState;
use pqvcs_cli_core::wc::tree::{tree_stats_from_sorted_leaf_paths, TreeStatsIndex};
use pqvcs_cli_test_support::git::{git_ok, init_git_on_branch};
use pqvcs_cli_test_support::{
    current_view, inspect, load as get, set_case_insensitive, stderr, stdout, OrdHarness,
};
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;

fn init_no_git(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    let init = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));
    ord
}

fn set_max_new_file_size(repo_root: &Path, bytes: u64) {
    let cfg = repo_root.join(".ord/config");
    let text = fs::read_to_string(&cfg).expect("read .ord/config");
    let updated = text.replace(
        "max_new_file_size = 1048576",
        &format!("max_new_file_size = {bytes}"),
    );
    assert_ne!(text, updated, "expected max_new_file_size in .ord/config");
    fs::write(&cfg, updated).expect("write .ord/config");
}

#[test]
fn untrack_ignored_file_preserves_disk_and_supports_undo() {
    let ord = init_no_git("file-untrack-undo");
    fs::write(ord.work().join(".env"), "SECRET=123\n").unwrap();
    fs::write(ord.work().join("keep.txt"), "hello\n").unwrap();

    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Add `.env` to `.gitignore` so it is now matched by an active ignore rule.
    fs::write(ord.work().join(".gitignore"), ".env\n").unwrap();

    // Dry-run must preview without mutating `@`.
    let dry = ord.run_in_process(["file", "untrack", "--dry-run", "--json", ".env"]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let dry_out = stdout(&dry);
    assert!(
        dry_out.contains("\"command\":\"file untrack\""),
        "{dry_out}"
    );
    assert!(dry_out.contains("\"dry_run\":true"), "{dry_out}");
    assert!(dry_out.contains("\"paths\":[\".env\"]"), "{dry_out}");

    let list_before = ord.run_in_process(["file", "list"]);
    assert!(
        stdout(&list_before).lines().any(|l| l == ".env"),
        "dry-run must not untrack .env:\n{}",
        stdout(&list_before)
    );

    // Real untrack removes `.env` from `@` and `WcState` without deleting from disk.
    let untrack = ord.run_in_process(["file", "untrack", "--json", ".env"]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    let untrack_out = stdout(&untrack);
    assert!(untrack_out.contains("\"dry_run\":false"), "{untrack_out}");
    assert!(
        untrack_out.contains("\"paths\":[\".env\"]"),
        "{untrack_out}"
    );

    // File must remain intact on disk.
    assert_eq!(
        fs::read_to_string(ord.work().join(".env")).unwrap(),
        "SECRET=123\n"
    );

    // `.env` must no longer be tracked in `@`.
    let list_after = ord.run_in_process(["file", "list"]);
    assert!(
        !stdout(&list_after).lines().any(|l| l == ".env"),
        ".env should be untracked:\n{}",
        stdout(&list_after)
    );

    // Subsequent `ord status` must NOT re-snapshot `.env`.
    let status = ord.run_in_process(["status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let status_out = stdout(&status);
    assert!(
        status_out.contains("{\"path\":\".env\",\"kind\":\"deleted\"}"),
        "expected .env deleted relative to parent in @:\n{status_out}"
    );
    let list_after_status = ord.run_in_process(["file", "list"]);
    assert!(
        !stdout(&list_after_status).lines().any(|l| l == ".env"),
        "status must not re-track ignored .env"
    );

    // Verify the operation was recorded with existing `op_type::RESTORE`.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let index = open_index_read_only(&repo).unwrap();
        let last_op = index.ops().last().expect("oplog head");
        assert_eq!(last_op.op_type, op_type::RESTORE);
    }

    // `ord undo` reverses the untrack cleanly.
    let undo = ord.run_in_process(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", stderr(&undo));
    let list_after_undo = ord.run_in_process(["file", "list"]);
    assert!(
        stdout(&list_after_undo).lines().any(|l| l == ".env"),
        "undo should restore tracking of .env:\n{}",
        stdout(&list_after_undo)
    );
}

#[test]
fn untrack_refuses_non_ignored_file_with_actionable_error() {
    let ord = init_no_git("file-untrack-not-ignored");
    fs::write(ord.work().join("app.txt"), "hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "add app"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let res = ord.run_in_process(["file", "untrack", "app.txt"]);
    assert_ne!(res.status.code(), Some(0));
    let err = stderr(&res);
    assert!(
        err.contains(".gitignore") && err.contains(".git/info/exclude"),
        "expected error naming .gitignore and .git/info/exclude, got:\n{err}"
    );
    assert!(ord.work().join("app.txt").exists());

    let list = ord.run_in_process(["file", "list"]);
    assert!(stdout(&list).lines().any(|l| l == "app.txt"));
}

#[test]
fn untrack_case_insensitive_repo_matches_folded_path() {
    let ord = init_no_git("file-untrack-case-insensitive");
    set_case_insensitive(&ord, true);
    fs::write(ord.work().join("Secret.ENV"), "TOKEN=abc\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "add secret"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join(".gitignore"), "secret.env\n").unwrap();

    let res = ord.run_in_process(["file", "untrack", "secret.env"]);
    assert_eq!(res.status.code(), Some(0), "{}", stderr(&res));
    assert!(ord.work().join("Secret.ENV").exists());

    let list = ord.run_in_process(["file", "list"]);
    assert!(
        !stdout(&list)
            .lines()
            .any(|l| l.eq_ignore_ascii_case("secret.env")),
        "expected Secret.ENV untracked:\n{}",
        stdout(&list)
    );
}

#[test]
fn track_oversized_file_snapshots_into_at_and_clears_status_hint() {
    let ord = init_no_git("file-track-oversized");
    set_max_new_file_size(&ord.work(), 10);
    fs::write(ord.work().join("small.txt"), "ok\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join("big.bin"), b"0123456789abcdefghij").unwrap();

    // `ord status` reports `big.bin` as too_large and hints both `ord save --include` and `ord file track`.
    let st = ord.run_in_process(["status"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    let st_out = stdout(&st);
    assert!(
        st_out.contains("ord save --include big.bin") && st_out.contains("ord file track big.bin"),
        "expected status hint to mention both ord save --include and ord file track:\n{st_out}"
    );

    // Dry-run previews without tracking.
    let dry = ord.run_in_process(["file", "track", "--dry-run", "--json", "big.bin"]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let dry_out = stdout(&dry);
    assert!(dry_out.contains("\"dry_run\":true"), "{dry_out}");
    assert!(dry_out.contains("\"paths\":[\"big.bin\"]"), "{dry_out}");

    let list_before = ord.run_in_process(["file", "list"]);
    assert!(!stdout(&list_before).lines().any(|l| l == "big.bin"));

    // Real track snapshots `big.bin` into `@` without creating a saved revision.
    let track = ord.run_in_process(["file", "track", "--json", "big.bin"]);
    assert_eq!(track.status.code(), Some(0), "{}", stderr(&track));
    let track_out = stdout(&track);
    assert!(track_out.contains("\"dry_run\":false"), "{track_out}");
    assert!(track_out.contains("\"paths\":[\"big.bin\"]"), "{track_out}");

    let st_after = ord.run_in_process(["status", "--json"]);
    assert_eq!(st_after.status.code(), Some(0), "{}", stderr(&st_after));
    let st_after_out = stdout(&st_after);
    assert!(
        st_after_out.contains("\"too_large\":[]"),
        "expected empty too_large:\n{st_after_out}"
    );
    assert!(
        st_after_out.contains("{\"path\":\"big.bin\",\"kind\":\"added\"}"),
        "expected big.bin added in @:\n{st_after_out}"
    );
}

#[test]
fn check_ignore_verbose_and_json_report_provenance_read_only() {
    // Colocated Git repo so `.git/info/exclude` is active.
    let ord = OrdHarness::shared("file-check-ignore");
    let init = ord.run_in_process(["init"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr(&init));

    fs::write(ord.work().join("tracked.log"), "tracked\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "track log"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Root `.gitignore`
    fs::write(
        ord.work().join(".gitignore"),
        "# comment\n*.log\n!keep.log\n",
    )
    .unwrap();
    // Nested `sub/.gitignore`
    fs::create_dir_all(ord.work().join("sub")).unwrap();
    fs::write(ord.work().join("sub/.gitignore"), "*.o\n").unwrap();
    // `.git/info/exclude`
    fs::create_dir_all(ord.work().join(".git/info")).unwrap();
    fs::write(ord.work().join(".git/info/exclude"), "*.bak\n").unwrap();
    // Untracked working-copy files that must NOT be snapshotted by check-ignore.
    fs::write(ord.work().join("untracked_plain.txt"), "plain\n").unwrap();
    fs::write(ord.work().join("sub/main.o"), "obj\n").unwrap();
    fs::write(ord.work().join("dump.bak"), "bak\n").unwrap();

    // Snapshot `.ord/oplog` and `.ord/wc-state` bytes before running check-ignore.
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let wc_before = fs::read(ord.work().join(".ord/wc-state")).unwrap();

    let json_out = ord.run_in_process([
        "file",
        "check-ignore",
        "--json",
        "tracked.log",
        "keep.log",
        "sub/main.o",
        "dump.bak",
        "untracked_plain.txt",
    ]);
    assert_eq!(json_out.status.code(), Some(0), "{}", stderr(&json_out));
    let j = stdout(&json_out);
    assert!(j.contains("\"command\":\"file check-ignore\""), "{j}");

    // tracked.log -> ignored by root .gitignore line 2, tracked = true
    assert!(
        j.contains("{\"path\":\"tracked.log\",\"ignored\":true,\"tracked\":true,\"rule\":{\"source\":\".gitignore\",\"line\":2,\"pattern\":\"*.log\",\"negated\":false,\"matched_path\":\"tracked.log\"}}"),
        "unexpected tracked.log entry:\n{j}"
    );
    // keep.log -> negated by root .gitignore line 3, ignored = false
    assert!(
        j.contains("{\"path\":\"keep.log\",\"ignored\":false,\"tracked\":false,\"rule\":{\"source\":\".gitignore\",\"line\":3,\"pattern\":\"!keep.log\",\"negated\":true,\"matched_path\":\"keep.log\"}}"),
        "unexpected keep.log entry:\n{j}"
    );
    // sub/main.o -> ignored by sub/.gitignore line 1
    assert!(
        j.contains("{\"path\":\"sub/main.o\",\"ignored\":true,\"tracked\":false,\"rule\":{\"source\":\"sub/.gitignore\",\"line\":1,\"pattern\":\"*.o\",\"negated\":false,\"matched_path\":\"sub/main.o\"}}"),
        "unexpected sub/main.o entry:\n{j}"
    );
    // dump.bak -> ignored by .git/info/exclude line 1
    assert!(
        j.contains("{\"path\":\"dump.bak\",\"ignored\":true,\"tracked\":false,\"rule\":{\"source\":\".git/info/exclude\",\"line\":1,\"pattern\":\"*.bak\",\"negated\":false,\"matched_path\":\"dump.bak\"}}"),
        "unexpected dump.bak entry:\n{j}"
    );
    // untracked_plain.txt -> no matching rule
    assert!(
        j.contains(
            "{\"path\":\"untracked_plain.txt\",\"ignored\":false,\"tracked\":false,\"rule\":null}"
        ),
        "unexpected untracked_plain.txt entry:\n{j}"
    );

    // Verbose human output includes source:line:pattern and tracked marker.
    let verbose = ord.run_in_process([
        "file",
        "check-ignore",
        "--verbose",
        "tracked.log",
        "sub/main.o",
    ]);
    assert_eq!(verbose.status.code(), Some(0), "{}", stderr(&verbose));
    let v_out = stdout(&verbose);
    assert!(
        v_out.contains(".gitignore:2:*.log\ttracked.log [tracked]"),
        "{v_out}"
    );
    assert!(
        v_out.contains("sub/.gitignore:1:*.o\tsub/main.o [untracked]"),
        "{v_out}"
    );

    // Read-only invariant: oplog and wc-state are byte-for-byte identical.
    assert_eq!(
        oplog_before,
        fs::read(ord.work().join(".ord/oplog")).unwrap()
    );
    assert_eq!(
        wc_before,
        fs::read(ord.work().join(".ord/wc-state")).unwrap()
    );
}

#[test]
fn untrack_and_track_work_with_parallel_scanner_over_256_files() {
    let ord = init_no_git("file-lifecycle-parallel");
    set_max_new_file_size(&ord.work(), 12);

    // Create 260 files (> PARALLEL_MIN_ENTRIES = 256) to exercise the parallel scanner.
    let dir = ord.work().join("many");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..260 {
        fs::write(dir.join(format!("f{i:03}.txt")), format!("v{i}\n")).unwrap();
    }
    fs::write(ord.work().join(".env"), "KEY=val\n").unwrap();

    let save = ord.run_in_process(["save", "-m", "many files"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Ignore `.env` and untrack it, plus add an oversized file `big.bin`.
    fs::write(ord.work().join(".gitignore"), ".env\n").unwrap();
    fs::write(ord.work().join("big.bin"), b"0123456789abcdef").unwrap();

    let untrack = ord.run_in_process(["file", "untrack", ".env"]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    assert!(ord.work().join(".env").exists());

    let track = ord.run_in_process(["file", "track", "big.bin"]);
    assert_eq!(track.status.code(), Some(0), "{}", stderr(&track));

    let st = ord.run_in_process(["status", "--json"]);
    assert_eq!(st.status.code(), Some(0), "{}", stderr(&st));
    let st_out = stdout(&st);
    assert!(st_out.contains("\"too_large\":[]"), "{st_out}");

    let list = ord.run_in_process(["file", "list"]);
    let listed = stdout(&list);
    assert!(!listed.lines().any(|l| l == ".env"));
    assert!(listed.lines().any(|l| l == "big.bin"));
}

#[test]
fn untrack_in_sparse_colocated_repo_preserves_unsynced_state_and_detects_later_deletion() {
    let ord = OrdHarness::shared("file-untrack-sparse-colocated");
    init_git_on_branch(&ord, "main");

    fs::create_dir_all(ord.work().join("in")).unwrap();
    fs::create_dir_all(ord.work().join("sparse_dir")).unwrap();
    fs::write(ord.work().join("in/keep.txt"), "keep\n").unwrap();
    fs::write(ord.work().join("sparse_dir/secret.txt"), "secret\n").unwrap();
    fs::write(ord.work().join("ignored.log"), "log\n").unwrap();
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    git_ok(
        &ord,
        &[
            "add",
            "-f",
            "in/keep.txt",
            "sparse_dir/secret.txt",
            "ignored.log",
            ".gitignore",
        ],
    );
    git_ok(&ord, &["commit", "-m", "initial"]);

    git_ok(&ord, &["sparse-checkout", "set", "--cone", "in"]);
    assert!(
        !ord.work().join("sparse_dir/secret.txt").exists(),
        "sparse-checkout should omit sparse_dir/secret.txt from disk"
    );

    ok_ord_in_process(&ord, &["init"]);
    ok_ord_in_process(&ord, &["status"]);

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc_before = WcState::load(&repo).unwrap();
        assert_eq!(
            wc_before.base_tree, None,
            "sparse-excluded working copy should leave WcState.base_tree unbound"
        );
    }

    let untrack = ord.run_in_process(["file", "untrack", "ignored.log"]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    assert!(ord.work().join("ignored.log").exists());

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc_after = WcState::load(&repo).unwrap();
        assert_eq!(
            wc_after.base_tree, None,
            "untrack must not bind base_tree when WcState was not synchronized"
        );
        assert_eq!(wc_after.summary_flags, 0);
        assert_eq!(wc_after.base_tree_stats, None);
    }

    git_ok(&ord, &["sparse-checkout", "disable"]);
    assert!(
        ord.work().join("sparse_dir/secret.txt").exists(),
        "disabling sparse-checkout should materialize sparse_dir/secret.txt"
    );

    fs::remove_file(ord.work().join("sparse_dir/secret.txt")).unwrap();

    let status = ord.run_in_process(["status", "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let status_out = stdout(&status);
    assert!(
        status_out.contains("{\"path\":\"sparse_dir/secret.txt\",\"kind\":\"deleted\"}"),
        "expected status to detect deletion of sparse_dir/secret.txt:\n{status_out}"
    );
}

#[test]
fn untrack_refreshes_wc_state_stats_summary_flags_and_tree_stats_cache() {
    let ord = init_no_git("file-untrack-refresh-metadata");
    let long_ignored = "very_long_ignored_secret_filename.env";
    fs::write(ord.work().join("keep.txt"), "hello\n").unwrap();
    fs::write(ord.work().join(long_ignored), "SECRET=1\n").unwrap();

    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    fs::write(ord.work().join(".gitignore"), "*.env\n").unwrap();
    let st_before = ord.run_in_process(["status"]);
    assert_eq!(st_before.status.code(), Some(0), "{}", stderr(&st_before));

    let expected_before_stats = tree_stats_from_sorted_leaf_paths([
        b".gitignore".as_slice(),
        b"keep.txt".as_slice(),
        long_ignored.as_bytes(),
    ])
    .unwrap();
    let expected_after_stats =
        tree_stats_from_sorted_leaf_paths([b".gitignore".as_slice(), b"keep.txt".as_slice()])
            .unwrap();

    let (wc_before_flags, wc_before_stats) = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc = WcState::load(&repo).unwrap();
        assert!(wc.base_tree.is_some());
        assert_eq!(wc.base_tree_stats, Some(expected_before_stats));
        (wc.summary_flags, wc.base_tree_stats)
    };

    let untrack = ord.run_in_process(["file", "untrack", long_ignored]);
    assert_eq!(untrack.status.code(), Some(0), "{}", stderr(&untrack));
    assert!(ord.work().join(long_ignored).exists());

    let post_untrack_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let change: Change = get(repo, &view.working_copy);
        change.tree
    });

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc_after = WcState::load(&repo).unwrap();
        assert_eq!(wc_after.base_tree.as_ref(), Some(&post_untrack_tree));
        assert_eq!(wc_after.base_tree_stats, Some(expected_after_stats));
        assert_ne!(wc_after.base_tree_stats, wc_before_stats);
        let exact_after_flags = wc_after.summary_flags_from_records(false);
        let max_len_mask = 0xFFu64 << 16;
        assert_eq!(
            wc_after.summary_flags & !max_len_mask,
            exact_after_flags & !max_len_mask,
            "non-length summary_flags bits must match full recomputation after untrack"
        );
        assert!(
            (wc_after.summary_flags & max_len_mask) >= (exact_after_flags & max_len_mask),
            "summary_flags max-path-length must remain a conservative upper bound after untrack"
        );
        assert_eq!(
            wc_after.summary_flags, wc_before_flags,
            "untracking a normal file on a clean repo preserves conservative max-path-length without full rescan"
        );
    }

    // Subsequent edit + status must propagate the smaller post-untrack tree stats
    // rather than stale pre-untrack counts into WcState and .ord/tree-stats.cache.
    fs::write(ord.work().join("keep.txt"), "updated\n").unwrap();
    let st_after = ord.run_in_process(["status"]);
    assert_eq!(st_after.status.code(), Some(0), "{}", stderr(&st_after));

    let post_edit_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let change: Change = get(repo, &view.working_copy);
        change.tree
    });
    assert_ne!(post_edit_tree, post_untrack_tree);

    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc_edit = WcState::load(&repo).unwrap();
        assert_eq!(wc_edit.base_tree.as_ref(), Some(&post_edit_tree));
        assert_eq!(wc_edit.base_tree_stats, Some(expected_after_stats));
    }

    let mut index = TreeStatsIndex::load_from(&ord.work().join(".ord/tree-stats.cache"), 65_536);
    assert_eq!(
        index.get(&post_untrack_tree),
        Some(expected_after_stats),
        "post-untrack tree stats in .ord/tree-stats.cache should reflect 2-file tree"
    );
    assert_eq!(
        index.get(&post_edit_tree),
        Some(expected_after_stats),
        "post-edit tree stats in .ord/tree-stats.cache should reflect 2-file tree"
    );
}
