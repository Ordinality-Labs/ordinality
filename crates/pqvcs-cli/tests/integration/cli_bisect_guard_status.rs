//! Integration tests for centralized bisect guards (`prepare*` and `--dry-run`)
//! and read-only, bisect-aware `ord status` (human and `--json`).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::colocated_repo;
use pqvcs_cli_test_support::{current_view, key_store, stderr, stdout, OrdHarness};

fn snapshot_tree_bytes(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let meta = fs::metadata(cur).unwrap();
        if meta.is_file() {
            let rel = cur
                .strip_prefix(base)
                .unwrap_or(cur)
                .to_string_lossy()
                .into_owned();
            out.insert(rel, fs::read(cur).unwrap());
        } else if meta.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                walk(base, &entry.path(), out);
            }
        }
    }
    if path.exists() {
        walk(path, path, &mut out);
    }
    out
}

fn last_saved_rev(ord: &OrdHarness) -> String {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents[0].render()
}

fn oplog_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn status_during_bisect_is_read_only_shows_banner_and_diffs_checked_out_tree() {
    let ord = OrdHarness::shared("bisect-status");
    let _ = key_store(&ord);
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let mut saved_revs = Vec::new();
    for i in 1..=5 {
        fs::write(ord.work().join("f.txt"), format!("version-{i}\n")).unwrap();
        assert_eq!(
            ord.run_in_process(["save", "-m", &format!("c{i}")])
                .status
                .code(),
            Some(0)
        );
        saved_revs.push(last_saved_rev(&ord));
    }

    // Inactive bisect: `ord status --json` includes `"bisect":null`.
    let before_json = ord.run_in_process(["status", "--json"]);
    assert_eq!(
        before_json.status.code(),
        Some(0),
        "{}",
        stderr(&before_json)
    );
    assert!(
        stdout(&before_json).contains("\"bisect\":null"),
        "{}",
        stdout(&before_json)
    );

    // Start bisect; candidate is an earlier historical revision (f.txt != version-5).
    let start = ord.run_in_process(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));
    assert_ne!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "version-5\n"
    );

    let ops_before = oplog_count(&ord);
    let oplog_before = snapshot_tree_bytes(&ord.work().join(".ord/oplog"));
    let objects_before = snapshot_tree_bytes(&ord.work().join(".ord/objects"));

    // Plain `ord status` must NOT snapshot into `.ord/oplog` or `.ord/objects`,
    // must show the bisect banner, and must report `changes: none` for the unmodified candidate.
    let status = ord.run_in_process(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let text = stdout(&status);
    assert!(text.contains("bisect: in progress"), "{text}");
    assert!(text.contains("ord bisect status"), "{text}");
    assert!(text.contains("ord bisect reset"), "{text}");
    assert!(text.contains("changes: none"), "{text}");
    assert_eq!(oplog_count(&ord), ops_before);
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );

    // `ord status --json` must also stay read-only and emit a populated `bisect` object.
    let status_json = ord.run_in_process(["status", "--json"]);
    assert_eq!(
        status_json.status.code(),
        Some(0),
        "{}",
        stderr(&status_json)
    );
    let json = stdout(&status_json);
    assert!(
        json.contains("\"bisect\":{\"state\":\"in_progress\""),
        "{json}"
    );
    assert!(json.contains("\"changes\":[]"), "{json}");
    assert_eq!(oplog_count(&ord), ops_before);
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );

    // Making a local edit on top of the checked-out candidate tree reports ONLY that local edit.
    fs::write(ord.work().join("scratch.txt"), "local debug\n").unwrap();
    let dirty_status = ord.run_in_process(["status"]);
    assert_eq!(
        dirty_status.status.code(),
        Some(0),
        "{}",
        stderr(&dirty_status)
    );
    let dirty_text = stdout(&dirty_status);
    assert!(dirty_text.contains("bisect: in progress"), "{dirty_text}");
    assert!(dirty_text.contains("added scratch.txt"), "{dirty_text}");
    assert!(!dirty_text.contains("modified f.txt"), "{dirty_text}");
    assert_eq!(oplog_count(&ord), ops_before);
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/objects")),
        objects_before
    );
    fs::remove_file(ord.work().join("scratch.txt")).unwrap();

    // Drive bisect to isolation and verify isolated culprit banner + JSON.
    let run = ord.run_in_process([
        "bisect",
        "run",
        "--",
        "sh",
        "-c",
        "! grep -q 'version-[45]' f.txt",
    ]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    let iso_status = ord.run_in_process(["status"]);
    assert_eq!(iso_status.status.code(), Some(0), "{}", stderr(&iso_status));
    let iso_text = stdout(&iso_status);
    assert!(iso_text.contains("bisect: culprit isolated"), "{iso_text}");
    assert!(iso_text.contains("ord bisect reset"), "{iso_text}");
    assert!(iso_text.contains("changes: none"), "{iso_text}");

    let iso_json = ord.run_in_process(["status", "--json"]);
    assert_eq!(iso_json.status.code(), Some(0), "{}", stderr(&iso_json));
    assert!(
        stdout(&iso_json).contains("\"bisect\":{\"state\":\"isolated\""),
        "{}",
        stdout(&iso_json)
    );
    assert_eq!(oplog_count(&ord), ops_before);

    // After `ord bisect reset`, `"bisect":null` returns.
    assert_eq!(
        ord.run_in_process(["bisect", "reset"]).status.code(),
        Some(0)
    );
    let after_json = ord.run_in_process(["status", "--json"]);
    assert_eq!(after_json.status.code(), Some(0), "{}", stderr(&after_json));
    assert!(
        stdout(&after_json).contains("\"bisect\":null"),
        "{}",
        stdout(&after_json)
    );
}

#[test]
fn centralized_bisect_guard_refuses_previously_unguarded_commands_and_dry_runs() {
    let ord = colocated_repo("bisect-central-guard");
    fs::write(ord.work().join("f.txt"), "v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "c1"]).status.code(),
        Some(0)
    );
    let c1 = last_saved_rev(&ord);
    fs::write(ord.work().join("f.txt"), "v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "c2"]).status.code(),
        Some(0)
    );
    let c2 = last_saved_rev(&ord);
    fs::write(ord.work().join("f.txt"), "v3\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "c3"]).status.code(),
        Some(0)
    );

    // Create a valid unified patch file outside the working copy to test `ord apply`.
    let patch_path = ord.dir().join("test.patch");
    fs::write(
        &patch_path,
        "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-v2\n+patched\n",
    )
    .unwrap();

    // Start bisect.
    let start = ord.run_in_process(["bisect", "start", "--bad", "@", "--good", &c1]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let ops_before = oplog_count(&ord);
    let oplog_before = snapshot_tree_bytes(&ord.work().join(".ord/oplog"));

    // Grab an op prefix for `ord op restore`.
    let op_prefix = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        hex::encode(idx.ops()[0].op_id.digest())[..12].to_owned()
    };

    let ws_target = ord.dir().join("linked-ws");
    let ws_target_str = ws_target.to_string_lossy().into_owned();
    let patch_str = patch_path.to_string_lossy().into_owned();

    let blocked_commands: Vec<Vec<String>> = vec![
        // Previously unguarded mutating commands
        vec!["switch".into(), "-c".into(), "during-bisect".into()],
        vec!["describe".into(), "-m".into(), "nope".into()],
        vec!["squash".into(), "-m".into(), "nope".into()],
        vec!["abandon".into(), c2.clone()],
        vec!["stash".into(), "push".into(), "-m".into(), "nope".into()],
        vec!["shelve".into(), "push".into(), "my-shelf".into()],
        vec!["duplicate".into(), c2.clone()],
        vec!["apply".into(), patch_str],
        vec!["op".into(), "restore".into(), op_prefix.clone()],
        vec!["undo".into(), "--revision".into(), c2, "--yes".into()],
        vec!["branch".into(), "create".into(), "bisect-branch".into()],
        vec!["tag".into(), "set".into(), "v-bisect".into()],
        vec!["workspace".into(), "add".into(), ws_target_str],
        vec![
            "agent".into(),
            "--name".into(),
            "bot".into(),
            "--".into(),
            "true".into(),
        ],
        vec!["git".into(), "sync".into()],
        // `--dry-run` paths must also refuse consistently
        vec![
            "switch".into(),
            "-c".into(),
            "dry-branch".into(),
            "--dry-run".into(),
        ],
        vec!["restore".into(), "--dry-run".into()],
        vec!["undo".into(), "--dry-run".into()],
        vec![
            "rebase".into(),
            "-d".into(),
            "@-".into(),
            "--dry-run".into(),
        ],
        vec!["op".into(), "restore".into(), op_prefix, "--dry-run".into()],
    ];

    for args in &blocked_commands {
        let res = ord.run_in_process(args.iter().map(String::as_str));
        assert_ne!(
            res.status.code(),
            Some(0),
            "expected BisectInProgress refusal for {args:?}, got stdout={}",
            stdout(&res)
        );
        let err = stderr(&res);
        assert!(
            err.contains("bisect session is in progress") && err.contains("ord bisect reset"),
            "unexpected error for {args:?}: {err}"
        );
    }

    assert_eq!(oplog_count(&ord), ops_before);
    assert_eq!(
        snapshot_tree_bytes(&ord.work().join(".ord/oplog")),
        oplog_before
    );
    assert!(ord.work().join(".ord/bisect-state.json").exists());

    assert_eq!(
        ord.run_in_process(["bisect", "reset"]).status.code(),
        Some(0)
    );
}

#[test]
fn status_during_bisect_acquires_read_lock_only_and_leaves_lock_info_untouched() {
    let ord = OrdHarness::shared("bisect-status-read-lock-only");
    let _ = key_store(&ord);
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    let mut saved_revs = Vec::new();
    for i in 1..=3 {
        fs::write(ord.work().join("f.txt"), format!("version-{i}\n")).unwrap();
        assert_eq!(
            ord.run_in_process(["save", "-m", &format!("c{i}")])
                .status
                .code(),
            Some(0)
        );
        saved_revs.push(last_saved_rev(&ord));
    }

    let start = ord.run_in_process(["bisect", "start", "--bad", "@", "--good", &saved_revs[0]]);
    assert_eq!(start.status.code(), Some(0), "{}", stderr(&start));

    let lock_info_path = ord.work().join(".ord/lock.info");
    if lock_info_path.exists() {
        fs::remove_file(&lock_info_path).unwrap();
    }

    // Hold a shared read lock in-process; if `ord status` attempted to acquire
    // `LockMode::Write`, it would block and fail under a short lock timeout.
    let _read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();

    let status = ord.run_in_process(["--lock-timeout", "50ms", "status"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    assert!(stdout(&status).contains("bisect: in progress"));
    assert!(
        !lock_info_path.exists(),
        "ord status during bisect must never create or write .ord/lock.info"
    );

    let status_json = ord.run_in_process(["--lock-timeout", "50ms", "status", "--json"]);
    assert_eq!(
        status_json.status.code(),
        Some(0),
        "{}",
        stderr(&status_json)
    );
    assert!(stdout(&status_json).contains("\"bisect\":{"));
    assert!(
        !lock_info_path.exists(),
        "ord status --json during bisect must never create or write .ord/lock.info"
    );
}
