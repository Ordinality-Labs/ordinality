//! CLI integration tests for `ord status` (Requirements 8.1, 8.11, 10.7,
//! 10.8, 11.4).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::{fs, io};

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::state::{Entry, PathState, WcRecord, WcState};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::{load_change, load_view, text, OrdHarness};

fn init(ord: &OrdHarness) {
    let out = ord.run_in_process(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

fn open_repo(ord: &OrdHarness, mode: LockMode) -> Repo {
    Repo::open(&ord.work(), mode).unwrap()
}

fn device(ord: &OrdHarness, repo: &Repo) -> Signer {
    let store = KeyStore::file(ord.key_dir());
    let mut sink = io::sink();
    device_signer(repo, &store, &mut sink).unwrap()
}

fn current(repo: &Repo, idx: &OpIndex) -> (View, Change) {
    let view = load_view(repo, idx.current_view().unwrap());
    let change = load_change(repo, &view.working_copy);
    (view, change)
}

fn put_blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
    repo.store()
        .put(
            &Blob {
                content: bytes.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap()
}

fn save_fixture(ord: &OrdHarness) {
    let repo = open_repo(ord, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(ord, &repo);
    let (_, change) = current(&repo, &idx);
    let view_id = idx.current_view().unwrap().clone();
    let view = load_view(&repo, &view_id);
    let described = Change {
        id: change.id,
        parents: change.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: change.tree.clone(),
        description: b"fixture save".to_vec(),
        time: SystemClock.now(),
    };
    let described_id = repo.store().put(&described.encode().unwrap()).unwrap();
    let next = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![described_id.clone()],
        predecessors: Vec::new(),
        tree: change.tree.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let next_id = repo.store().put(&next.encode().unwrap()).unwrap();
    let next_view = View::new(
        next_id.clone(),
        vec![(b"main".to_vec(), described_id.clone())],
    )
    .unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SAVE,
        &next_view,
        &[described_id, next_id],
        None,
    )
    .unwrap();
}

fn rescue_fixture(ord: &OrdHarness) {
    let repo = open_repo(ord, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(ord, &repo);
    let (view, change) = current(&repo, &idx);
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    let rescued_blob = put_blob(&repo, b"rescued bytes");
    let mut entries = tree.entries().to_vec();
    entries.push(TreeEntry {
        name: b"rescue.txt".to_vec(),
        kind: EntryKind::File,
        target: rescued_blob,
    });
    let rescue_tree = Tree::new(entries).unwrap();
    let rescue_tree_id = repo.store().put(&rescue_tree.encode().unwrap()).unwrap();
    let rescue_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![view.working_copy.clone()],
        predecessors: Vec::new(),
        tree: rescue_tree_id,
        description: b"rescued by ord before checkout".to_vec(),
        time: SystemClock.now(),
    };
    let rescue_revision = repo.store().put(&rescue_change.encode().unwrap()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(&rescue_revision),
        None,
    )
    .unwrap();
}

fn inject_checkout_states(ord: &OrdHarness) {
    let repo = open_repo(ord, LockMode::Write);
    let file = put_blob(&repo, b"wanted");
    let old_disk = put_blob(&repo, b"old disk");
    let current_side = put_blob(&repo, b"current");
    let other_side = put_blob(&repo, b"other");
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, current_side),
        other: ConflictSide::entry(EntryKind::File, other_side),
    };
    let conflict_id = repo.store().put(&conflict.encode().unwrap()).unwrap();
    let entry = |target: &ObjectId| Entry {
        kind: EntryKind::File,
        target: target.clone(),
    };
    let mut state = WcState::load(&repo).unwrap();
    state.records.insert(
        b"NUL".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: entry(&file),
                reason: b"reserved name".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"locked.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(entry(&file)),
                disk: old_disk,
                reason: b"read-only file".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id,
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.save(&repo).unwrap();

    let locked = ord.work().join("locked.txt");
    fs::write(&locked, b"old disk").unwrap();
    let mut permissions = fs::metadata(&locked).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&locked, permissions).unwrap();
}

#[test]
fn status_snapshots_and_shows_each_kind_of_change_against_the_parent() {
    let ord = OrdHarness::shared("status-changes");
    fs::write(ord.work().join("base.txt"), b"before\n").unwrap();
    fs::write(ord.work().join("delete.txt"), b"delete\n").unwrap();
    fs::write(ord.work().join("kind.txt"), b"kind\n").unwrap();
    fs::create_dir(ord.work().join("dir")).unwrap();
    fs::write(ord.work().join("dir/base.txt"), b"nested before\n").unwrap();
    init(&ord);
    save_fixture(&ord);

    fs::write(ord.work().join("base.txt"), b"after\n").unwrap();
    fs::write(ord.work().join("dir/base.txt"), b"nested after\n").unwrap();
    fs::remove_file(ord.work().join("delete.txt")).unwrap();
    fs::write(ord.work().join("new.txt"), b"new\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(ord.work().join("kind.txt"))
            .unwrap()
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(ord.work().join("kind.txt"), permissions).unwrap();
    }

    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("working copy: "), "{stdout}");
    assert!(stdout.contains("parent: sha384:"), "{stdout}");
    assert!(stdout.contains("  added new.txt"), "{stdout}");
    assert!(stdout.contains("  modified base.txt"), "{stdout}");
    assert!(stdout.contains("  modified dir/base.txt"), "{stdout}");
    assert!(
        !stdout.contains("  modified base.txt (line endings only)"),
        "{stdout}"
    );
    assert!(stdout.contains("  deleted delete.txt"), "{stdout}");
    #[cfg(unix)]
    assert!(
        stdout.contains("  kind changed kind.txt (file -> executable file)"),
        "{stdout}"
    );
}

#[test]
fn crlf_bytes_are_stored_exactly_and_a_crlf_only_change_is_labelled() {
    let ord = OrdHarness::shared("status-crlf");
    fs::write(ord.work().join("crlf.txt"), b"a\nb\n").unwrap();
    init(&ord);
    save_fixture(&ord);
    fs::write(ord.work().join("crlf.txt"), b"a\r\nb\r\n").unwrap();

    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("  modified crlf.txt (line endings only)"),
        "{stdout}"
    );

    let repo = open_repo(&ord, LockMode::Read);
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let (view, _) = current(&repo, &idx);
    let change = load_change(&repo, &view.working_copy);
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    let entry = tree.get(b"crlf.txt").unwrap();
    assert_eq!(
        read_file(repo.store(), &entry.target).unwrap(),
        b"a\r\nb\r\n"
    );
}

#[test]
fn status_shows_conflicts_special_paths_large_files_rescues_and_portability() {
    let ord = OrdHarness::shared("status-sections");
    init(&ord);
    rescue_fixture(&ord);
    inject_checkout_states(&ord);
    let config_path = ord.work().join(".ord/config");
    let config = fs::read_to_string(&config_path)
        .unwrap()
        .replace("max_new_file_size = 1048576", "max_new_file_size = 16");
    fs::write(&config_path, config).unwrap();
    fs::write(ord.work().join("big.bin"), [7u8; 17]).unwrap();

    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("conflicts:\n  conflict.txt"), "{stdout}");
    assert!(
        stdout.contains("unmaterialized paths:\n  NUL: reserved name"),
        "{stdout}"
    );
    assert!(
        stdout.contains("pending paths:\n  locked.txt: read-only file"),
        "{stdout}"
    );
    assert!(
        stdout.contains("too large to add automatically:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("big.bin (17 bytes); add with: ord save --include big.bin"),
        "{stdout}"
    );
    assert!(
        stdout.contains("rescues:\n  rescued 1 files into "),
        "{stdout}"
    );
    assert!(
        stdout.contains("portability warnings:\n  NUL: reserved name"),
        "{stdout}"
    );

    let json_out = ord.run_in_process(["status", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "{}",
        text(&json_out.stderr)
    );
    let json_stdout = text(&json_out.stdout);
    assert!(
        json_stdout.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
        ),
        "{json_stdout}"
    );
    for expected in [
        "\"conflicts\":[{\"path\":\"conflict.txt\",",
        "\"unmaterialized_paths\":[{\"path\":\"NUL\",\"reason\":\"reserved name\"}]",
        "\"pending_paths\":[{\"path\":\"locked.txt\",\"reason\":\"read-only file\"}]",
        "\"too_large\":[{\"path\":\"big.bin\",\"bytes\":17}]",
        "\"files_count\":1",
        "\"portability_warnings\":[{\"path\":\"NUL\",\"reason\":\"reserved name\"}]",
    ] {
        assert!(
            json_stdout.contains(expected),
            "missing {expected} in {json_stdout}"
        );
    }
}

#[test]
fn status_without_changes_reports_none() {
    let ord = OrdHarness::shared("status-clean");
    init(&ord);
    save_fixture(&ord);
    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("changes: none"),
        "{}",
        text(&out.stdout)
    );
}

#[test]
fn status_refuses_when_key_store_is_inside_working_copy_without_snapshotting_key() {
    let ord = OrdHarness::shared("status-keystore-inside-wc");
    init(&ord);
    let inside = ord.work().join(".keys");
    fs::create_dir_all(&inside).unwrap();
    fs::write(
        inside.join("device-key-default"),
        b"pqvcs-secret-key-v1:00\n",
    )
    .unwrap();

    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["status"],
        &[("PQVCS_KEY_DIR", Some(inside.as_os_str()))],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("ORD_KEY_DIR"), "{stderr}");
    assert!(stderr.contains("hint: "), "{stderr}");
    assert!(stderr.contains("inside working copy"), "{stderr}");

    // Confirm the key file was never snapshotted into the operation log.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    assert!(
        tree.entries().iter().all(|e| e.name != b".keys"),
        "key directory must never be recorded in the working copy tree"
    );
}

#[test]
fn clean_status_does_not_create_or_load_device_key() {
    let ord = OrdHarness::shared("status-lazy-signer");
    init(&ord);
    save_fixture(&ord);

    let fresh_key_dir = ord.dir().join("unused-keys");
    assert!(!fresh_key_dir.exists());

    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["status"],
        &[("PQVCS_KEY_DIR", Some(fresh_key_dir.as_os_str()))],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("changes: none"),
        "{}",
        text(&out.stdout)
    );
    assert!(
        !fresh_key_dir.exists(),
        "clean `ord status` must not create or load a device key"
    );

    // Making the working copy dirty requires snapshotting and therefore signing.
    fs::write(ord.work().join("dirty.txt"), b"hello").unwrap();
    let dirty = ord.run_in_process_with_env(
        &ord.work(),
        ["status"],
        &[("PQVCS_KEY_DIR", Some(fresh_key_dir.as_os_str()))],
    );
    assert_eq!(dirty.status.code(), Some(0), "{}", text(&dirty.stderr));
    assert!(
        fresh_key_dir.exists(),
        "dirty `ord status` should initialize the device key on demand"
    );
}

#[test]
fn status_skips_noop_wc_state_rewrite_and_upgrades_freshness() {
    let ord = OrdHarness::shared("status-noop-wc-state");
    let tracked = ord.work().join("tracked.txt");
    fs::write(&tracked, b"stable content\n").unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(10);
    fs::OpenOptions::new()
        .write(true)
        .open(&tracked)
        .unwrap()
        .set_modified(past)
        .unwrap();
    init(&ord);

    let wc_state_path = ord.work().join(".ord/wc-state");
    let before_bytes = fs::read(&wc_state_path).unwrap();
    let before_state = WcState::load(&open_repo(&ord, LockMode::Read)).unwrap();
    let rec = before_state
        .records
        .get(&b"tracked.txt"[..])
        .unwrap()
        .clone();
    assert!(before_state.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));

    // Clean status on an already-fresh wc-state must not rewrite wc-state.
    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let after_bytes = fs::read(&wc_state_path).unwrap();
    assert_eq!(
        after_bytes, before_bytes,
        "clean ord status must not rewrite wc-state when already current"
    );

    // Rewind written_ms within FAST_PATH_MARGIN_NS so the record is not yet fresh.
    let mut stale_state = before_state;
    stale_state.written_ms = rec.mtime_ns / 1_000_000;
    assert!(!stale_state.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));
    stale_state.save(&open_repo(&ord, LockMode::Write)).unwrap();

    // Status now upgrades written_ms so future scans can take the fast path.
    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let upgraded_state = WcState::load(&open_repo(&ord, LockMode::Read)).unwrap();
    assert!(upgraded_state.written_ms > stale_state.written_ms);
    assert!(upgraded_state.is_fresh(&rec, rec.size, rec.mtime_ns, rec.fingerprint));
}

#[cfg(unix)]
#[test]
fn status_within_one_second_after_save_skips_rehash_and_delayed_wc_state_rewrite() {
    let ord = OrdHarness::shared("status-subsec-fast-path");
    init(&ord);

    let big = ord.work().join("big.bin");
    fs::write(&big, vec![b'a'; 512 * 1024]).unwrap();
    let meta = fs::symlink_metadata(&big).unwrap();
    if pqvcs_cli::wc::state::mtime_ns(&meta).is_multiple_of(1_000_000_000) {
        return;
    }

    // Settle past the 1 ms fingerprint margin (well inside 1s), then save.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let save_out = ord.run_in_process(["save", "-m", "add big file"]);
    assert_eq!(
        save_out.status.code(),
        Some(0),
        "{}",
        text(&save_out.stderr)
    );

    let wc_state_path = ord.work().join(".ord/wc-state");
    let wc_journal_path = ord.work().join(".ord/wc-state.journal");
    let before_state_bytes = fs::read(&wc_state_path).unwrap();
    let before_journal_bytes = fs::read(&wc_journal_path).ok();

    // Run `ord status` in-process within 1 second: must not open/re-hash big.bin.
    pqvcs_cli::wc::scan::reset_file_open_count();
    let ctx = ord.run_context();
    let status_args = pqvcs_cli::commands::status::StatusArgs::default();
    pqvcs_cli::commands::status::status(&status_args, &ctx).unwrap();
    assert_eq!(
        pqvcs_cli::wc::scan::file_open_count(),
        0,
        "ord status within 1s after save must not open or re-hash unchanged files"
    );
    assert_eq!(fs::read(&wc_state_path).unwrap(), before_state_bytes);
    assert_eq!(fs::read(&wc_journal_path).ok(), before_journal_bytes);

    // Verify the saved record is already fresh now and remains fresh 2.1s later,
    // matching the `gains_freshness` guard in `scan.rs` without sleeping 2.1s.
    let saved_state = WcState::load(&open_repo(&ord, LockMode::Read)).unwrap();
    let rec = saved_state.records.get(&b"big.bin"[..]).unwrap();
    assert!(
        saved_state.is_fresh(rec, rec.size, rec.mtime_ns, rec.fingerprint),
        "saved big.bin record must already be fresh immediately after save"
    );
    assert!(
        WcState::is_fresh_at(
            saved_state.written_ms + 2_100,
            rec,
            rec.size,
            rec.mtime_ns,
            rec.fingerprint,
        ),
        "saved big.bin record must remain fresh 2.1s later so .ord/wc-state is not rewritten"
    );
}

fn snapshot_dir_tree(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
    ) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).unwrap();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                // Skip the advisory lock file whose existence/contents may be touched by open().
                if rel.file_name().and_then(|n| n.to_str()) == Some("lock") {
                    continue;
                }
                out.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

#[test]
fn status_no_snapshot_reports_dirty_changes_without_mutating_ord() {
    let ord = OrdHarness::shared("status-no-snapshot-dirty");
    fs::write(ord.work().join("base.txt"), b"before\n").unwrap();
    fs::write(ord.work().join("crlf.txt"), b"a\nb\n").unwrap();
    fs::write(ord.work().join("delete.txt"), b"delete\n").unwrap();
    init(&ord);
    save_fixture(&ord);

    let config_path = ord.work().join(".ord/config");
    let config = fs::read_to_string(&config_path)
        .unwrap()
        .replace("max_new_file_size = 1048576", "max_new_file_size = 16");
    fs::write(&config_path, config).unwrap();

    fs::write(ord.work().join("base.txt"), b"after\n").unwrap();
    fs::write(ord.work().join("crlf.txt"), b"a\r\nb\r\n").unwrap();
    fs::remove_file(ord.work().join("delete.txt")).unwrap();
    fs::write(ord.work().join("new.txt"), b"new\n").unwrap();
    fs::write(ord.work().join("big.bin"), [7u8; 17]).unwrap();

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_len_before = fs::metadata(&oplog_path).unwrap().len();
    let ops_before = {
        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    let ord_tree_before = snapshot_dir_tree(&ord.work().join(".ord"));

    let out = ord.run_in_process(["status", "--no-snapshot"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("working copy: "), "{stdout}");
    assert!(stdout.contains("parent: sha384:"), "{stdout}");
    assert!(stdout.contains("  added new.txt"), "{stdout}");
    assert!(stdout.contains("  modified base.txt"), "{stdout}");
    assert!(
        stdout.contains("  modified crlf.txt (line endings only)"),
        "{stdout}"
    );
    assert!(stdout.contains("  deleted delete.txt"), "{stdout}");
    assert!(
        stdout.contains("big.bin (17 bytes); add with: ord save --include big.bin"),
        "{stdout}"
    );

    let json_out = ord.run_in_process(["status", "--no-snapshot", "--json"]);
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "{}",
        text(&json_out.stderr)
    );
    let json_stdout = text(&json_out.stdout);
    assert!(
        json_stdout.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
        ),
        "{json_stdout}"
    );
    for expected in [
        "\"working_copy\":\"",
        "\"working_copy_prefix\":\"",
        "\"parent\":\"sha384:",
        "\"parent_prefix\":\"sha384:",
        "{\"path\":\"base.txt\",\"kind\":\"modified\",\"line_endings\":\"none\"}",
        "{\"path\":\"crlf.txt\",\"kind\":\"modified\",\"line_endings\":\"only\"}",
        "{\"path\":\"delete.txt\",\"kind\":\"deleted\"}",
        "{\"path\":\"new.txt\",\"kind\":\"added\"}",
        "\"conflicts\":[]",
        "\"unmaterialized_paths\":[]",
        "\"pending_paths\":[]",
        "\"too_large\":[{\"path\":\"big.bin\",\"bytes\":17}]",
        "\"rescues\":[]",
        "\"portability_warnings\":[]",
        "\"git\":null",
        "\"warnings\":[]",
    ] {
        assert!(
            json_stdout.contains(expected),
            "missing {expected} in {json_stdout}"
        );
    }

    let oplog_len_after = fs::metadata(&oplog_path).unwrap().len();
    let ops_after = {
        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    assert_eq!(ops_after, ops_before, "oplog op count must not change");
    assert_eq!(
        oplog_len_after, oplog_len_before,
        "oplog byte length must not change"
    );
    let ord_tree_after = snapshot_dir_tree(&ord.work().join(".ord"));
    assert_eq!(
        ord_tree_after, ord_tree_before,
        "--no-snapshot must not write or modify any files under .ord/"
    );
}

#[test]
fn status_no_snapshot_succeeds_under_concurrent_read_lock() {
    let ord = OrdHarness::shared("status-no-snapshot-read-lock");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    init(&ord);
    save_fixture(&ord);
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();

    let _held_read_lock = open_repo(&ord, LockMode::Read);

    let out = ord.run_in_process(["status", "--no-snapshot"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("  modified file.txt"), "{stdout}");
}

#[test]
fn status_no_snapshot_succeeds_without_device_key_store() {
    let ord = OrdHarness::shared("status-no-snapshot-no-key");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    init(&ord);
    save_fixture(&ord);
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();

    let missing_key_dir = ord.dir().join("missing-keys");
    assert!(!missing_key_dir.exists());

    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["status", "--no-snapshot", "--json"],
        &[("PQVCS_KEY_DIR", Some(missing_key_dir.as_os_str()))],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("{\"path\":\"file.txt\",\"kind\":\"modified\",\"line_endings\":\"none\"}"),
        "{stdout}"
    );
    assert!(
        !missing_key_dir.exists(),
        "status --no-snapshot must not access or create KeyStore"
    );
}

#[test]
fn status_no_snapshot_colocated_git_writes_zero_files() {
    let ord = OrdHarness::shared("status-no-snapshot-colocated");
    let out = ord.run_in_process(["init"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    if !ord.work().join(".git").exists() {
        return;
    }

    fs::write(ord.work().join("tracked.txt"), b"hello\n").unwrap();
    let out = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    // Remove config-cache: cache-miss read-only status may only best-effort refresh config-cache.
    let config_cache = ord.work().join(".ord/git/config-cache");
    if config_cache.exists() {
        fs::remove_file(&config_cache).unwrap();
    }
    fs::write(ord.work().join("tracked.txt"), b"edited\n").unwrap();
    let ord_tree_before = snapshot_dir_tree(&ord.work().join(".ord"));
    let git_tree_before = snapshot_dir_tree(&ord.work().join(".git"));

    let out = ord.run_in_process(["status", "--no-snapshot", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout
            .contains("{\"path\":\"tracked.txt\",\"kind\":\"modified\",\"line_endings\":\"none\"}"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\"git\":{\"status\":\"active\","),
        "{stdout}"
    );

    let mut ord_tree_after = snapshot_dir_tree(&ord.work().join(".ord"));
    let cache_rel = std::path::Path::new("git").join("config-cache");
    assert!(
        ord_tree_after.iter().any(|(path, _)| path == &cache_rel),
        "--no-snapshot should best-effort refresh .ord/git/config-cache when writable"
    );
    ord_tree_after.retain(|(path, _)| path != &cache_rel);
    assert_eq!(
        ord_tree_after, ord_tree_before,
        "--no-snapshot must not write under .ord/ in colocated mode besides config-cache"
    );
    assert_eq!(
        snapshot_dir_tree(&ord.work().join(".git")),
        git_tree_before,
        "--no-snapshot must not write under .git/ in colocated mode"
    );
    // Warm subsequent --no-snapshot run must write zero files anywhere.
    let ord_tree_warm = snapshot_dir_tree(&ord.work().join(".ord"));
    let out = ord.run_in_process(["status", "--no-snapshot", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(snapshot_dir_tree(&ord.work().join(".ord")), ord_tree_warm);
}

#[test]
fn clean_status_populates_and_refreshes_extended_summary_flags() {
    let ord = OrdHarness::shared("status-clean-summary-flags");
    init(&ord);
    fs::write(ord.work().join("alpha.txt"), b"alpha\n").unwrap();
    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    save_fixture(&ord);

    // Warm clean status populates FLAG_EXTENDED_SUMMARY on disk.
    let out = ord.run_in_process(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let clean_text = text(&out.stdout);
    assert!(clean_text.contains("changes: none"), "{clean_text}");

    let repo = open_repo(&ord, LockMode::Read);
    let state = WcState::load(&repo).unwrap();
    assert!(state.has_extended_summary());
    assert!(!state.has_conflicts());
    assert!(!state.has_submodules());
    assert!(!state.has_unmaterialized());
    assert!(!state.has_pending());
    assert!(!state.may_have_portability_warnings(repo.root()));

    // Downgrade .ord/wc-state to legacy summary_flags (without FLAG_EXTENDED_SUMMARY).
    let mut legacy = state.clone();
    let base = legacy.base_tree.clone();
    legacy.set_base_tree(base, 0);
    legacy.save(&repo).unwrap();
    drop(repo);

    // --no-snapshot falls back cleanly without mutating .ord/wc-state.
    let ro_out = ord.run_in_process(["status", "--no-snapshot"]);
    assert_eq!(ro_out.status.code(), Some(0), "{}", text(&ro_out.stderr));
    assert_eq!(text(&ro_out.stdout), clean_text);
    let repo = open_repo(&ord, LockMode::Read);
    assert!(!WcState::load(&repo).unwrap().has_extended_summary());
    drop(repo);

    // Normal `ord status` refreshes FLAG_EXTENDED_SUMMARY on disk.
    let refresh_out = ord.run_in_process(["status"]);
    assert_eq!(
        refresh_out.status.code(),
        Some(0),
        "{}",
        text(&refresh_out.stderr)
    );
    assert_eq!(text(&refresh_out.stdout), clean_text);
    let repo = open_repo(&ord, LockMode::Read);
    assert!(WcState::load(&repo).unwrap().has_extended_summary());
}

#[test]
fn status_recovers_incomplete_uncheckpointed_trailing_snapshot() {
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, Tree, View};
    use pqvcs_kernel::store::ObjectStore;

    for zero_length in [false, true] {
        let ord = OrdHarness::shared(&format!("status-crash-recover-zero-{zero_length}"));
        init(&ord);
        fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
        let out = ord.run_in_process(["status"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

        let cache_path = ord.work().join(".ord").join("opindex.cache");
        let prev_cache = fs::read(&cache_path).unwrap();

        fs::write(ord.work().join("dirty.txt"), b"edited-before-crash\n").unwrap();
        let out = ord.run_in_process(["status"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

        let repo = open_repo(&ord, LockMode::Read);
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        let blob_id = tree
            .entries()
            .iter()
            .find(|e| e.name == b"dirty.txt")
            .unwrap()
            .target
            .clone();
        let blob_path = repo.store().object_path(&blob_id);
        drop(idx);
        drop(repo);

        if zero_length {
            fs::write(&blob_path, b"").unwrap();
        } else {
            fs::remove_file(&blob_path).unwrap();
        }
        fs::write(&cache_path, &prev_cache).unwrap();

        let recovered = ord.run_in_process(["status"]);
        assert_eq!(
            recovered.status.code(),
            Some(0),
            "zero_length={zero_length} stderr={}",
            text(&recovered.stderr)
        );
        let stdout = text(&recovered.stdout);
        assert!(stdout.contains("dirty.txt"), "stdout={stdout}");
        let sidecar_exists = fs::read_dir(ord.work().join(".ord"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("oplog.discarded-")
            });
        assert!(sidecar_exists, "expected oplog.discarded-* sidecar");

        let verify = ord.run_in_process(["verify"]);
        assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
    }
}
