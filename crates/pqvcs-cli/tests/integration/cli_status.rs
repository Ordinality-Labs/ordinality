//! CLI integration tests for `ord status` (Requirements 8.1, 8.11, 10.7,
//! 10.8, 11.4).

use std::fs;
use std::io;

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

use crate::common::Sor;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn init(sor: &Sor) {
    let out = sor.run(["init", "--no-git"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

fn open_repo(sor: &Sor, mode: LockMode) -> Repo {
    Repo::open(&sor.work(), mode).unwrap()
}

fn device(sor: &Sor, repo: &Repo) -> Signer {
    let store = KeyStore::file(sor.key_dir());
    let mut sink = io::sink();
    device_signer(repo, &store, &mut sink).unwrap()
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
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

fn save_fixture(sor: &Sor) {
    let repo = open_repo(sor, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(sor, &repo);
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

fn rescue_fixture(sor: &Sor) {
    let repo = open_repo(sor, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(sor, &repo);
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

fn inject_checkout_states(sor: &Sor) {
    let repo = open_repo(sor, LockMode::Write);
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
        },
    );
    state.save(&repo).unwrap();

    let locked = sor.work().join("locked.txt");
    fs::write(&locked, b"old disk").unwrap();
    let mut permissions = fs::metadata(&locked).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&locked, permissions).unwrap();
}

#[test]
fn status_snapshots_and_shows_each_kind_of_change_against_the_parent() {
    let sor = Sor::new("status-changes");
    fs::write(sor.work().join("base.txt"), b"before\n").unwrap();
    fs::write(sor.work().join("delete.txt"), b"delete\n").unwrap();
    fs::write(sor.work().join("kind.txt"), b"kind\n").unwrap();
    fs::create_dir(sor.work().join("dir")).unwrap();
    fs::write(sor.work().join("dir/base.txt"), b"nested before\n").unwrap();
    init(&sor);
    save_fixture(&sor);

    fs::write(sor.work().join("base.txt"), b"after\n").unwrap();
    fs::write(sor.work().join("dir/base.txt"), b"nested after\n").unwrap();
    fs::remove_file(sor.work().join("delete.txt")).unwrap();
    fs::write(sor.work().join("new.txt"), b"new\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(sor.work().join("kind.txt"))
            .unwrap()
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(sor.work().join("kind.txt"), permissions).unwrap();
    }

    let out = sor.run(["status"]);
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
    let sor = Sor::new("status-crlf");
    fs::write(sor.work().join("crlf.txt"), b"a\nb\n").unwrap();
    init(&sor);
    save_fixture(&sor);
    fs::write(sor.work().join("crlf.txt"), b"a\r\nb\r\n").unwrap();

    let out = sor.run(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("  modified crlf.txt (line endings only)"),
        "{stdout}"
    );

    let repo = open_repo(&sor, LockMode::Read);
    let (idx, _) = OpIndex::open(&repo).unwrap();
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
    let sor = Sor::new("status-sections");
    init(&sor);
    rescue_fixture(&sor);
    inject_checkout_states(&sor);
    let config_path = sor.work().join(".sor/config");
    let config = fs::read_to_string(&config_path)
        .unwrap()
        .replace("max_new_file_size = 1048576", "max_new_file_size = 16");
    fs::write(&config_path, config).unwrap();
    fs::write(sor.work().join("big.bin"), [7u8; 17]).unwrap();

    let out = sor.run(["status"]);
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
}

#[test]
fn status_without_changes_reports_none() {
    let sor = Sor::new("status-clean");
    init(&sor);
    save_fixture(&sor);
    let out = sor.run(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("changes: none"),
        "{}",
        text(&out.stdout)
    );
}

#[test]
fn status_refuses_when_key_store_is_inside_working_copy_without_snapshotting_key() {
    let sor = Sor::new("status-keystore-inside-wc");
    init(&sor);
    let inside = sor.work().join(".keys");
    fs::create_dir_all(&inside).unwrap();
    fs::write(
        inside.join("device-key-default"),
        b"pqvcs-secret-key-v1:00\n",
    )
    .unwrap();

    let out = sor
        .command_in(&sor.work(), ["status"])
        .env("PQVCS_KEY_DIR", &inside)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("PQVCS_KEY_DIR"), "{stderr}");
    assert!(stderr.contains("inside working copy"), "{stderr}");

    // Confirm the key file was never snapshotted into the operation log.
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    assert!(
        tree.entries().iter().all(|e| e.name != b".keys"),
        "key directory must never be recorded in the working copy tree"
    );
}

#[test]
fn status_detects_same_size_edit_within_fast_path_margin_after_sleep() {
    use std::time::{Duration, UNIX_EPOCH};

    let sor = Sor::new("status-racily-clean");
    init(&sor);
    let file = sor.work().join("a.txt");
    fs::write(&file, b"aaaa").unwrap();
    let save = sor.run(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", text(&save.stderr));

    // Read the mtime recorded in wc-state right after save (within FAST_PATH_MARGIN_NS).
    let repo = open_repo(&sor, LockMode::Read);
    let recorded = WcState::load(&repo).unwrap();
    let rec = recorded.records.get(&b"a.txt"[..]).unwrap();
    let recorded_mtime = UNIX_EPOCH + Duration::from_nanos(rec.mtime_ns);
    drop(repo);

    // Make a same-size edit with the exact same mtime (simulating a same-tick
    // edit within FAST_PATH_MARGIN_NS of the save), then sleep > 2 seconds.
    fs::write(&file, b"bbbb").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(recorded_mtime)
        .unwrap();
    std::thread::sleep(Duration::from_millis(2_100));

    let out = sor.run(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("modified  a.txt") || stdout.contains("modified a.txt"),
        "expected same-size racily-clean edit to be detected, got:\n{stdout}"
    );
}

#[test]
fn steady_state_clean_status_does_not_rewrite_wc_state() {
    use std::time::Duration;

    let sor = Sor::new("status-steady-no-rewrite");
    init(&sor);
    fs::write(sor.work().join("tracked.txt"), b"hello").unwrap();
    let save = sor.run(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", text(&save.stderr));

    // Wait past FAST_PATH_MARGIN_NS so the first status graduates wc-state.
    std::thread::sleep(Duration::from_millis(2_100));
    let first = sor.run(["status"]);
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));

    let wc_state_path = sor.work().join(".sor/wc-state");
    let meta_before = fs::metadata(&wc_state_path).unwrap();
    let mtime_before = meta_before.modified().unwrap();
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        meta_before.ino()
    };

    let second = sor.run(["status"]);
    assert_eq!(second.status.code(), Some(0), "{}", text(&second.stderr));
    assert_eq!(second.stdout, first.stdout);
    assert_eq!(second.stderr, first.stderr);

    let meta_after = fs::metadata(&wc_state_path).unwrap();
    assert_eq!(meta_after.modified().unwrap(), mtime_before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(meta_after.ino(), ino_before);
    }
}

#[test]
fn status_omits_empty_directory_markers_from_portability_and_conflicts() {
    let sor = Sor::new("status-empty-dir-marker");
    init(&sor);
    fs::write(sor.work().join("ok.txt"), b"ok").unwrap();
    let save = sor.run(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", text(&save.stderr));

    // Inject an empty-directory marker with a Windows-reserved name ("CON")
    // into both the working copy and its parent revision so change.tree ==
    // parent_change.tree and render_status reuses prepared.current_entries.
    let repo = open_repo(&sor, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(&sor, &repo);
    let (view, change) = current(&repo, &idx);
    let old_tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    let empty_tree_id = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let mut entries = old_tree.entries().to_vec();
    entries.push(TreeEntry {
        name: b"CON".to_vec(),
        kind: EntryKind::Directory,
        target: empty_tree_id,
    });
    let new_tree = Tree::new(entries).unwrap();
    let new_tree_id = repo.store().put(&new_tree.encode().unwrap()).unwrap();

    let parent_change = Change {
        id: ChangeId::random().unwrap(),
        parents: change.parents.clone(),
        predecessors: Vec::new(),
        tree: new_tree_id.clone(),
        description: b"with empty dir marker".to_vec(),
        time: SystemClock.now(),
    };
    let parent_id = repo.store().put(&parent_change.encode().unwrap()).unwrap();
    let wc_change = Change {
        id: change.id,
        parents: vec![parent_id.clone()],
        predecessors: vec![view.working_copy.clone()],
        tree: new_tree_id.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let wc_id = repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let next_view = View::new(wc_id.clone(), vec![(b"main".to_vec(), parent_id.clone())]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SAVE,
        &next_view,
        &[parent_id, wc_id],
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    let out = sor.run(["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("changes: none"), "{stdout}");
    assert!(
        !stdout.contains("portability warnings:"),
        "empty-directory marker leaked into portability warnings:\n{stdout}"
    );
    assert!(
        !stdout.contains("CON"),
        "empty-directory marker leaked into status output:\n{stdout}"
    );
    assert!(
        !stdout.contains("conflicts:"),
        "empty-directory marker leaked into conflicts:\n{stdout}"
    );

    // The empty-directory marker must still be preserved in the tree itself.
    let repo = open_repo(&sor, LockMode::Read);
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let (_, after_change) = current(&repo, &idx);
    assert_eq!(after_change.tree, new_tree_id);
}
