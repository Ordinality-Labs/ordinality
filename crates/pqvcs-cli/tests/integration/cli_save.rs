//! CLI integration tests for `ord save` (Requirements 11.1 to 11.3, 8.11).

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{
    init_repo_with_snapshot as init_repo, inspect, ok_output as ok, set_case_insensitive,
    write_work as write, OrdHarness,
};

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn get<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    get(repo, idx.current_view().unwrap())
}

fn current_change(repo: &Repo, idx: &OpIndex) -> Change {
    get(repo, &current_view(repo, idx).working_copy)
}

fn op_types(ord: &OrdHarness) -> Vec<u64> {
    inspect(ord, |_, idx| {
        idx.ops().iter().map(|op| op.op_type).collect()
    })
}

fn save_op_created(ord: &OrdHarness) -> Vec<ObjectId> {
    inspect(ord, |_, idx| {
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created
            .clone()
    })
}

fn tree_entry(
    repo: &Repo,
    root: &ObjectId,
    path: &str,
) -> Option<pqvcs_kernel::history::TreeEntry> {
    let mut tree = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let decoded: Tree = get(repo, &tree);
        let entry = decoded.get(part.as_bytes())?.clone();
        if let Some(next) = parts.next() {
            if entry.kind != EntryKind::Directory {
                return None;
            }
            tree = entry.target;
            part = next;
        } else {
            return Some(entry);
        }
    }
}

fn saved_description_and_child(ord: &OrdHarness) -> (Change, Change, View) {
    inspect(ord, |repo, idx| {
        let created = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created
            .clone();
        let described: Change = get(repo, &created[0]);
        let child: Change = get(repo, &created[1]);
        let view = current_view(repo, idx);
        (described, child, view)
    })
}

fn open_write(ord: &OrdHarness) -> (Repo, OpIndex, pqvcs_cli::keys::Signer) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    (repo, idx, signer)
}

fn put_main_elsewhere(ord: &OrdHarness, main: ObjectId) {
    let (repo, mut idx, signer) = open_write(ord);
    let view = current_view(&repo, &idx);
    let current: Change = get(&repo, &view.working_copy);
    let revision = repo
        .store()
        .put(
            &Change {
                id: current.id,
                parents: current.parents.clone(),
                predecessors: vec![view.working_copy.clone()],
                tree: current.tree.clone(),
                description: current.description.clone(),
                time: SystemClock.now(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let next = View::new(revision.clone(), vec![(b"main".to_vec(), main)]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
}

fn set_size_limit_zero(ord: &OrdHarness) {
    let path = ord.work().join(".sor/config");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        text.replace("max_new_file_size = 1048576", "max_new_file_size = 0"),
    )
    .unwrap();
}

fn config_path_exists(ord: &OrdHarness, path: &str) -> bool {
    inspect(ord, |repo, idx| {
        let change = current_change(repo, idx);
        tree_entry(repo, &change.tree, path).is_some()
    })
}

#[test]
fn save_records_two_revisions_description_main_and_escaped_output() {
    let ord = OrdHarness::new("save-two-revisions");
    init_repo(&ord);
    write(&ord, "a.txt", b"one");
    let out = ok(ord.run(["save", "-m", "first\nmessage"]));
    let text = stdout(&out);
    assert!(text.starts_with("saved "), "{text}");
    assert!(text.ends_with(": first\\x0amessage\n"), "{text}");
    let id = text
        .strip_prefix("saved ")
        .unwrap()
        .split(':')
        .next()
        .unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| (b'k'..=b'z').contains(&b)));

    let types = op_types(&ord);
    assert_eq!(types, [op_type::INIT, op_type::SNAPSHOT, op_type::SAVE]);
    let (described, child, view) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"first\nmessage");
    assert_eq!(described.predecessors.len(), 1);
    assert_eq!(child.parents, save_op_created(&ord)[..1]);
    assert!(child.predecessors.is_empty());
    assert!(child.description.is_empty());
    assert_eq!(child.tree, described.tree);
    assert_eq!(view.working_copy, save_op_created(&ord)[1]);
    assert_eq!(view.branch(b"main"), Some(&save_op_created(&ord)[0]));
}

#[test]
fn save_moves_main_when_it_points_at_the_parent() {
    let ord = OrdHarness::new("save-main-follows");
    init_repo(&ord);
    write(&ord, "a", b"one");
    ok(ord.run(["save", "-m", "one"]));
    let first = save_op_created(&ord)[0].clone();
    write(&ord, "a", b"two");
    ok(ord.run(["save", "-m", "two"]));
    let second = save_op_created(&ord)[0].clone();
    assert_ne!(first, second);
    inspect(&ord, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&second));
    });
}

#[test]
fn save_leaves_main_when_it_points_elsewhere() {
    let ord = OrdHarness::new("save-main-stays");
    init_repo(&ord);
    write(&ord, "a", b"one");
    ok(ord.run(["save", "-m", "one"]));
    let first = save_op_created(&ord)[0].clone();
    write(&ord, "a", b"two");
    ok(ord.run(["save", "-m", "two"]));
    put_main_elsewhere(&ord, first.clone());
    write(&ord, "a", b"three");
    ok(ord.run(["save", "-m", "three"]));
    inspect(&ord, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&first));
    });
}

#[test]
fn nothing_to_save_and_allow_empty() {
    let ord = OrdHarness::new("save-empty");
    init_repo(&ord);
    let out = ord.run(["save", "-m", "nothing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing to save"));
    assert_eq!(op_types(&ord), [op_type::INIT]);

    ok(ord.run(["save", "--allow-empty", "-m", "empty"]));
    assert_eq!(op_types(&ord), [op_type::INIT, op_type::SAVE]);
    let (described, child, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"empty");
    assert!(described.parents.is_empty());
    assert_eq!(child.tree, described.tree);

    let before = op_types(&ord).len();
    let out = ord.run(["save", "-m", "again"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(op_types(&ord).len(), before);
}

#[test]
fn include_adds_a_large_file_and_tracked_growth_needs_no_include() {
    let ord = OrdHarness::new("save-include-large");
    init_repo(&ord);
    let big = vec![7u8; 2 * 1024 * 1024];
    write(&ord, "big.bin", &big);
    let out = ord.run(["save", "-m", "skipped"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&ord, "big.bin"));

    ok(ord.run(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&ord, "big.bin"));

    let bigger = vec![8u8; 2 * 1024 * 1024 + 1];
    write(&ord, "big.bin", &bigger);
    ok(ord.run(["save", "-m", "bigger"]));
    assert!(config_path_exists(&ord, "big.bin"));
}

#[test]
fn zero_size_limit_adds_a_large_file_without_include() {
    let ord = OrdHarness::new("save-limit-zero");
    init_repo(&ord);
    set_size_limit_zero(&ord);
    write(&ord, "big.bin", &vec![9u8; 2 * 1024 * 1024]);
    ok(ord.run(["save", "-m", "big"]));
    assert!(config_path_exists(&ord, "big.bin"));
}

#[test]
fn include_is_relative_to_the_command_directory() {
    let ord = OrdHarness::new("save-include-subdir");
    init_repo(&ord);
    write(&ord, "dir/big.bin", &vec![5u8; 2 * 1024 * 1024]);
    let cwd = ord.work().join("dir");
    ok(ord
        .command_in(&cwd, ["save", "--include", "big.bin", "-m", "big"])
        .output()
        .unwrap());
    assert!(config_path_exists(&ord, "dir/big.bin"));
}

#[test]
fn include_case_alias_follows_repo_case_sensitivity() {
    let ord = OrdHarness::new("save-include-case-alias");
    init_repo(&ord);
    let big = vec![6u8; 2 * 1024 * 1024];
    write(&ord, "Big.bin", &big);
    write(&ord, "Sub/Nested.bin", &big);

    set_case_insensitive(&ord, false);
    let out = ord.run([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "miss",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&ord, "Big.bin"));
    assert!(!config_path_exists(&ord, "Sub/Nested.bin"));

    set_case_insensitive(&ord, true);
    ok(ord.run([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "hit",
    ]));
    assert!(config_path_exists(&ord, "Big.bin"));
    assert!(config_path_exists(&ord, "Sub/Nested.bin"));
}

#[cfg(windows)]
#[test]
fn include_case_alias_works_on_ntfs_by_default() {
    let ord = OrdHarness::new("save-include-ntfs-case-alias");
    init_repo(&ord);
    let big = vec![4u8; 2 * 1024 * 1024];
    write(&ord, "Big.bin", &big);
    write(&ord, "tracked.txt", b"edit");

    ok(ord.run(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&ord, "Big.bin"));
    assert!(config_path_exists(&ord, "tracked.txt"));

    write(&ord, "Sub/Other.bin", &big);
    let abs_other = ord
        .work()
        .join("sub")
        .join("other.bin")
        .to_string_lossy()
        .to_lowercase();
    ok(ord.run(["save", "--include", &abs_other, "-m", "abs-big"]));
    assert!(config_path_exists(&ord, "Sub/Other.bin"));
}

#[test]
fn save_recovers_torn_tail_with_stderr_warning_and_sidecar() {
    let ord = OrdHarness::new("save-torn-tail-warning");
    init_repo(&ord);
    write(&ord, "note.txt", b"hello\n");

    let repo_dir = ord.work().join(".sor");
    let oplog_path = repo_dir.join("oplog");
    let mut torn = fs::read(&oplog_path).unwrap();
    let tail: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&tail);
    fs::write(&oplog_path, &torn).unwrap();

    let out = ok(ord.run(["save", "-m", "recover tail"]));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("saved "), "unexpected stdout: {stdout}");
    assert!(
        !stdout.contains("warning:"),
        "tail warning must go to stderr, not stdout: {stdout}"
    );
    assert!(
        stderr.contains(
            "ord: warning: discarded 40 bytes of an unacknowledged operation log tail into a sidecar file"
        ),
        "expected torn-tail recovery warning on stderr, got: {stderr}"
    );

    let has_sidecar = fs::read_dir(&repo_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("oplog.") && name != "oplog"
        });
    assert!(has_sidecar, "expected sidecar file in .sor/");

    ok(ord.run(["verify"]));
}
