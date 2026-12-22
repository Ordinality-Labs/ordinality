//! CLI integration tests for `ord save` (Requirements 11.1 to 11.3, 8.11).

use std::fs;
use std::process::Output;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{inspect, Sor};

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(sor.key_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_store = KeyStore::file(sor.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    drop(idx);
    drop(repo);
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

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

fn op_types(sor: &Sor) -> Vec<u64> {
    inspect(sor, |_, idx| {
        idx.ops().iter().map(|op| op.op_type).collect()
    })
}

fn save_op_created(sor: &Sor) -> Vec<ObjectId> {
    inspect(sor, |_, idx| {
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

fn saved_description_and_child(sor: &Sor) -> (Change, Change, View) {
    inspect(sor, |repo, idx| {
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

fn open_write(sor: &Sor) -> (Repo, OpIndex, pqvcs_cli::keys::Signer) {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(sor.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    (repo, idx, signer)
}

fn put_main_elsewhere(sor: &Sor, main: ObjectId) {
    let (repo, mut idx, signer) = open_write(sor);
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

fn set_size_limit_zero(sor: &Sor) {
    let path = sor.work().join(".sor/config");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        text.replace("max_new_file_size = 1048576", "max_new_file_size = 0"),
    )
    .unwrap();
}

fn config_path_exists(sor: &Sor, path: &str) -> bool {
    inspect(sor, |repo, idx| {
        let change = current_change(repo, idx);
        tree_entry(repo, &change.tree, path).is_some()
    })
}

#[test]
fn save_records_two_revisions_description_main_and_escaped_output() {
    let sor = Sor::new("save-two-revisions");
    init_repo(&sor);
    write(&sor, "a.txt", b"one");
    let out = ok(sor.run(["save", "-m", "first\nmessage"]));
    let text = stdout(&out);
    assert!(text.starts_with("saved "), "{text}");
    assert!(
        text.contains(" (1 added, 0 modified, 0 deleted): first\\x0amessage\n"),
        "{text}"
    );
    let id = text
        .strip_prefix("saved ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(id.len(), 8);
    assert!(id.bytes().all(|b| (b'k'..=b'z').contains(&b)));

    let types = op_types(&sor);
    assert_eq!(types, [op_type::INIT, op_type::SNAPSHOT, op_type::SAVE]);
    let (described, child, view) = saved_description_and_child(&sor);
    assert_eq!(described.description, b"first\nmessage");
    assert_eq!(described.predecessors.len(), 1);
    assert_eq!(child.parents, save_op_created(&sor)[..1]);
    assert!(child.predecessors.is_empty());
    assert!(child.description.is_empty());
    assert_eq!(child.tree, described.tree);
    assert_eq!(view.working_copy, save_op_created(&sor)[1]);
    assert_eq!(view.branch(b"main"), Some(&save_op_created(&sor)[0]));
}

#[test]
fn save_moves_main_when_it_points_at_the_parent() {
    let sor = Sor::new("save-main-follows");
    init_repo(&sor);
    write(&sor, "a", b"one");
    ok(sor.run(["save", "-m", "one"]));
    let first = save_op_created(&sor)[0].clone();
    write(&sor, "a", b"two");
    ok(sor.run(["save", "-m", "two"]));
    let second = save_op_created(&sor)[0].clone();
    assert_ne!(first, second);
    inspect(&sor, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&second));
    });
}

#[test]
fn save_leaves_main_when_it_points_elsewhere() {
    let sor = Sor::new("save-main-stays");
    init_repo(&sor);
    write(&sor, "a", b"one");
    ok(sor.run(["save", "-m", "one"]));
    let first = save_op_created(&sor)[0].clone();
    write(&sor, "a", b"two");
    ok(sor.run(["save", "-m", "two"]));
    put_main_elsewhere(&sor, first.clone());
    write(&sor, "a", b"three");
    ok(sor.run(["save", "-m", "three"]));
    inspect(&sor, |repo, idx| {
        assert_eq!(current_view(repo, idx).branch(b"main"), Some(&first));
    });
}

#[test]
fn nothing_to_save_and_allow_empty() {
    let sor = Sor::new("save-empty");
    init_repo(&sor);
    let out = sor.run(["save", "-m", "nothing"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing to save"));
    assert_eq!(op_types(&sor), [op_type::INIT]);

    ok(sor.run(["save", "--allow-empty", "-m", "empty"]));
    assert_eq!(op_types(&sor), [op_type::INIT, op_type::SAVE]);
    let (described, child, _) = saved_description_and_child(&sor);
    assert_eq!(described.description, b"empty");
    assert!(described.parents.is_empty());
    assert_eq!(child.tree, described.tree);

    let before = op_types(&sor).len();
    let out = sor.run(["save", "-m", "again"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(op_types(&sor).len(), before);
}

#[test]
fn include_adds_a_large_file_and_tracked_growth_needs_no_include() {
    let sor = Sor::new("save-include-large");
    init_repo(&sor);
    let big = vec![7u8; 2 * 1024 * 1024];
    write(&sor, "big.bin", &big);
    let out = sor.run(["save", "-m", "skipped"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&sor, "big.bin"));

    ok(sor.run(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&sor, "big.bin"));

    let bigger = vec![8u8; 2 * 1024 * 1024 + 1];
    write(&sor, "big.bin", &bigger);
    ok(sor.run(["save", "-m", "bigger"]));
    assert!(config_path_exists(&sor, "big.bin"));
}

#[test]
fn zero_size_limit_adds_a_large_file_without_include() {
    let sor = Sor::new("save-limit-zero");
    init_repo(&sor);
    set_size_limit_zero(&sor);
    write(&sor, "big.bin", &vec![9u8; 2 * 1024 * 1024]);
    ok(sor.run(["save", "-m", "big"]));
    assert!(config_path_exists(&sor, "big.bin"));
}

#[test]
fn include_is_relative_to_the_command_directory() {
    let sor = Sor::new("save-include-subdir");
    init_repo(&sor);
    write(&sor, "dir/big.bin", &vec![5u8; 2 * 1024 * 1024]);
    let cwd = sor.work().join("dir");
    ok(sor
        .command_in(&cwd, ["save", "--include", "big.bin", "-m", "big"])
        .output()
        .unwrap());
    assert!(config_path_exists(&sor, "dir/big.bin"));
}

fn set_case_insensitive(sor: &Sor, ci: bool) {
    let path = sor.work().join(".sor/config");
    let text = fs::read_to_string(&path).unwrap();
    let updated = if ci {
        text.replace("case_insensitive = false", "case_insensitive = true")
    } else {
        text.replace("case_insensitive = true", "case_insensitive = false")
    };
    fs::write(path, updated).unwrap();
}

#[test]
fn include_case_alias_follows_repo_case_sensitivity() {
    let sor = Sor::new("save-include-case-alias");
    init_repo(&sor);
    let big = vec![6u8; 2 * 1024 * 1024];
    write(&sor, "Big.bin", &big);
    write(&sor, "Sub/Nested.bin", &big);

    set_case_insensitive(&sor, false);
    let out = sor.run([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "miss",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!config_path_exists(&sor, "Big.bin"));
    assert!(!config_path_exists(&sor, "Sub/Nested.bin"));

    set_case_insensitive(&sor, true);
    ok(sor.run([
        "save",
        "--include",
        "big.bin",
        "--include",
        "sub",
        "-m",
        "hit",
    ]));
    assert!(config_path_exists(&sor, "Big.bin"));
    assert!(config_path_exists(&sor, "Sub/Nested.bin"));
}

#[cfg(windows)]
#[test]
fn include_case_alias_works_on_ntfs_by_default() {
    let sor = Sor::new("save-include-ntfs-case-alias");
    init_repo(&sor);
    let big = vec![4u8; 2 * 1024 * 1024];
    write(&sor, "Big.bin", &big);
    write(&sor, "tracked.txt", b"edit");

    ok(sor.run(["save", "--include", "big.bin", "-m", "big"]));
    assert!(config_path_exists(&sor, "Big.bin"));
    assert!(config_path_exists(&sor, "tracked.txt"));

    write(&sor, "Sub/Other.bin", &big);
    let abs_other = sor
        .work()
        .join("sub")
        .join("other.bin")
        .to_string_lossy()
        .to_lowercase();
    ok(sor.run(["save", "--include", &abs_other, "-m", "abs-big"]));
    assert!(config_path_exists(&sor, "Sub/Other.bin"));
}

#[test]
fn save_prints_added_modified_and_deleted_counts() {
    let sor = Sor::new("save-counts");
    init_repo(&sor);
    write(&sor, "keep.txt", b"v1");
    write(&sor, "remove.txt", b"gone");
    let first = stdout(&ok(sor.run(["save", "-m", "initial"])));
    assert!(
        first.contains("(2 added, 0 modified, 0 deleted): initial\n"),
        "{first}"
    );

    write(&sor, "keep.txt", b"v2");
    write(&sor, "new.txt", b"added");
    fs::remove_file(sor.work().join("remove.txt")).unwrap();
    let second = stdout(&ok(sor.run(["save", "-m", "mixed"])));
    assert!(
        second.contains("(1 added, 1 modified, 1 deleted): mixed\n"),
        "{second}"
    );
}

#[test]
fn save_non_tty_without_message_records_empty_description_without_editor() {
    let sor = Sor::new("save-non-tty-empty");
    init_repo(&sor);
    write(&sor, "a.txt", b"hello");

    let out = sor
        .command(["save"])
        .env("VISUAL", "nonexistent-editor-binary")
        .env("EDITOR", "nonexistent-editor-binary")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_text = stdout(&out);
    assert!(
        out_text.contains("(1 added, 0 modified, 0 deleted)\n"),
        "{out_text}"
    );
    let (described, _, _) = saved_description_and_child(&sor);
    assert!(described.description.is_empty());
}

#[test]
fn save_tty_checks_nothing_to_save_and_errors_when_no_editor_configured() {
    let sor = Sor::new("save-tty-no-editor");
    init_repo(&sor);
    let ctx = RunContext::resolve_from(&sor.work(), &[], None).unwrap();
    let key_store = KeyStore::file(sor.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
    };

    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.remove("EDITOR");

    // NothingToSave must trigger before checking for an editor.
    let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
    assert!(
        matches!(err, pqvcs_cli::CliError::NothingToSave),
        "expected NothingToSave, got {err:?}"
    );

    // With a change present and no $VISUAL/$EDITOR, return an actionable error.
    write(&sor, "a.txt", b"hello");
    let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("$EDITOR"), "{msg}");
    assert!(msg.contains("-m"), "{msg}");
}

#[cfg(unix)]
#[test]
fn save_tty_launches_editor_releases_lock_and_picks_up_concurrent_edits() {
    use std::os::unix::fs::PermissionsExt;

    let sor = Sor::new("save-tty-editor");
    init_repo(&sor);
    write(&sor, "a.txt", b"first");

    let helper_dir = crate::common::TestDir::new("save-editor-script");
    let template_dump = helper_dir.path().join("template.txt");
    let tmp_dir_record = helper_dir.path().join("tmpdir.txt");
    let script = helper_dir.path().join("fake-editor.sh");
    let ord_bin = env!("CARGO_BIN_EXE_ord");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\n\
             cp \"$1\" '{}'\n\
             dirname \"$1\" > '{}'\n\
             PQVCS_KEY_DIR='{}' '{}' -C '{}' status >/dev/null\n\
             printf 'second' > '{}'\n\
             printf 'Edited via VISUAL\\n\\n# stripped comment\\n' > \"$1\"\n",
            template_dump.display(),
            tmp_dir_record.display(),
            sor.key_dir().display(),
            ord_bin,
            sor.work().display(),
            sor.work().join("b.txt").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = EnvGuard::new();
    env.set("VISUAL", script.as_os_str());
    env.set("EDITOR", "nonexistent-editor-binary");

    let ctx = RunContext::resolve_from(&sor.work(), &[], None).unwrap();
    let key_store = KeyStore::file(sor.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
    };
    save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();

    // Template pre-filled changed paths as '#' comments.
    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(template.contains("#   A a.txt\n"), "{template}");

    // Temporary editor directory was cleaned up on drop.
    let recorded_dir = fs::read_to_string(&tmp_dir_record).unwrap();
    assert!(
        !std::path::Path::new(recorded_dir.trim()).exists(),
        "editor temp dir still exists: {recorded_dir}"
    );

    // Description was stripped of '#' lines and concurrent edit b.txt was saved.
    let (described, _, _) = saved_description_and_child(&sor);
    assert_eq!(described.description, b"Edited via VISUAL");
    assert!(config_path_exists(&sor, "a.txt"));
    assert!(config_path_exists(&sor, "b.txt"));
}
