//! Unix symlink conflict integration tests for `ord resolve`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::os::unix::fs::symlink;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::{init_repo, inspect, text, with_write_repo, write_work, OrdHarness};

fn current_tree(repo: &Repo, idx: &OpIndex) -> Tree {
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

fn root_entry_kind(ord: &OrdHarness, name: &[u8]) -> Option<EntryKind> {
    inspect(ord, |repo, idx| {
        current_tree(repo, idx).get(name).map(|e| e.kind)
    })
}

#[test]
fn merge_symlink_vs_file_conflict_unmaterialized_and_resolves_cleanly() {
    let ord = OrdHarness::shared("resolve-merge-symlink-vs-file");
    init_repo(&ord);
    write_work(&ord, "entry", b"base\n");
    let save_base = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(
        save_base.status.code(),
        Some(0),
        "{}",
        text(&save_base.stderr)
    );

    // Record `base_id`, then save a symlink on `main` and a divergent regular
    // file commit on `side`.
    let base_id = with_write_repo(&ord, |repo, idx, _| {
        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
        view.branch(b"main").unwrap().clone()
    });

    // On main, replace `entry` with a symlink.
    fs::remove_file(ord.work().join("entry")).unwrap();
    symlink("target-main", ord.work().join("entry")).unwrap();
    let save_main = ord.run_in_process(["save", "-m", "main symlink"]);
    assert_eq!(
        save_main.status.code(),
        Some(0),
        "{}",
        text(&save_main.stderr)
    );

    // Create a divergent commit on branch `side` that modifies `entry` as a regular file.
    with_write_repo(&ord, |repo, idx, device| {
        let store = repo.store();
        let alg = repo.config().hash;
        let side_blob = store_file(
            store,
            alg,
            b"side regular file\n",
            &ChunkerParams::default(),
        )
        .unwrap();
        let side_tree = Tree::new(vec![TreeEntry {
            name: b"entry".to_vec(),
            kind: EntryKind::File,
            target: side_blob,
        }])
        .unwrap();
        let side_tree_id = store.put(&side_tree.encode().unwrap()).unwrap();
        let side_change = Change {
            id: ChangeId([0x5a; 16]),
            parents: vec![base_id],
            tree: side_tree_id,
            description: b"side file".to_vec(),
            time: 2,
            predecessors: Vec::new(),
        };
        let side_id = store.put(&side_change.encode().unwrap()).unwrap();

        let view_id = idx.current_view().unwrap().clone();
        let view = View::decode(&store.get(&view_id).unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"side".to_vec(), side_id.clone()));
        let new_view = View::new(view.working_copy.clone(), branches).unwrap();
        record(
            repo,
            idx,
            device,
            op_type::RESTORE,
            &new_view,
            &[side_id],
            None,
        )
        .unwrap();
    });

    // Merge `side` into `main` -> symlink-vs-file conflict.
    let merge = ord.run_in_process(["merge", "side", "-m", "merge side"]);
    assert_eq!(merge.status.code(), Some(0), "{}", text(&merge.stderr));

    // Must not write a regular file with diff3 markers on disk.
    assert!(
        fs::symlink_metadata(ord.work().join("entry")).is_err(),
        "symlink-vs-file conflict must not materialize a regular file on disk"
    );

    let status = ord.run_in_process(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(status_out.contains("entry"), "{status_out}");
    assert!(status_out.contains("symlink"), "{status_out}");

    // Validate live `ord resolve --list --json` and `--show --json` payloads
    // for a real symlink conflict against `resolve-v1.schema.json`.
    let list_json_out = ord.run_in_process(["resolve", "--list", "--json"]);
    assert_eq!(
        list_json_out.status.code(),
        Some(0),
        "{}",
        text(&list_json_out.stderr)
    );
    let list_json = text(&list_json_out.stdout);
    assert!(list_json.contains("\"kind\":\"symlink\""), "{list_json}");
    assert!(list_json.contains("\"hunk_count\":null"), "{list_json}");
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &list_json);

    let show_json_out = ord.run_in_process(["resolve", "--show", "entry", "--json"]);
    assert_eq!(
        show_json_out.status.code(),
        Some(0),
        "{}",
        text(&show_json_out.stderr)
    );
    let show_json = text(&show_json_out.stdout);
    assert!(show_json.contains("\"kind\":\"symlink\""), "{show_json}");
    assert!(show_json.contains("\"hunk_count\":null"), "{show_json}");
    assert!(show_json.contains("\"preview\":"), "{show_json}");
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &show_json);

    // Resolving with `--ours` restores the symlink entry and a real symlink on Unix.
    let ours = ord.run_in_process(["resolve", "--take", "ours", "entry"]);
    assert_eq!(ours.status.code(), Some(0), "{}", text(&ours.stderr));
    assert_eq!(root_entry_kind(&ord, b"entry"), Some(EntryKind::Symlink));
    assert_eq!(
        fs::read_link(ord.work().join("entry"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target-main"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

fn setup_nested_text_conflict(ord: &OrdHarness, rel_path: &str, executable: bool) {
    use std::os::unix::fs::PermissionsExt;

    init_repo(ord);
    let base = b"top\nbase1\nmid1\nmid2\nmid3\nbase2\nbottom\n";
    let ours = b"top\nours1\nmid1\nmid2\nmid3\nours2\nbottom\n";
    let theirs = b"top\ntheirs1\nmid1\nmid2\nmid3\ntheirs2\nbottom\n";

    write_work(ord, rel_path, base);
    if executable {
        fs::set_permissions(ord.work().join(rel_path), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let save_base = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(
        save_base.status.code(),
        Some(0),
        "{}",
        text(&save_base.stderr)
    );

    let branch_side = ord.run_in_process(["branch", "create", "side"]);
    assert_eq!(
        branch_side.status.code(),
        Some(0),
        "{}",
        text(&branch_side.stderr)
    );

    write_work(ord, rel_path, ours);
    if executable {
        fs::set_permissions(ord.work().join(rel_path), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let save_ours = ord.run_in_process(["save", "-m", "ours"]);
    assert_eq!(
        save_ours.status.code(),
        Some(0),
        "{}",
        text(&save_ours.stderr)
    );

    let switch_side = ord.run_in_process(["switch", "side"]);
    assert_eq!(
        switch_side.status.code(),
        Some(0),
        "{}",
        text(&switch_side.stderr)
    );

    write_work(ord, rel_path, theirs);
    if executable {
        fs::set_permissions(ord.work().join(rel_path), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let save_theirs = ord.run_in_process(["save", "-m", "theirs"]);
    assert_eq!(
        save_theirs.status.code(),
        Some(0),
        "{}",
        text(&save_theirs.stderr)
    );

    let switch_main = ord.run_in_process(["switch", "main"]);
    assert_eq!(
        switch_main.status.code(),
        Some(0),
        "{}",
        text(&switch_main.stderr)
    );

    let merge = ord.run_in_process(["merge", "side", "-m", "merge side"]);
    assert_eq!(merge.status.code(), Some(0), "{}", text(&merge.stderr));
}

#[test]
fn resolve_hunk_and_inspect_reject_symlinked_ancestors_to_external_and_git() {
    let ord = OrdHarness::shared("resolve-symlink-ancestor-guards");
    setup_nested_text_conflict(&ord, "sub/notes.txt", false);

    let external_marker_payload = b"EXTERNAL_SENTINEL\n<<<<<<< ours\nours1\n||||||| base\nbase1\n=======\ntheirs1\n>>>>>>> theirs\n";
    let external_dir = ord.work().parent().unwrap().join("external-target");
    fs::create_dir_all(&external_dir).unwrap();
    let external_file = external_dir.join("notes.txt");
    fs::write(&external_file, external_marker_payload).unwrap();

    let git_dir = ord.work().join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    let git_file = git_dir.join("notes.txt");
    fs::write(&git_file, external_marker_payload).unwrap();

    // Case 1: Symlinked ancestor pointing outside the working tree.
    fs::remove_dir_all(ord.work().join("sub")).unwrap();
    symlink(&external_dir, ord.work().join("sub")).unwrap();

    let take_hunk =
        ord.run_in_process(["resolve", "--take", "ours", "--hunk", "1", "sub/notes.txt"]);
    assert_ne!(take_hunk.status.code(), Some(0));
    assert!(
        text(&take_hunk.stderr).contains("symlink"),
        "{}",
        text(&take_hunk.stderr)
    );
    assert_eq!(fs::read(&external_file).unwrap(), external_marker_payload);

    let show_json = ord.run_in_process(["resolve", "--show", "sub/notes.txt", "--json"]);
    assert_ne!(show_json.status.code(), Some(0));
    assert!(
        text(&show_json.stderr).contains("symlink"),
        "{}",
        text(&show_json.stderr)
    );
    assert!(!text(&show_json.stdout).contains("EXTERNAL_SENTINEL"));

    let list_json = ord.run_in_process(["resolve", "--list", "--json"]);
    assert_ne!(list_json.status.code(), Some(0));
    assert!(
        text(&list_json.stderr).contains("symlink"),
        "{}",
        text(&list_json.stderr)
    );

    let mark_resolved = ord.run_in_process(["resolve", "--mark-resolved", "sub/notes.txt"]);
    assert_ne!(mark_resolved.status.code(), Some(0));
    assert!(
        text(&mark_resolved.stderr).contains("symlink"),
        "{}",
        text(&mark_resolved.stderr)
    );
    assert_eq!(fs::read(&external_file).unwrap(), external_marker_payload);

    let tool_run = ord.run_in_process_with_env(
        &ord.work(),
        ["resolve", "--tool", "env", "sub/notes.txt"],
        &[("ORD_MERGETOOL", Some(std::ffi::OsStr::new("true")))],
    );
    assert_ne!(tool_run.status.code(), Some(0));
    assert!(
        text(&tool_run.stderr).contains("symlink"),
        "{}",
        text(&tool_run.stderr)
    );
    assert_eq!(fs::read(&external_file).unwrap(), external_marker_payload);

    // Case 2: Symlinked ancestor pointing into .git.
    fs::remove_file(ord.work().join("sub")).unwrap();
    symlink(&git_dir, ord.work().join("sub")).unwrap();

    let take_git =
        ord.run_in_process(["resolve", "--take", "ours", "--hunk", "1", "sub/notes.txt"]);
    assert_ne!(take_git.status.code(), Some(0));
    assert!(
        text(&take_git.stderr).contains("symlink"),
        "{}",
        text(&take_git.stderr)
    );
    assert_eq!(fs::read(&git_file).unwrap(), external_marker_payload);

    let show_git = ord.run_in_process(["resolve", "--show", "sub/notes.txt", "--json"]);
    assert_ne!(show_git.status.code(), Some(0));
    assert!(
        text(&show_git.stderr).contains("symlink"),
        "{}",
        text(&show_git.stderr)
    );

    let mark_git = ord.run_in_process(["resolve", "--mark-resolved", "sub/notes.txt"]);
    assert_ne!(mark_git.status.code(), Some(0));
    assert!(
        text(&mark_git.stderr).contains("symlink"),
        "{}",
        text(&mark_git.stderr)
    );
    assert_eq!(fs::read(&git_file).unwrap(), external_marker_payload);

    let tool_git = ord.run_in_process_with_env(
        &ord.work(),
        ["resolve", "--tool", "env", "sub/notes.txt"],
        &[("ORD_MERGETOOL", Some(std::ffi::OsStr::new("true")))],
    );
    assert_ne!(tool_git.status.code(), Some(0));
    assert!(
        text(&tool_git.stderr).contains("symlink"),
        "{}",
        text(&tool_git.stderr)
    );
    assert_eq!(fs::read(&git_file).unwrap(), external_marker_payload);

    // Case 3: Missing ancestor is treated as absent for read-only inspection
    // and is not created by --take --hunk.
    fs::remove_file(ord.work().join("sub")).unwrap();
    let show_missing = ord.run_in_process(["resolve", "--show", "sub/notes.txt", "--json"]);
    assert_eq!(
        show_missing.status.code(),
        Some(0),
        "{}",
        text(&show_missing.stderr)
    );
    assert!(!ord.work().join("sub").exists());

    let take_missing =
        ord.run_in_process(["resolve", "--take", "ours", "--hunk", "1", "sub/notes.txt"]);
    assert_ne!(take_missing.status.code(), Some(0));
    assert!(
        text(&take_missing.stderr).contains("does not exist"),
        "{}",
        text(&take_missing.stderr)
    );
    assert!(!ord.work().join("sub").exists());
}

#[test]
fn resolve_hunk_guards_leaf_symlink_while_preserving_mark_resolved_symlink() {
    let ord = OrdHarness::shared("resolve-leaf-symlink-guards");
    setup_nested_text_conflict(&ord, "sub/notes.txt", false);

    let external_payload = b"LEAF_EXTERNAL_SECRET\n<<<<<<< ours\nours1\n||||||| base\nbase1\n=======\ntheirs1\n>>>>>>> theirs\n";
    let external_file = ord.work().parent().unwrap().join("leaf-external.txt");
    fs::write(&external_file, external_payload).unwrap();

    let conflict_file = ord.work().join("sub/notes.txt");
    fs::remove_file(&conflict_file).unwrap();
    symlink(&external_file, &conflict_file).unwrap();

    // --take --hunk must refuse leaf symlinks and leave the external target untouched.
    let take_hunk =
        ord.run_in_process(["resolve", "--take", "ours", "--hunk", "1", "sub/notes.txt"]);
    assert_ne!(take_hunk.status.code(), Some(0));
    assert!(
        text(&take_hunk.stderr).contains("regular text files"),
        "{}",
        text(&take_hunk.stderr)
    );
    assert_eq!(fs::read(&external_file).unwrap(), external_payload);

    // --show --json must not read or leak the leaf symlink's target contents.
    let show_json = ord.run_in_process(["resolve", "--show", "sub/notes.txt", "--json"]);
    assert_eq!(
        show_json.status.code(),
        Some(0),
        "{}",
        text(&show_json.stderr)
    );
    let show_out = text(&show_json.stdout);
    assert!(!show_out.contains("LEAF_EXTERNAL_SECRET"), "{show_out}");

    // --mark-resolved on a leaf symlink under real directories preserves the
    // FsEntryKind::Symlink resolution branch without touching the target file.
    let mark = ord.run_in_process(["resolve", "--mark-resolved", "sub/notes.txt"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert_eq!(fs::read(&external_file).unwrap(), external_payload);

    let entry_kind = inspect(&ord, |repo, idx| {
        let root_tree = current_tree(repo, idx);
        let sub_entry = root_tree.get(b"sub").unwrap();
        let sub_tree = Tree::decode(&repo.store().get(&sub_entry.target).unwrap()).unwrap();
        sub_tree.get(b"notes.txt").map(|e| e.kind)
    });
    assert_eq!(entry_kind, Some(EntryKind::Symlink));
}

#[test]
fn resolve_take_hunk_preserves_unix_executable_mode_bits() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-hunk-exec-mode");
    setup_nested_text_conflict(&ord, "sub/run.sh", true);

    let script = ord.work().join("sub/run.sh");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(
        fs::symlink_metadata(&script).unwrap().permissions().mode() & 0o111,
        0,
        "precondition: conflicted script should be executable"
    );

    let take1 = ord.run_in_process(["resolve", "--take", "ours", "--hunk", "1", "sub/run.sh"]);
    assert_eq!(take1.status.code(), Some(0), "{}", text(&take1.stderr));

    let mode_after = fs::symlink_metadata(&script).unwrap().permissions().mode();
    assert_ne!(
        mode_after & 0o111,
        0,
        "executable mode bits must be preserved after --take --hunk rewrite (got {mode_after:#o})"
    );
}
