//! CLI integration tests for `ord resolve`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
#[cfg(unix)]
use std::path::Path;

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout;
use pqvcs_cli::wc::state::{Entry, PathState, WcState};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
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

fn put_file(repo: &Repo, bytes: &[u8]) -> ObjectId {
    store_file(
        repo.store(),
        repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_dir(repo: &Repo, files: &[(&[u8], &[u8])]) -> ObjectId {
    let entries: Vec<TreeEntry> = files
        .iter()
        .map(|(name, bytes)| TreeEntry {
            name: (*name).to_vec(),
            kind: EntryKind::File,
            target: put_file(repo, bytes),
        })
        .collect();
    let tree = Tree::new(entries).unwrap();
    repo.store().put(&tree.encode().unwrap()).unwrap()
}

fn put_conflict(
    repo: &Repo,
    current: ConflictSide,
    base: ConflictSide,
    other: ConflictSide,
) -> ObjectId {
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base,
        current,
        other,
    };
    repo.store().put(&conflict.encode().unwrap()).unwrap()
}

/// Replaces the working-copy tree with `entries`, records a signed operation,
/// and checks it out so `WcState` and disk match.
fn install_entries(sor: &Sor, entries: BTreeMap<Vec<u8>, Entry>) {
    let repo = open_repo(sor, LockMode::Write);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let signer = device(sor, &repo);
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let tree_entries: Vec<TreeEntry> = entries
        .into_iter()
        .map(|(name, entry)| TreeEntry {
            name,
            kind: entry.kind,
            target: entry.target,
        })
        .collect();
    let target_tree = repo
        .store()
        .put(&Tree::new(tree_entries).unwrap().encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: change.id,
        parents: change.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: target_tree.clone(),
        description: change.description.clone(),
        time: SystemClock.now(),
    };
    let next_rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), view.branches().to_vec()).unwrap();
    checkout::begin(&repo, &change.tree, &target_tree).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &[next_rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &change.tree, &target_tree).unwrap();
}

fn current_root_tree(sor: &Sor) -> Tree {
    let repo = open_repo(sor, LockMode::Read);
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

#[cfg(unix)]
fn assert_no_resolve_temp_dirs(sor: &Sor) {
    let tmp = sor.work().join(".sor/tmp");
    if !tmp.exists() {
        return;
    }
    let leftover: Vec<_> = fs::read_dir(&tmp)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("resolve-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "leftover resolve temp dirs: {leftover:?}"
    );
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn resolve_list_prints_text_binary_and_directory_conflicts_and_reflects_manual_edits() {
    let sor = Sor::new("resolve-list");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let text_conflict = put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
        );
        let bin_conflict = put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\xff")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\xff")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\xff")),
        );
        let dir_conflict = put_conflict(
            &repo,
            ConflictSide::entry(
                EntryKind::Directory,
                put_dir(&repo, &[(b"nested.txt", b"hello\n")]),
            ),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"agent file\n")),
            ConflictSide::absent(),
        );
        let mut map = BTreeMap::new();
        map.insert(
            b"notes.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: text_conflict,
            },
        );
        map.insert(
            b"asset.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: bin_conflict,
            },
        );
        map.insert(
            b"folder".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: dir_conflict,
            },
        );
        map
    };
    install_entries(&sor, entries);

    let out = sor.run(["resolve", "--list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("asset.bin  binary  (current: file, base: file, other: file)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("folder  directory  (current: directory, base: file, other: absent)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("notes.txt  text  (current: file, base: file, other: file)\n"),
        "{stdout}"
    );

    // Manually editing the text conflict file on disk clears it on prepare.
    fs::write(sor.work().join("notes.txt"), b"manually resolved\n").unwrap();
    let out = sor.run(["resolve", "--list"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(!stdout.contains("notes.txt"), "{stdout}");
    assert!(stdout.contains("asset.bin  binary"), "{stdout}");
    assert!(stdout.contains("folder  directory"), "{stdout}");
}

#[test]
fn resolve_side_selectors_clear_text_binary_exec_symlink_absent_and_directory_conflicts() {
    let sor = Sor::new("resolve-sides");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"text.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
                ),
            },
        );
        map.insert(
            b"keep-ours.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\x03")),
                ),
            },
        );
        map.insert(
            b"take-theirs.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00ours\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00base\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00theirs\x03")),
                ),
            },
        );
        map.insert(
            b"run.sh".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"#!/bin/sh\necho a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"#!/bin/sh\necho b\n")),
                    ConflictSide::entry(
                        EntryKind::Executable,
                        put_file(&repo, b"#!/bin/sh\necho c\n"),
                    ),
                ),
            },
        );
        map.insert(
            b"link.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::Symlink, put_file(&repo, b"target-a")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"plain\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other\n")),
                ),
            },
        );
        map.insert(
            b"remove-me.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"still here\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"added by agent\n")),
                    ConflictSide::absent(),
                ),
            },
        );
        map.insert(
            b"subdir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(
                        EntryKind::Directory,
                        put_dir(&repo, &[(b"inside.txt", b"dir content\n")]),
                    ),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base file\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other file\n")),
                ),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // Untouched binary conflict starts with PathState::ConflictWritten in WcState.
    {
        let repo = open_repo(&sor, LockMode::Read);
        let state = WcState::load(&repo).unwrap();
        assert!(matches!(
            state
                .records
                .get(b"keep-ours.bin".as_slice())
                .map(|r| &r.state),
            Some(PathState::ConflictWritten { .. })
        ));
    }

    // 1. Resolve untouched binary conflict with --ours.
    let out = sor.run(["resolve", "--ours", "keep-ours.bin"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("keep-ours.bin")).unwrap(),
        b"\x00ours\x01"
    );
    {
        let repo = open_repo(&sor, LockMode::Read);
        let state = WcState::load(&repo).unwrap();
        assert!(matches!(
            state
                .records
                .get(b"keep-ours.bin".as_slice())
                .map(|r| &r.state),
            Some(PathState::Normal(Entry {
                kind: EntryKind::File,
                ..
            }))
        ));
    }
    // Subsequent ord status / snapshot keeps keep-ours.bin as EntryKind::File
    // and no longer lists it under conflicts:.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    let conflicts_section = status_out.split("conflicts:\n").nth(1).unwrap_or("");
    assert!(!conflicts_section.contains("keep-ours.bin"), "{status_out}");
    assert_eq!(
        current_root_tree(&sor).get(b"keep-ours.bin").unwrap().kind,
        EntryKind::File
    );

    // 2. Resolve text.txt with --base.
    let out = sor.run(["resolve", "--base", "text.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(fs::read(sor.work().join("text.txt")).unwrap(), b"base\n");

    // 3. Resolve link.txt and subdir with --ours.
    let out = sor.run(["resolve", "--ours", "link.txt", "subdir"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        current_root_tree(&sor).get(b"link.txt").unwrap().kind,
        EntryKind::Symlink
    );
    assert_eq!(
        fs::read(sor.work().join("subdir/inside.txt")).unwrap(),
        b"dir content\n"
    );

    // 4. Resolve all remaining conflicts (take-theirs.bin, run.sh, remove-me.txt) with --theirs and no paths.
    let out = sor.run(["resolve", "--theirs"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("take-theirs.bin")).unwrap(),
        b"\x00theirs\x03"
    );
    assert_eq!(
        current_root_tree(&sor).get(b"run.sh").unwrap().kind,
        EntryKind::Executable
    );
    assert!(!sor.work().join("remove-me.txt").exists());
    assert!(current_root_tree(&sor).get(b"remove-me.txt").is_none());

    // No conflicts remain in status or resolve --list, and verify passes.
    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    assert!(
        !text(&status.stdout).contains("conflicts:"),
        "{}",
        text(&status.stdout)
    );
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_external_merge_tool_applies_output_on_zero_and_keeps_conflict_on_nonzero() {
    let sor = Sor::new_executable("resolve-mergetool");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"cur-a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base-a\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other-a\n")),
                ),
            },
        );
        map.insert(
            b"b.txt".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"cur-b\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"base-b\n")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"other-b\n")),
                ),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // Failing tool exits non-zero: conflict must remain intact and temp dir cleaned up.
    let fail_script = sor.dir().join("fail-merge.sh");
    write_executable_script(
        &fail_script,
        "#!/bin/sh\necho 'ignored output' > \"$4\"\nexit 7\n",
    );
    let out = sor.run(["resolve", "--tool", fail_script.to_str().unwrap(), "a.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("exited with status 7"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        current_root_tree(&sor).get(b"a.txt").unwrap().kind,
        EntryKind::Conflict
    );
    assert_no_resolve_temp_dirs(&sor);

    // Succeeding tool concatenates base, current, and other into output.
    let ok_script = sor.dir().join("ok-merge.sh");
    write_executable_script(
        &ok_script,
        "#!/bin/sh\ncat \"$1\" \"$2\" \"$3\" > \"$4\"\nexit 0\n",
    );
    let out = sor.run(["resolve", "--tool", ok_script.to_str().unwrap(), "a.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"base-a\ncur-a\nother-a\n"
    );
    assert_eq!(
        current_root_tree(&sor).get(b"a.txt").unwrap().kind,
        EntryKind::File
    );
    assert_no_resolve_temp_dirs(&sor);

    // ORD_MERGE_TOOL with placeholder substitution resolves b.txt.
    let env_cmd = format!("{} $other $base $current $output", ok_script.display());
    let out = sor
        .command(["resolve", "b.txt"])
        .env("ORD_MERGE_TOOL", &env_cmd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"other-b\nbase-b\ncur-b\n"
    );
    assert_no_resolve_temp_dirs(&sor);

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_refuses_merge_tool_on_binary_and_directory_conflicts() {
    let sor = Sor::new("resolve-refuse-tool");
    init(&sor);

    let entries = {
        let repo = open_repo(&sor, LockMode::Write);
        let mut map = BTreeMap::new();
        map.insert(
            b"img.bin".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x01")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x02")),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"\x00\x03")),
                ),
            },
        );
        map.insert(
            b"dir".to_vec(),
            Entry {
                kind: EntryKind::Conflict,
                target: put_conflict(
                    &repo,
                    ConflictSide::entry(EntryKind::Directory, put_dir(&repo, &[(b"f", b"x")])),
                    ConflictSide::entry(EntryKind::File, put_file(&repo, b"y")),
                    ConflictSide::absent(),
                ),
            },
        );
        map.insert(
            b"clean.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: put_file(&repo, b"ok\n"),
            },
        );
        map
    };
    install_entries(&sor, entries);

    // No selector and no tool -> clear error.
    let out = sor
        .command(["resolve", "img.bin"])
        .env_remove("ORD_MERGE_TOOL")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("ORD_MERGE_TOOL"),
        "{}",
        text(&out.stderr)
    );

    // --tool on binary conflict -> refuses and suggests --ours, --theirs, or --base.
    let out = sor.run(["resolve", "--tool", "true", "img.bin"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("binary conflict"), "{stderr}");
    assert!(stderr.contains("--ours, --theirs, or --base"), "{stderr}");

    // --tool on directory conflict -> refuses and suggests --ours, --theirs, or --base.
    let out = sor.run(["resolve", "--tool", "true", "dir"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("directory conflict"), "{stderr}");
    assert!(stderr.contains("--ours, --theirs, or --base"), "{stderr}");

    // Non-conflicted path -> clear error.
    let out = sor.run(["resolve", "--ours", "clean.txt"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("path is not conflicted: clean.txt"),
        "{}",
        text(&out.stderr)
    );

    // Built-in side selector takes precedence even when ORD_MERGE_TOOL is set.
    let out = sor
        .command(["resolve", "--ours", "img.bin"])
        .env("ORD_MERGE_TOOL", "nonexistent-tool-should-not-run")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        current_root_tree(&sor).get(b"img.bin").unwrap().kind,
        EntryKind::File
    );
}

#[test]
fn undo_after_resolve_restores_previous_conflict_state() {
    let sor = Sor::new("resolve-undo");
    init(&sor);

    let conflict_id = {
        let repo = open_repo(&sor, LockMode::Write);
        put_conflict(
            &repo,
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"ours\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"base\n")),
            ConflictSide::entry(EntryKind::File, put_file(&repo, b"theirs\n")),
        )
    };
    let mut map = BTreeMap::new();
    map.insert(
        b"item.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    install_entries(&sor, map);

    let out = sor.run(["resolve", "--theirs", "item.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(fs::read(sor.work().join("item.txt")).unwrap(), b"theirs\n");
    assert_eq!(
        current_root_tree(&sor).get(b"item.txt").unwrap().kind,
        EntryKind::File
    );

    let out = sor.run(["undo"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let entry = current_root_tree(&sor).get(b"item.txt").unwrap().clone();
    assert_eq!(entry.kind, EntryKind::Conflict);
    assert_eq!(entry.target, conflict_id);
    {
        let repo = open_repo(&sor, LockMode::Read);
        assert_eq!(
            read_file(
                repo.store(),
                Conflict::decode(&repo.store().get(&entry.target).unwrap())
                    .unwrap()
                    .other
                    .target
                    .as_ref()
                    .unwrap()
            )
            .unwrap(),
            b"theirs\n"
        );
    }

    let status = sor.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let stdout = text(&status.stdout);
    assert!(stdout.contains("conflicts:\n  item.txt\n"), "{stdout}");
    assert!(
        stdout.contains("ord resolve --list")
            && stdout.contains("ord resolve --ours|--theirs <path>"),
        "{stdout}"
    );

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}
