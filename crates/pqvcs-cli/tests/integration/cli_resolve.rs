//! CLI integration tests for `ord resolve`.

use std::fs;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan;
use pqvcs_cli::wc::state::{PathState, WcState};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::{
    agent_signer as build_agent_signer, init_repo, inspect, text, with_write_repo, write_work,
    OrdHarness, TestDir,
};

fn current_tree(repo: &Repo, idx: &OpIndex) -> Tree {
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap()
}

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    build_agent_signer(repo, device, run, b"local:resolve-test", true)
}

fn record_agent_run(ord: &OrdHarness, run: [u8; 16], edit: impl FnOnce()) -> String {
    let hex = hex::encode(run);
    with_write_repo(ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run);
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
        edit();
        scan::snapshot(repo, idx, &agent).unwrap();
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        record(repo, idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    });
    hex
}

fn root_entry_kind(ord: &OrdHarness, name: &[u8]) -> Option<EntryKind> {
    inspect(ord, |repo, idx| {
        current_tree(repo, idx).get(name).map(|e| e.kind)
    })
}

fn op_count(ord: &OrdHarness) -> usize {
    inspect(ord, |_, idx| idx.ops().len())
}

fn working_tree_id(ord: &OrdHarness) -> ObjectId {
    inspect(ord, |repo, idx| {
        let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        change.tree
    })
}

#[test]
fn binary_conflict_list_extract_take_current_undo_and_verify() {
    let ord = OrdHarness::shared("resolve-binary");
    init_repo(&ord);
    write_work(&ord, "blob.bin", b"\x00before");
    write_work(&ord, "clean.txt", b"unchanged\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x11; 16], || {
        write_work(&ord, "blob.bin", b"\x00after");
    });

    write_work(&ord, "blob.bin", b"\x00current");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    let undo_out = text(&undo.stdout);
    assert!(undo_out.contains("ord resolve"), "{undo_out}");
    assert!(
        !undo_out.contains("conflict files written; edit them"),
        "{undo_out}"
    );
    assert_eq!(
        fs::read(ord.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );

    // `ord status` shows conflict kind, side kinds, and `ord resolve` hint.
    let status = ord.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("blob.bin (binary; current: file, after: file, before: file)"),
        "{status_out}"
    );
    assert!(status_out.contains("ord resolve"), "{status_out}");

    // `ord resolve --list` displays conflict kind and side sizes.
    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("blob.bin [binary]"), "{list_out}");
    assert!(list_out.contains("current: file (8 bytes)"), "{list_out}");
    assert!(list_out.contains("after:   file (6 bytes)"), "{list_out}");
    assert!(list_out.contains("before:  file (7 bytes)"), "{list_out}");

    // `ord resolve --extract` writes exact binary bytes without changing repo state.
    let ops_before = op_count(&ord);
    let tree_before = working_tree_id(&ord);
    let out_dir = TestDir::new("resolve-extract-bin");
    let extract_path = out_dir.path().join("extracted-before.bin");
    let extract = ord.run([
        "resolve",
        "--extract",
        extract_path.to_str().unwrap(),
        "--side",
        "before",
        "blob.bin",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(fs::read(&extract_path).unwrap(), b"\x00before");
    assert_eq!(op_count(&ord), ops_before);
    assert_eq!(working_tree_id(&ord), tree_before);

    // Refusing non-conflicted path lists currently conflicted paths.
    let bad = ord.run(["resolve", "--take", "current", "clean.txt"]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_err = text(&bad.stderr);
    assert!(bad_err.contains("clean.txt is not conflicted"), "{bad_err}");
    assert!(bad_err.contains("blob.bin"), "{bad_err}");

    // `ord resolve blob.bin --take current` clears EntryKind::Conflict and ConflictWritten
    // without altering disk bytes.
    let take = ord.run(["resolve", "blob.bin", "--take", "current"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read(ord.work().join("blob.bin")).unwrap(),
        b"\x00current"
    );
    assert_eq!(root_entry_kind(&ord, b"blob.bin"), Some(EntryKind::File));
    inspect(&ord, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::Normal(_))
        ));
    });

    // `ord verify` passes with zero errors.
    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));

    // `ord undo` immediately restores the prior EntryKind::Conflict state.
    let undo_res = ord.run(["undo"]);
    assert_eq!(
        undo_res.status.code(),
        Some(0),
        "{}",
        text(&undo_res.stderr)
    );
    assert_eq!(
        root_entry_kind(&ord, b"blob.bin"),
        Some(EntryKind::Conflict)
    );
    inspect(&ord, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(matches!(
            state.records.get(b"blob.bin".as_slice()).map(|r| &r.state),
            Some(PathState::ConflictWritten { .. })
        ));
    });

    // Taking `before` writes the before bytes and passes `ord verify`.
    let take_before = ord.run(["resolve", "--take", "before", "blob.bin"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("blob.bin")).unwrap(),
        b"\x00before"
    );
    let verify2 = ord.run(["verify"]);
    assert_eq!(verify2.status.code(), Some(0), "{}", text(&verify2.stderr));
}

#[test]
fn absent_binary_conflict_mark_resolved_and_unblocks_undo_run() {
    let ord = OrdHarness::shared("resolve-absent");
    init_repo(&ord);
    write_work(&ord, "gone.bin", b"\x00v1");
    write_work(&ord, "other.txt", b"initial\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run1_hex = record_agent_run(&ord, [0x22; 16], || {
        write_work(&ord, "gone.bin", b"\x00v2");
    });

    // Delete `gone.bin` so `current` is absent.
    fs::remove_file(ord.work().join("gone.bin")).unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run2_hex = record_agent_run(&ord, [0x33; 16], || {
        write_work(&ord, "other.txt", b"agent2\n");
    });

    let undo1 = ord.run(["undo", "--run", &run1_hex, "--yes"]);
    assert_eq!(undo1.status.code(), Some(0), "{}", text(&undo1.stderr));
    let undo1_out = text(&undo1.stdout);
    assert!(undo1_out.contains("ord resolve"), "{undo1_out}");
    assert!(!ord.work().join("gone.bin").exists());
    assert_eq!(
        root_entry_kind(&ord, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("gone.bin [absent]"), "{list_out}");
    assert!(list_out.contains("current: absent"), "{list_out}");

    // Extracting an absent side returns a clear error.
    let out_dir = TestDir::new("resolve-extract-absent");
    let extract_absent = ord.run([
        "resolve",
        "--extract",
        out_dir.path().join("nope").to_str().unwrap(),
        "--side",
        "current",
        "gone.bin",
    ]);
    assert_eq!(extract_absent.status.code(), Some(1));
    assert!(text(&extract_absent.stderr).contains("absent"));

    // `--mark-resolved` keeps the path absent and removes ConflictWritten.
    let mark = ord.run(["resolve", "--mark-resolved", "gone.bin"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert!(!ord.work().join("gone.bin").exists());
    assert_eq!(root_entry_kind(&ord, b"gone.bin"), None);
    inspect(&ord, |repo, _| {
        let state = WcState::load(repo).unwrap();
        assert!(!state.records.contains_key(b"gone.bin".as_slice()));
    });

    // `ord undo` restores the absent conflict; `--take current` clears it again.
    let undo_mark = ord.run(["undo"]);
    assert_eq!(
        undo_mark.status.code(),
        Some(0),
        "{}",
        text(&undo_mark.stderr)
    );
    assert_eq!(
        root_entry_kind(&ord, b"gone.bin"),
        Some(EntryKind::Conflict)
    );

    let take = ord.run(["resolve", "--take", "current", "gone.bin"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(root_entry_kind(&ord, b"gone.bin"), None);

    // Subsequent `ord undo --run` succeeds cleanly after resolution.
    let undo2 = ord.run(["undo", "--run", &run2_hex, "--yes"]);
    assert_eq!(undo2.status.code(), Some(0), "{}", text(&undo2.stderr));
    assert_eq!(
        fs::read(ord.work().join("other.txt")).unwrap(),
        b"initial\n"
    );

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn directory_conflict_inspect_extract_take_and_undo() {
    let ord = OrdHarness::shared("resolve-dir");
    init_repo(&ord);
    write_work(&ord, "item", b"before file\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x44; 16], || {
        fs::remove_file(ord.work().join("item")).unwrap();
        write_work(&ord, "item/a.txt", b"agent dir\n");
    });

    write_work(&ord, "item/a.txt", b"device dir\n");
    write_work(&ord, "item/sub/b.txt", b"nested\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert!(text(&undo.stdout).contains("ord resolve"));
    assert_eq!(root_entry_kind(&ord, b"item"), Some(EntryKind::Conflict));

    let status = ord.run(["status"]);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    let status_out = text(&status.stdout);
    assert!(
        status_out.contains("item (directory; current: directory, after: directory, before: file)"),
        "{status_out}"
    );

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("item [directory]"), "{list_out}");
    assert!(
        list_out.contains("current: directory (2 entries)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   directory (1 entry)"),
        "{list_out}"
    );
    assert!(list_out.contains("before:  file (12 bytes)"), "{list_out}");

    // Extract directory side to a temp path without changing repo state.
    let tree_before = working_tree_id(&ord);
    let out_dir = TestDir::new("resolve-extract-dir");
    let extract_dir = out_dir.path().join("extracted-dir");
    let extract = ord.run([
        "resolve",
        "--extract",
        extract_dir.to_str().unwrap(),
        "--side",
        "current",
        "item",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read(extract_dir.join("a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(extract_dir.join("sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(working_tree_id(&ord), tree_before);

    // Take `current` expands the directory Tree into the working copy.
    let take_cur = ord.run(["resolve", "--take", "current", "item"]);
    assert_eq!(
        take_cur.status.code(),
        Some(0),
        "{}",
        text(&take_cur.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("item/a.txt")).unwrap(),
        b"device dir\n"
    );
    assert_eq!(
        fs::read(ord.work().join("item/sub/b.txt")).unwrap(),
        b"nested\n"
    );
    assert_eq!(root_entry_kind(&ord, b"item"), Some(EntryKind::Directory));

    // `ord undo` restores the directory conflict, then `--take before` restores the file.
    let undo_take = ord.run(["undo"]);
    assert_eq!(
        undo_take.status.code(),
        Some(0),
        "{}",
        text(&undo_take.stderr)
    );
    assert_eq!(root_entry_kind(&ord, b"item"), Some(EntryKind::Conflict));

    let take_before = ord.run(["resolve", "--take", "before", "item"]);
    assert_eq!(
        take_before.status.code(),
        Some(0),
        "{}",
        text(&take_before.stderr)
    );
    assert_eq!(fs::read(ord.work().join("item")).unwrap(), b"before file\n");
    assert_eq!(root_entry_kind(&ord, b"item"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_list_reports_no_conflicts_when_clean() {
    let ord = OrdHarness::shared("resolve-clean");
    init_repo(&ord);
    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");
}

#[test]
fn resolve_refuses_while_colocated_git_operation_is_in_progress_without_force() {
    let ord = crate::common::git::colocated_repo("resolve-git-in-progress");
    write_work(&ord, "blob.bin", b"\x00before");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&ord, [0x55; 16], || {
        write_work(&ord, "blob.bin", b"\x00after");
    });
    write_work(&ord, "blob.bin", b"\x00current");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Simulate a colocated Git merge in progress.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();

    let refused = ord.run(["resolve", "--take", "current", "blob.bin"]);
    assert_eq!(refused.status.code(), Some(1));
    let err = text(&refused.stderr);
    assert!(err.contains("Git merge is in progress"), "{err}");
    assert!(err.contains("--force"), "{err}");

    // `--force` allows resolving during an in-progress Git operation.
    let forced = ord.run(["resolve", "--force", "--take", "current", "blob.bin"]);
    assert_eq!(forced.status.code(), Some(0), "{}", text(&forced.stderr));
    assert_eq!(root_entry_kind(&ord, b"blob.bin"), Some(EntryKind::File));
}

#[cfg(unix)]
#[test]
fn symlink_conflict_inspect_extract_and_take() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("resolve-symlink");
    init_repo(&ord);
    symlink("target-before", ord.work().join("link")).unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&ord, [0x66; 16], || {
        fs::remove_file(ord.work().join("link")).unwrap();
        symlink("target-after", ord.work().join("link")).unwrap();
    });
    fs::remove_file(ord.work().join("link")).unwrap();
    symlink("target-current", ord.work().join("link")).unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let list_out = text(&list.stdout);
    assert!(list_out.contains("link [text]"), "{list_out}");
    assert!(
        list_out.contains("current: symlink (14 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("after:   symlink (12 bytes)"),
        "{list_out}"
    );
    assert!(
        list_out.contains("before:  symlink (13 bytes)"),
        "{list_out}"
    );

    let out_dir = TestDir::new("resolve-extract-link");
    let extract_link = out_dir.path().join("extracted-link");
    let extract = ord.run([
        "resolve",
        "--extract",
        extract_link.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(extract.status.code(), Some(0), "{}", text(&extract.stderr));
    assert_eq!(
        fs::read_link(&extract_link).unwrap().to_str().unwrap(),
        "target-before"
    );

    let take = ord.run(["resolve", "--take", "before", "link"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(
        fs::read_link(ord.work().join("link"))
            .unwrap()
            .to_str()
            .unwrap(),
        "target-before"
    );
    assert_eq!(root_entry_kind(&ord, b"link"), Some(EntryKind::Symlink));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_file_side_onto_existing_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let ord = OrdHarness::shared("resolve-extract-file-symlink");
    init_repo(&ord);
    write_work(&ord, "script.sh", b"#!/bin/sh\necho before\n");
    fs::set_permissions(
        ord.work().join("script.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x71; 16], || {
        write_work(&ord, "script.sh", b"#!/bin/sh\necho after\n");
    });

    write_work(&ord, "script.sh", b"#!/bin/sh\necho current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-file-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    let out_dir = TestDir::new("resolve-extract-file-dest");
    let dest_link = out_dir.path().join("target-link");
    symlink(&canary, &dest_link).unwrap();

    let extract = ord.run([
        "resolve",
        "--extract",
        dest_link.to_str().unwrap(),
        "--side",
        "before",
        "script.sh",
    ]);
    assert_eq!(extract.status.code(), Some(1));
    assert!(
        text(&extract.stderr).contains("symlink"),
        "{}",
        text(&extract.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(fs::symlink_metadata(&dest_link)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_directory_side_when_dest_root_is_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let outside = TestDir::new("resolve-extract-dir-root-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    let ord = OrdHarness::shared("resolve-extract-dir-root-symlink");
    init_repo(&ord);
    write_work(&ord, "pkg/sub/canary.txt", b"OVERWRITTEN_BY_BEFORE");
    fs::set_permissions(
        ord.work().join("pkg/sub/canary.txt"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    // Agent replaces directory `pkg/sub` with a symlink pointing to `outside`.
    let run_hex = record_agent_run(&ord, [0x72; 16], || {
        fs::remove_dir_all(ord.work().join("pkg/sub")).unwrap();
        symlink(outside.path(), ord.work().join("pkg/sub")).unwrap();
    });

    // User replaces `pkg/sub` with a regular file so undoing the agent run creates a conflict.
    fs::remove_file(ord.work().join("pkg/sub")).unwrap();
    write_work(&ord, "pkg/sub", b"current file\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let extract_dest = ord.work().join("extract_dest");
    let sub_dest = extract_dest.join("sub");

    // Step 1: Extracting `after` creates symlink `extract_dest/sub -> outside`.
    let extract_after = ord.run([
        "resolve",
        "--extract",
        sub_dest.to_str().unwrap(),
        "--side",
        "after",
        "pkg/sub",
    ]);
    assert_eq!(
        extract_after.status.code(),
        Some(0),
        "{}",
        text(&extract_after.stderr)
    );
    assert!(fs::symlink_metadata(&sub_dest)
        .unwrap()
        .file_type()
        .is_symlink());

    // Step 2: Extracting directory `before` onto `extract_dest/sub` must fail.
    let extract_before = ord.run([
        "resolve",
        "--extract",
        sub_dest.to_str().unwrap(),
        "--side",
        "before",
        "pkg/sub",
    ]);
    assert_eq!(extract_before.status.code(), Some(1));
    assert!(
        text(&extract_before.stderr).contains("symlink"),
        "{}",
        text(&extract_before.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // Trailing slash on a symlink destination must also be rejected.
    let with_trailing_slash = format!("{}/", sub_dest.display());
    let extract_trailing = ord.run([
        "resolve",
        "--extract",
        &with_trailing_slash,
        "--side",
        "before",
        "pkg/sub",
    ]);
    assert_eq!(extract_trailing.status.code(), Some(1));
    assert!(
        text(&extract_trailing.stderr).contains("symlink"),
        "{}",
        text(&extract_trailing.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn resolve_extract_rejects_intermediate_symlink_inside_dest_directory() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let ord = OrdHarness::shared("resolve-extract-nested-symlink");
    init_repo(&ord);
    write_work(&ord, "item", b"before file\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x73; 16], || {
        fs::remove_file(ord.work().join("item")).unwrap();
        write_work(&ord, "item/nested/canary.txt", b"agent dir\n");
    });

    write_work(&ord, "item/nested/canary.txt", b"OVERWRITTEN");
    fs::set_permissions(
        ord.work().join("item/nested/canary.txt"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-nested-outside");
    let canary = outside.path().join("canary.txt");
    fs::write(&canary, b"ORIGINAL_SAFE_CONTENT").unwrap();
    fs::set_permissions(&canary, fs::Permissions::from_mode(0o644)).unwrap();

    // Destination root is a real directory, but intermediate `nested` is a symlink.
    let out_dir = TestDir::new("resolve-extract-nested-dest");
    let extract_root = out_dir.path().join("extracted");
    fs::create_dir_all(&extract_root).unwrap();
    symlink(outside.path(), extract_root.join("nested")).unwrap();

    let extract = ord.run([
        "resolve",
        "--extract",
        extract_root.to_str().unwrap(),
        "--side",
        "current",
        "item",
    ]);
    assert_eq!(extract.status.code(), Some(1));
    assert!(
        text(&extract.stderr).contains("symlink"),
        "{}",
        text(&extract.stderr)
    );
    assert_eq!(fs::read(&canary).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    assert_eq!(
        fs::symlink_metadata(&canary).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn resolve_extract_symlink_side_rejects_symlink_ancestor_but_replaces_leaf_symlink() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("resolve-extract-symlink-parent");
    init_repo(&ord);
    symlink("target-before", ord.work().join("link")).unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&ord, [0x74; 16], || {
        fs::remove_file(ord.work().join("link")).unwrap();
        symlink("target-after", ord.work().join("link")).unwrap();
    });
    fs::remove_file(ord.work().join("link")).unwrap();
    symlink("target-current", ord.work().join("link")).unwrap();
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let outside = TestDir::new("resolve-extract-symlink-outside");
    let out_dir = TestDir::new("resolve-extract-symlink-dest");
    let parent_link = out_dir.path().join("parent-link");
    symlink(outside.path(), &parent_link).unwrap();

    // Symlink in ancestor directory must be rejected.
    let bad_dest = parent_link.join("new-link");
    let bad = ord.run([
        "resolve",
        "--extract",
        bad_dest.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        text(&bad.stderr).contains("symlink"),
        "{}",
        text(&bad.stderr)
    );
    assert!(!outside.path().join("new-link").exists());

    // Extracting a symlink side directly onto an existing symlink at the leaf
    // replaces the leaf symlink without following it.
    let leaf_link = out_dir.path().join("existing-leaf-link");
    symlink(outside.path(), &leaf_link).unwrap();
    let ok = ord.run([
        "resolve",
        "--extract",
        leaf_link.to_str().unwrap(),
        "--side",
        "before",
        "link",
    ]);
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok.stderr));
    assert_eq!(
        fs::read_link(&leaf_link).unwrap().to_str().unwrap(),
        "target-before"
    );
    assert!(outside.path().exists());
}

fn create_two_text_conflicts(ord: &OrdHarness) {
    init_repo(ord);
    write_work(ord, "a.txt", b"top\nbefore a\nbottom\n");
    write_work(ord, "b.txt", b"top\nbefore b\nbottom\n");
    with_write_repo(ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(ord, [0x91; 16], || {
        write_work(ord, "a.txt", b"top\nafter a\nbottom\n");
        write_work(ord, "b.txt", b"top\nafter b\nbottom\n");
    });
    write_work(ord, "a.txt", b"top\ncurrent a\nbottom\n");
    write_work(ord, "b.txt", b"top\ncurrent b\nbottom\n");
    with_write_repo(ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert_eq!(root_entry_kind(ord, b"a.txt"), Some(EntryKind::Conflict));
    assert_eq!(root_entry_kind(ord, b"b.txt"), Some(EntryKind::Conflict));
}

#[test]
fn resolve_all_takes_side_and_marks_resolved_and_rejects_explicit_paths() {
    let ord = OrdHarness::shared("resolve-all-batch");
    create_two_text_conflicts(&ord);

    // Combining --all with an explicit path must be rejected.
    let bad = ord.run(["resolve", "--take", "current", "--all", "a.txt"]);
    assert_ne!(bad.status.code(), Some(0));

    // `--take before --all` resolves both conflicted paths in one command.
    let take_all = ord.run(["resolve", "--take", "before", "--all"]);
    assert_eq!(
        take_all.status.code(),
        Some(0),
        "{}",
        text(&take_all.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"top\nbefore a\nbottom\n"
    );
    assert_eq!(
        fs::read(ord.work().join("b.txt")).unwrap(),
        b"top\nbefore b\nbottom\n"
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::File));

    // `--all` when no conflicts remain returns an error.
    let empty_all = ord.run(["resolve", "--take", "current", "--all"]);
    assert_eq!(empty_all.status.code(), Some(1));
    assert!(
        text(&empty_all.stderr).contains("no conflicted paths"),
        "{}",
        text(&empty_all.stderr)
    );

    // Undo restores both conflicts, then `--mark-resolved --all` resolves both from disk.
    let undo_res = ord.run(["undo"]);
    assert_eq!(
        undo_res.status.code(),
        Some(0),
        "{}",
        text(&undo_res.stderr)
    );
    write_work(&ord, "a.txt", b"manual a\n");
    write_work(&ord, "b.txt", b"manual b\n");
    let mark_all = ord.run(["resolve", "--mark-resolved", "--all"]);
    assert_eq!(
        mark_all.status.code(),
        Some(0),
        "{}",
        text(&mark_all.stderr)
    );
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"manual a\n");
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), b"manual b\n");
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_launches_custom_mergetool_records_result_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-tool-success");
    create_two_text_conflicts(&ord);

    let tool_dir = TestDir::new("resolve-tool-script");
    let record_file = tool_dir.path().join("seen_tmpdir.txt");
    let script = tool_dir.path().join("fake-merge.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\nbase=\"$1\"\ncurrent=\"$2\"\nother=\"$3\"\noutput=\"$4\"\n\
             test -f \"$base\" && test -f \"$current\" && test -f \"$other\" && test -f \"$output\"\n\
             dirname \"$output\" > '{}'\n\
             printf 'merged-by-tool\\n' > \"$output\"\n",
            record_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let out = ord
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"merged-by-tool\n"
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::Conflict));

    // Verify temporary merge directory was cleaned up.
    let tmp_dir = fs::read_to_string(&record_file).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir.trim()).exists(),
        "temp dir still exists: {tmp_dir}"
    );

    // `--tool custom --all` resolves remaining conflict `b.txt`.
    let out_all = ord
        .command(["resolve", "--tool", "custom", "--all"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out_all.status.code(), Some(0), "{}", text(&out_all.stderr));
    assert_eq!(
        fs::read(ord.work().join("b.txt")).unwrap(),
        b"merged-by-tool\n"
    );
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_aborts_on_nonzero_exit_or_remaining_markers_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-tool-failure");
    create_two_text_conflicts(&ord);
    let orig_a = fs::read(ord.work().join("a.txt")).unwrap();

    let tool_dir = TestDir::new("resolve-tool-fail-scripts");
    let record_fail = tool_dir.path().join("fail_tmpdir.txt");
    let fail_script = tool_dir.path().join("fail-merge.sh");
    fs::write(
        &fail_script,
        format!(
            "#!/bin/sh\ndirname \"$4\" > '{}'\nprintf 'partial\\n' > \"$4\"\nexit 1\n",
            record_fail.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fail_script, fs::Permissions::from_mode(0o755)).unwrap();

    // Non-zero exit must leave conflict intact and clean up temp dir.
    let fail_tpl = format!("{} $BASE $LOCAL $REMOTE $MERGED", fail_script.display());
    let out_fail = ord
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &fail_tpl)
        .output()
        .unwrap();
    assert_eq!(out_fail.status.code(), Some(1));
    assert!(
        text(&out_fail.stderr).contains("exit status 1"),
        "{}",
        text(&out_fail.stderr)
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::Conflict));
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), orig_a);
    let tmp_dir = fs::read_to_string(&record_fail).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir.trim()).exists(),
        "temp dir not cleaned up on failure: {tmp_dir}"
    );

    // Exit 0 without removing conflict markers must abort and clean up temp dir.
    let record_markers = tool_dir.path().join("markers_tmpdir.txt");
    let noop_script = tool_dir.path().join("noop-merge.sh");
    fs::write(
        &noop_script,
        format!(
            "#!/bin/sh\ndirname \"$4\" > '{}'\nexit 0\n",
            record_markers.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&noop_script, fs::Permissions::from_mode(0o755)).unwrap();

    let noop_tpl = format!("{} $BASE $LOCAL $REMOTE $MERGED", noop_script.display());
    let out_markers = ord
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &noop_tpl)
        .output()
        .unwrap();
    assert_eq!(out_markers.status.code(), Some(1));
    assert!(
        text(&out_markers.stderr).contains("unresolved conflict markers"),
        "{}",
        text(&out_markers.stderr)
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::Conflict));
    let tmp_dir2 = fs::read_to_string(&record_markers).unwrap();
    assert!(
        !std::path::Path::new(tmp_dir2.trim()).exists(),
        "temp dir not cleaned up on remaining markers: {tmp_dir2}"
    );
}

fn prepend_to_path(dir: &std::path::Path) -> std::ffi::OsString {
    let mut entries = vec![dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).unwrap()
}

#[test]
fn resolve_tool_code_preset_launches_shim_on_path() {
    let sor = OrdHarness::shared("resolve-tool-code-shim");
    create_two_text_conflicts(&sor);

    let bin_dir = TestDir::new("resolve-tool-code-bin");
    #[cfg(windows)]
    {
        // Include an extensionless POSIX sibling script (matching VS Code's
        // Windows install layout) to ensure PATHEXT selects `code.cmd`.
        fs::write(bin_dir.path().join("code"), "#!/bin/sh\nexit 99\n").unwrap();
        fs::write(
            bin_dir.path().join("code.cmd"),
            "@echo off\r\n\
             if not \"%~1\"==\"--wait\" exit /b 2\r\n\
             if not \"%~2\"==\"--merge\" exit /b 3\r\n\
             if not exist \"%~3\" exit /b 4\r\n\
             if not exist \"%~4\" exit /b 5\r\n\
             if not exist \"%~5\" exit /b 6\r\n\
             if not exist \"%~6\" exit /b 7\r\n\
             > \"%~6\" echo merged-by-code-shim\r\n",
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;

        let script = bin_dir.path().join("code");
        fs::write(
            &script,
            "#!/bin/sh\nset -e\n\
             test \"$1\" = \"--wait\"\n\
             test \"$2\" = \"--merge\"\n\
             test -f \"$3\" && test -f \"$4\" && test -f \"$5\" && test -f \"$6\"\n\
             printf 'merged-by-code-shim\\n' > \"$6\"\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let out = sor
        .command(["resolve", "--tool", "code", "a.txt"])
        .env("PATH", prepend_to_path(bin_dir.path()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let resolved = fs::read_to_string(sor.work().join("a.txt")).unwrap();
    assert_eq!(resolved.trim(), "merged-by-code-shim");
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_tool_custom_extensionless_mergetool_launches_shim() {
    let sor = OrdHarness::shared("resolve-tool-custom-shim");
    create_two_text_conflicts(&sor);

    let bin_dir = TestDir::new("resolve-tool-custom-bin");
    #[cfg(windows)]
    {
        fs::write(
            bin_dir.path().join("my-merge.cmd"),
            "@echo off\r\n\
             if not exist \"%~1\" exit /b 2\r\n\
             if not exist \"%~2\" exit /b 3\r\n\
             if not exist \"%~3\" exit /b 4\r\n\
             if not exist \"%~4\" exit /b 5\r\n\
             > \"%~4\" echo merged-by-custom-shim\r\n",
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;

        let script = bin_dir.path().join("my-merge");
        fs::write(
            &script,
            "#!/bin/sh\nset -e\n\
             test -f \"$1\" && test -f \"$2\" && test -f \"$3\" && test -f \"$4\"\n\
             printf 'merged-by-custom-shim\\n' > \"$4\"\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 1. Bare extensionless shim name resolved via PATH/PATHEXT.
    let out_bare = sor
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("PATH", prepend_to_path(bin_dir.path()))
        .env("ORD_MERGETOOL", "my-merge $BASE $LOCAL $REMOTE $MERGED")
        .output()
        .unwrap();
    assert_eq!(
        out_bare.status.code(),
        Some(0),
        "{}",
        text(&out_bare.stderr)
    );
    let resolved_a = fs::read_to_string(sor.work().join("a.txt")).unwrap();
    assert_eq!(resolved_a.trim(), "merged-by-custom-shim");
    assert_eq!(root_entry_kind(&sor, b"a.txt"), Some(EntryKind::File));

    // 2. Explicit extensionless path resolved via PATHEXT on Windows.
    let explicit_path = bin_dir.path().join("my-merge");
    let explicit_template = format!("'{}' $BASE $LOCAL $REMOTE $MERGED", explicit_path.display());
    let out_explicit = sor
        .command(["resolve", "--tool", "custom", "b.txt"])
        .env("ORD_MERGETOOL", &explicit_template)
        .output()
        .unwrap();
    assert_eq!(
        out_explicit.status.code(),
        Some(0),
        "{}",
        text(&out_explicit.stderr)
    );
    let resolved_b = fs::read_to_string(sor.work().join("b.txt")).unwrap();
    assert_eq!(resolved_b.trim(), "merged-by-custom-shim");
    assert_eq!(root_entry_kind(&sor, b"b.txt"), Some(EntryKind::File));

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_tool_rejects_non_text_conflicts_with_actionable_error() {
    let ord = OrdHarness::shared("resolve-tool-nontext");
    init_repo(&ord);
    write_work(&ord, "blob.bin", b"\x00before");
    write_work(&ord, "gone.bin", b"\x00v1");
    write_work(&ord, "item", b"before file\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&ord, [0x92; 16], || {
        write_work(&ord, "blob.bin", b"\x00after");
        write_work(&ord, "gone.bin", b"\x00v2");
        fs::remove_file(ord.work().join("item")).unwrap();
        write_work(&ord, "item/a.txt", b"agent dir\n");
    });
    write_work(&ord, "blob.bin", b"\x00current");
    fs::remove_file(ord.work().join("gone.bin")).unwrap();
    write_work(&ord, "item/a.txt", b"device dir\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    for (path, expected_kind) in [
        ("blob.bin", "binary"),
        ("gone.bin", "absent"),
        ("item", "directory"),
    ] {
        let out = ord.run(["resolve", "--tool", "vimdiff", path]);
        assert_eq!(out.status.code(), Some(1), "path={path}");
        let err = text(&out.stderr);
        assert!(err.contains(expected_kind), "path={path}: {err}");
        assert!(err.contains("--take"), "path={path}: {err}");
        assert!(err.contains("--extract"), "path={path}: {err}");
    }
}

#[test]
fn text_conflict_edit_then_mark_resolved_and_marker_guard() {
    let ord = OrdHarness::shared("resolve-text-mark");
    init_repo(&ord);
    write_work(&ord, "notes.txt", b"before\n");
    write_work(&ord, "unrelated.txt", b"initial\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x71; 16], || {
        write_work(&ord, "notes.txt", b"after\n");
    });

    write_work(&ord, "notes.txt", b"current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    let undo_out = text(&undo.stdout);
    assert!(
        undo_out.contains("ord resolve --mark-resolved"),
        "{undo_out}"
    );
    assert!(undo_out.contains("ord resolve --take"), "{undo_out}");

    // Untouched text conflict is not flagged as modified on disk.
    let list_untouched = ord.run(["resolve", "--list"]);
    assert_eq!(
        list_untouched.status.code(),
        Some(0),
        "{}",
        text(&list_untouched.stderr)
    );
    let list_untouched_out = text(&list_untouched.stdout);
    assert!(
        list_untouched_out.contains("notes.txt [text]\n"),
        "{list_untouched_out}"
    );
    assert!(
        !list_untouched_out.contains("modified on disk"),
        "{list_untouched_out}"
    );

    // Modify an unrelated file on disk, then attempt `--mark-resolved` on the untouched
    // text conflict: must fail with actionable error and record zero operations.
    write_work(&ord, "unrelated.txt", b"unrelated edit\n");
    let ops_before_refusal = op_count(&ord);
    let refused_untouched = ord.run(["resolve", "--mark-resolved", "notes.txt"]);
    assert_eq!(refused_untouched.status.code(), Some(1));
    let err = text(&refused_untouched.stderr);
    assert!(err.contains("conflict markers"), "{err}");
    assert!(err.contains("--allow-markers"), "{err}");
    assert!(!err.contains("recorded operation"), "{err}");
    assert!(!err.contains("ord undo"), "{err}");
    assert_eq!(op_count(&ord), ops_before_refusal);

    // Partially edit `notes.txt` leaving a single marker line: still refused with no op recorded.
    write_work(&ord, "notes.txt", b"partial\n=======\nstill conflicted\n");
    let refused_partial = ord.run(["resolve", "--mark-resolved", "notes.txt"]);
    assert_eq!(refused_partial.status.code(), Some(1));
    assert!(text(&refused_partial.stderr).contains("conflict markers"));
    assert_eq!(op_count(&ord), ops_before_refusal);

    // Cleanly edit `notes.txt` to remove all markers, then run `--mark-resolved`:
    // succeeds, records edited content, and preserves unrelated edits.
    write_work(&ord, "notes.txt", b"manually resolved\n");
    let mark = ord.run(["resolve", "--mark-resolved", "notes.txt"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert_eq!(
        fs::read(ord.work().join("notes.txt")).unwrap(),
        b"manually resolved\n"
    );
    assert_eq!(
        fs::read(ord.work().join("unrelated.txt")).unwrap(),
        b"unrelated edit\n"
    );
    assert_eq!(root_entry_kind(&ord, b"notes.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn text_conflict_mark_resolved_allow_markers_override() {
    let ord = OrdHarness::shared("resolve-allow-markers");
    init_repo(&ord);
    write_work(&ord, "doc.md", b"before\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x72; 16], || {
        write_work(&ord, "doc.md", b"after\n");
    });

    write_work(&ord, "doc.md", b"current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // File intentionally contains a marker-like separator line.
    write_work(&ord, "doc.md", b"example:\n=======\nend\n");
    let refused = ord.run(["resolve", "--mark-resolved", "doc.md"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("--allow-markers"));

    let allowed = ord.run(["resolve", "--mark-resolved", "--allow-markers", "doc.md"]);
    assert_eq!(allowed.status.code(), Some(0), "{}", text(&allowed.stderr));
    assert_eq!(
        fs::read(ord.work().join("doc.md")).unwrap(),
        b"example:\n=======\nend\n"
    );
    assert_eq!(root_entry_kind(&ord, b"doc.md"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn text_conflict_edit_then_take_restores_selected_side_and_preserves_unrelated_edits() {
    let ord = OrdHarness::shared("resolve-edit-take");
    init_repo(&ord);
    write_work(&ord, "doc.txt", b"before\n");
    write_work(&ord, "other.txt", b"initial\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x73; 16], || {
        write_work(&ord, "doc.txt", b"after\n");
    });

    write_work(&ord, "doc.txt", b"current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // User starts editing `doc.txt`, also edits unrelated `other.txt`, then abandons
    // the manual edit in favor of `--take before`.
    write_work(&ord, "doc.txt", b"abandoned manual edit\n");
    write_work(&ord, "other.txt", b"keep this unrelated edit\n");

    let take = ord.run(["resolve", "--take", "before", "doc.txt"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    assert_eq!(fs::read(ord.work().join("doc.txt")).unwrap(), b"before\n");
    assert_eq!(
        fs::read(ord.work().join("other.txt")).unwrap(),
        b"keep this unrelated edit\n"
    );
    assert_eq!(root_entry_kind(&ord, b"doc.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_non_conflicted_path_with_dirty_wc_fails_without_recording_snapshot() {
    let ord = OrdHarness::shared("resolve-invalid-dirty");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"before\n");
    write_work(&ord, "clean.txt", b"initial\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x74; 16], || {
        write_work(&ord, "a.txt", b"after\n");
    });

    write_work(&ord, "a.txt", b"current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Dirty both the conflicted file and the non-conflicted file.
    write_work(&ord, "a.txt", b"edited conflict\n");
    write_work(&ord, "clean.txt", b"dirty clean\n");
    let ops_before = op_count(&ord);
    let tree_before = working_tree_id(&ord);

    for args in [
        &["resolve", "--mark-resolved", "clean.txt"][..],
        &["resolve", "--take", "current", "clean.txt"][..],
    ] {
        let bad = ord.run(args.iter().copied());
        assert_eq!(bad.status.code(), Some(1));
        let stderr = text(&bad.stderr);
        assert!(stderr.contains("clean.txt is not conflicted"), "{stderr}");
        assert!(stderr.contains("a.txt"), "{stderr}");
        assert!(!stderr.contains("recorded operation"), "{stderr}");
        assert!(!stderr.contains("ord undo"), "{stderr}");
        assert_eq!(op_count(&ord), ops_before);
        assert_eq!(working_tree_id(&ord), tree_before);
    }
}

#[test]
fn resolve_list_flags_only_edited_conflicts_and_remains_read_only() {
    let ord = OrdHarness::shared("resolve-list-modified");
    init_repo(&ord);
    write_work(&ord, "first.txt", b"before1\n");
    write_work(&ord, "second.txt", b"before2\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x75; 16], || {
        write_work(&ord, "first.txt", b"after1\n");
        write_work(&ord, "second.txt", b"after2\n");
    });

    write_work(&ord, "first.txt", b"current1\n");
    write_work(&ord, "second.txt", b"current2\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Edit only `first.txt` on disk.
    write_work(&ord, "first.txt", b"edited on disk\n");
    let ops_before = op_count(&ord);
    let tree_before = working_tree_id(&ord);

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    let out = text(&list.stdout);
    assert!(out.contains("first.txt [text] (modified on disk)"), "{out}");
    assert!(out.contains("second.txt [text]\n"), "{out}");
    assert!(
        !out.contains("second.txt [text] (modified on disk)"),
        "{out}"
    );
    assert_eq!(op_count(&ord), ops_before);
    assert_eq!(working_tree_id(&ord), tree_before);
}

#[test]
fn binary_conflict_mark_resolved_skips_text_marker_guard() {
    let ord = OrdHarness::shared("resolve-binary-markers");
    init_repo(&ord);
    write_work(&ord, "bin.dat", b"\x00before");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x76; 16], || {
        write_work(&ord, "bin.dat", b"\x00after");
    });

    write_work(&ord, "bin.dat", b"\x00<<<<<<< current\n=======\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let mark = ord.run(["resolve", "--mark-resolved", "bin.dat"]);
    assert_eq!(mark.status.code(), Some(0), "{}", text(&mark.stderr));
    assert_eq!(
        fs::read(ord.work().join("bin.dat")).unwrap(),
        b"\x00<<<<<<< current\n=======\n"
    );
    assert_eq!(root_entry_kind(&ord, b"bin.dat"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn text_conflict_edit_then_save_auto_resolution_still_works() {
    let ord = OrdHarness::shared("resolve-edit-save");
    init_repo(&ord);
    write_work(&ord, "auto.txt", b"before\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&ord, [0x77; 16], || {
        write_work(&ord, "auto.txt", b"after\n");
    });

    write_work(&ord, "auto.txt", b"current\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Edit conflict file and run `ord save` directly (Requirement 8.10).
    write_work(&ord, "auto.txt", b"resolved via save\n");
    let save = ord.run(["save", "-m", "resolve conflict via save"]);
    assert_eq!(save.status.code(), Some(0), "{}", text(&save.stderr));
    assert_eq!(root_entry_kind(&ord, b"auto.txt"), Some(EntryKind::File));

    let list = ord.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), "no conflicts\n");

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_releases_lock_so_concurrent_commands_succeed() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let ord = OrdHarness::shared("resolve-tool-concurrent-lock");
    create_two_text_conflicts(&ord);

    let tool_dir = TestDir::new("resolve-tool-lock-script");
    let ready_file = tool_dir.path().join("ready");
    let proceed_file = tool_dir.path().join("proceed");
    let script = tool_dir.path().join("pause-merge.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\ntouch '{}'\ni=0\nwhile [ ! -f '{}' ] && [ \"$i\" -lt 200 ]; do\n  sleep 0.05\n  i=$((i + 1))\ndone\ntest -f '{}'\nprintf 'merged-concurrent\\n' > \"$4\"\n",
            ready_file.display(),
            proceed_file.display(),
            proceed_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let mut child = ord
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for merge tool script to start"
        );
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "merge tool exited early ({status}): stdout={}, stderr={}",
                text(&out.stdout),
                text(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Concurrent read and write commands must succeed immediately while the merge tool is open.
    for args in [
        vec!["log"],
        vec!["status"],
        vec!["who"],
        vec!["verify"],
        vec!["resolve", "--list"],
    ] {
        let out = ord.run(args.clone());
        assert_eq!(
            out.status.code(),
            Some(0),
            "concurrent `ord {}` failed: {}",
            args.join(" "),
            text(&out.stderr)
        );
        assert!(
            !text(&out.stderr).contains("locked"),
            "concurrent `ord {}` hit lock error: {}",
            args.join(" "),
            text(&out.stderr)
        );
    }

    fs::write(&proceed_file, b"go").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"merged-concurrent\n"
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::Conflict));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_multi_file_abort_preserves_earlier_committed_resolutions() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-tool-multi-abort");
    create_two_text_conflicts(&ord);
    let orig_b = fs::read(ord.work().join("b.txt")).unwrap();
    let ops_before = op_count(&ord);

    let tool_dir = TestDir::new("resolve-tool-abort-script");
    let marker_file = tool_dir.path().join("first_done");
    let script = tool_dir.path().join("abort-second.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\nif [ ! -f '{}' ]; then\n  touch '{}'\n  printf 'resolved-first\\n' > \"$4\"\n  exit 0\nfi\nexit 1\n",
            marker_file.display(),
            marker_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let out = ord
        .command(["resolve", "--tool", "custom", "--all"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));

    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(stdout.contains("[1/2]"), "{stdout}");
    assert!(stdout.contains("[2/2]"), "{stdout}");
    assert!(stdout.contains("resolved a.txt"), "{stdout}");
    assert!(
        stdout.contains("saved 1 resolved file(s): a.txt"),
        "{stdout}"
    );
    assert!(
        stdout.contains("remaining conflict(s) (1): b.txt"),
        "{stdout}"
    );
    assert!(stderr.contains("exit status 1"), "{stderr}");

    // First file is committed on disk and in the operation log; second stays conflicted.
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"resolved-first\n"
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::Conflict));
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), orig_b);
    assert!(op_count(&ord) > ops_before);

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));

    // Undoing the per-file commit cleanly restores the first conflict.
    let undo = ord.run(["undo"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::Conflict));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::Conflict));

    let verify_after_undo = ord.run(["verify"]);
    assert_eq!(
        verify_after_undo.status.code(),
        Some(0),
        "{}",
        text(&verify_after_undo.stderr)
    );
}

#[test]
fn resolve_tool_preflight_rejects_unknown_tool_and_non_text_on_dirty_tree_without_snapshotting() {
    let ord = OrdHarness::shared("resolve-tool-preflight");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"before\n");
    write_work(&ord, "blob.bin", b"\x00before");
    write_work(&ord, "dirty.txt", b"clean\n");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&ord, [0x93; 16], || {
        write_work(&ord, "a.txt", b"after\n");
        write_work(&ord, "blob.bin", b"\x00after");
    });
    write_work(&ord, "a.txt", b"current\n");
    write_work(&ord, "blob.bin", b"\x00current");
    with_write_repo(&ord, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = ord.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Dirty an unrelated file on disk before testing preflight rejections.
    write_work(&ord, "dirty.txt", b"uncommitted edit\n");
    let ops_before = op_count(&ord);

    // Unknown tool name must fail even when $ORD_MERGETOOL is set, recording no snapshot.
    let unknown = ord
        .command(["resolve", "--tool", "unknown_name", "a.txt"])
        .env("ORD_MERGETOOL", "mymerge $BASE $LOCAL $REMOTE $MERGED")
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(1));
    let unknown_err = text(&unknown.stderr);
    assert!(
        unknown_err.contains("unknown merge tool 'unknown_name'"),
        "{unknown_err}"
    );
    assert!(!unknown_err.contains("recorded operation"), "{unknown_err}");
    assert_eq!(op_count(&ord), ops_before);

    // Explicit `custom` and `env` without $ORD_MERGETOOL must fail with zero ops recorded.
    for selector in ["custom", "env"] {
        let missing_env = ord
            .command(["resolve", "--tool", selector, "a.txt"])
            .env_remove("ORD_MERGETOOL")
            .output()
            .unwrap();
        assert_eq!(missing_env.status.code(), Some(1));
        let err = text(&missing_env.stderr);
        assert!(err.contains("ORD_MERGETOOL"), "{err}");
        assert!(!err.contains("recorded operation"), "{err}");
        assert_eq!(op_count(&ord), ops_before);
    }

    // Non-text conflict on a dirty working copy must fail before snapshotting (no RecordedThenFailed).
    let binary = ord.run(["resolve", "--tool", "vimdiff", "blob.bin"]);
    assert_eq!(binary.status.code(), Some(1));
    let binary_err = text(&binary.stderr);
    assert!(binary_err.contains("binary"), "{binary_err}");
    assert!(!binary_err.contains("recorded operation"), "{binary_err}");
    assert!(!binary_err.contains("ord undo"), "{binary_err}");
    assert_eq!(op_count(&ord), ops_before);

    assert_eq!(
        fs::read(ord.work().join("dirty.txt")).unwrap(),
        b"uncommitted edit\n"
    );
}

#[cfg(unix)]
#[test]
fn resolve_tool_preserves_prior_manual_on_disk_edits_and_includes_filename_stem() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-tool-manual-edits");
    create_two_text_conflicts(&ord);

    // User makes partial manual edits to `a.txt` on disk before launching a merge tool.
    write_work(&ord, "a.txt", b"partial manual edit\n");

    let tool_dir = TestDir::new("resolve-tool-manual-script");
    let captured_initial = tool_dir.path().join("initial_output.txt");
    let captured_names = tool_dir.path().join("temp_names.txt");
    let script = tool_dir.path().join("inspect-merge.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\ncp \"$4\" '{}'\nprintf '%s\\n%s\\n%s\\n%s\\n' \"$(basename \"$1\")\" \"$(basename \"$2\")\" \"$(basename \"$3\")\" \"$(basename \"$4\")\" > '{}'\nprintf 'final-after-manual\\n' > \"$4\"\n",
            captured_initial.display(),
            captured_names.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let out = ord
        .command(["resolve", "--tool", "env", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    // Initial output file passed to merge tool must contain the user's on-disk edits.
    assert_eq!(
        fs::read(&captured_initial).unwrap(),
        b"partial manual edit\n"
    );

    // Temporary merge filenames must include the sanitized filename stem.
    let names = fs::read_to_string(&captured_names).unwrap();
    let lines: Vec<&str> = names.lines().collect();
    assert_eq!(
        lines,
        vec!["a.base.txt", "a.current.txt", "a.other.txt", "a.output.txt"]
    );

    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"final-after-manual\n"
    );
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn resolve_tool_refuses_to_overwrite_concurrent_resolution() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let ord = OrdHarness::shared("resolve-tool-concurrent-conflict");
    create_two_text_conflicts(&ord);

    let tool_dir = TestDir::new("resolve-tool-conflict-script");
    let ready_file = tool_dir.path().join("ready");
    let proceed_file = tool_dir.path().join("proceed");
    let script = tool_dir.path().join("pause-conflict.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\ntouch '{}'\ni=0\nwhile [ ! -f '{}' ] && [ \"$i\" -lt 200 ]; do\n  sleep 0.05\n  i=$((i + 1))\ndone\ntest -f '{}'\nprintf 'stale-tool-output\\n' > \"$4\"\n",
            ready_file.display(),
            proceed_file.display(),
            proceed_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let child = ord
        .command(["resolve", "--tool", "custom", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for merge tool script to start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Concurrently resolve `a.txt` with `--take current` while the merge tool is open.
    let take = ord.run(["resolve", "--take", "current", "a.txt"]);
    assert_eq!(take.status.code(), Some(0), "{}", text(&take.stderr));
    let taken_content = fs::read(ord.work().join("a.txt")).unwrap();

    // Let the merge tool exit 0 with stale merged output.
    fs::write(&proceed_file, b"go").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("already resolved or modified by another command"),
        "{stderr}"
    );

    // The concurrent `--take current` resolution must remain intact.
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), taken_content);
    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[test]
fn resolve_list_and_extract_preserve_torn_tail_and_warn() {
    let ord = OrdHarness::shared("resolve-read-only-torn-tail");
    create_two_text_conflicts(&ord);

    let repo_dir = ord.work().join(".ord");
    let oplog_path = repo_dir.join("oplog");
    let mut torn = fs::read(&oplog_path).unwrap();
    let tail: Vec<u8> = torn.iter().take(40).copied().collect();
    torn.extend_from_slice(&tail);
    fs::write(&oplog_path, &torn).unwrap();

    let dir_entries = || {
        let mut names: Vec<String> = fs::read_dir(&repo_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let before_entries = dir_entries();

    let list_out = ord.run(["resolve", "--list"]);
    assert_eq!(
        list_out.status.code(),
        Some(0),
        "stderr: {}",
        text(&list_out.stderr)
    );
    let list_stdout = text(&list_out.stdout);
    assert!(list_stdout.contains("a.txt"), "{list_stdout}");
    assert!(list_stdout.contains("b.txt"), "{list_stdout}");
    let list_stderr = text(&list_out.stderr);
    assert!(
        list_stderr.contains("warning: the operation log ends in 40 bytes"),
        "{list_stderr}"
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), torn);
    assert_eq!(dir_entries(), before_entries);

    let extract_dir = TestDir::new("resolve-extract-torn-tail");
    let dest = extract_dir.path().join("extracted-a.txt");
    let extract_out = ord.run([
        "resolve",
        "--extract",
        dest.to_str().unwrap(),
        "--side",
        "current",
        "a.txt",
    ]);
    assert_eq!(
        extract_out.status.code(),
        Some(0),
        "stderr: {}",
        text(&extract_out.stderr)
    );
    let extract_stderr = text(&extract_out.stderr);
    assert!(
        extract_stderr.contains("warning: the operation log ends in 40 bytes"),
        "{extract_stderr}"
    );
    assert!(dest.is_file());
    assert_eq!(fs::read(&oplog_path).unwrap(), torn);
    assert_eq!(dir_entries(), before_entries);
}

#[test]
fn bare_resolve_non_tty_falls_back_to_list_with_hunk_counts_and_show_previews() {
    let sor = OrdHarness::shared("resolve-bare-and-show");
    init_repo(&sor);

    let before = b"l1\nl2\nl3\nl4\nl5\nhunk1_before\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_before\nl17\nl18\nl19\nl20\n";
    let after = b"l1\nl2\nl3\nl4\nl5\nhunk1_after\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_after\nl17\nl18\nl19\nl20\n";
    let current = b"l1\nl2\nl3\nl4\nl5\nhunk1_current\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_current\nl17\nl18\nl19\nl20\n";

    write_work(&sor, "multi.txt", before);
    write_work(&sor, "bin.dat", b"\x00before");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x77; 16], || {
        write_work(&sor, "multi.txt", after);
        write_work(&sor, "bin.dat", b"\x00after");
    });

    write_work(&sor, "multi.txt", current);
    write_work(&sor, "bin.dat", b"\x00current");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    // Bare `ord resolve` off a TTY prints the conflict list with hunk counts and exits 0.
    let bare = sor.run(["resolve"]);
    assert_eq!(bare.status.code(), Some(0), "{}", text(&bare.stderr));
    let bare_out = text(&bare.stdout);
    assert!(bare_out.contains("multi.txt [text]"), "{bare_out}");
    assert!(
        bare_out.contains("hunks:   2 conflicting hunks"),
        "{bare_out}"
    );
    assert!(bare_out.contains("bin.dat [binary]"), "{bare_out}");

    // `ord resolve --list` matches the enriched list output.
    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0), "{}", text(&list.stderr));
    assert_eq!(text(&list.stdout), bare_out);

    // `ord resolve --show multi.txt` prints bounded diff3 hunks with omitted distant context.
    let show_text = sor.run(["resolve", "--show", "multi.txt"]);
    assert_eq!(
        show_text.status.code(),
        Some(0),
        "{}",
        text(&show_text.stderr)
    );
    let show_out = text(&show_text.stdout);
    assert!(
        show_out.contains("=== multi.txt [text, 2 hunks] ==="),
        "{show_out}"
    );
    assert!(show_out.contains("<<<<<<< current\n"), "{show_out}");
    assert!(show_out.contains("hunk1_current\n"), "{show_out}");
    assert!(show_out.contains("hunk2_current\n"), "{show_out}");
    assert!(show_out.contains("...\n"), "{show_out}");
    assert!(!show_out.contains("l1\n"), "{show_out}");

    // `ord resolve --show bin.dat` prints a clear non-text summary.
    let show_bin = sor.run(["resolve", "--show", "bin.dat"]);
    assert_eq!(
        show_bin.status.code(),
        Some(0),
        "{}",
        text(&show_bin.stderr)
    );
    let show_bin_out = text(&show_bin.stdout);
    assert!(
        show_bin_out.contains("binary conflict: inline text preview unavailable"),
        "{show_bin_out}"
    );
    assert!(
        show_bin_out.contains("current: file (8 bytes)"),
        "{show_bin_out}"
    );

    // `ord resolve --show --all` shows both conflicts.
    let show_all = sor.run(["resolve", "--show", "--all"]);
    assert_eq!(
        show_all.status.code(),
        Some(0),
        "{}",
        text(&show_all.stderr)
    );
    let show_all_out = text(&show_all.stdout);
    assert!(
        show_all_out.contains("=== bin.dat [binary] ==="),
        "{show_all_out}"
    );
    assert!(
        show_all_out.contains("=== multi.txt [text, 2 hunks] ==="),
        "{show_all_out}"
    );
}

#[test]
fn resolve_take_prints_origin_accurate_labels_for_merge_rebase_and_undo_run() {
    // 1. Undo-run conflict: `--take ours` prints `took current`.
    let sor_undo = OrdHarness::shared("resolve-origin-undo");
    init_repo(&sor_undo);
    write_work(&sor_undo, "u.txt", b"before\n");
    with_write_repo(&sor_undo, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let run_hex = record_agent_run(&sor_undo, [0x88; 16], || {
        write_work(&sor_undo, "u.txt", b"after\n");
    });
    write_work(&sor_undo, "u.txt", b"current\n");
    with_write_repo(&sor_undo, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });
    let undo = sor_undo.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let take_undo = sor_undo.run(["resolve", "--take", "ours", "u.txt"]);
    assert_eq!(
        take_undo.status.code(),
        Some(0),
        "{}",
        text(&take_undo.stderr)
    );
    assert!(
        text(&take_undo.stdout).contains("resolved u.txt (took current)"),
        "{}",
        text(&take_undo.stdout)
    );

    // 2. Merge and rebase conflicts: `--take ours` prints `took ours`, and
    //    `--show` uses origin-specific diff3 markers.
    let sor_mr = OrdHarness::shared("resolve-origin-merge-rebase");
    init_repo(&sor_mr);
    with_write_repo(&sor_mr, |repo, idx, device| {
        use pqvcs_kernel::chunk::{store_file, ChunkerParams};
        use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, TreeEntry};
        let alg = repo.config().hash;
        let put = |b: &[u8]| store_file(repo.store(), alg, b, &ChunkerParams::default()).unwrap();

        let merge_conflict = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::File, put(b"ours_m\n")),
            base: ConflictSide::entry(EntryKind::File, put(b"base_m\n")),
            other: ConflictSide::entry(EntryKind::File, put(b"theirs_m\n")),
        };
        let rebase_conflict = Conflict {
            origin: ConflictOrigin::Rebase,
            current: ConflictSide::entry(EntryKind::File, put(b"ours_r\n")),
            base: ConflictSide::entry(EntryKind::File, put(b"base_r\n")),
            other: ConflictSide::entry(EntryKind::File, put(b"theirs_r\n")),
        };
        let merge_id = repo.store().put(&merge_conflict.encode().unwrap()).unwrap();
        let rebase_id = repo
            .store()
            .put(&rebase_conflict.encode().unwrap())
            .unwrap();

        let tree = Tree::new(vec![
            TreeEntry {
                name: b"m.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: merge_id,
            },
            TreeEntry {
                name: b"r.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: rebase_id,
            },
        ])
        .unwrap();
        let tree_id = repo.store().put(&tree.encode().unwrap()).unwrap();
        let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree: tree_id.clone(),
            description: vec![],
            time: SystemClock.now(),
        };
        let rev = repo.store().put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), vec![]).unwrap();
        record(repo, idx, device, op_type::RESTORE, &view, &[rev], None).unwrap();
        pqvcs_cli::wc::checkout::checkout(repo, idx, device, &empty_tree, &tree_id).unwrap();
    });

    let show_merge = sor_mr.run(["resolve", "--show", "m.txt"]);
    assert_eq!(
        show_merge.status.code(),
        Some(0),
        "{}",
        text(&show_merge.stderr)
    );
    assert!(
        text(&show_merge.stdout).contains("<<<<<<< ours\n"),
        "{}",
        text(&show_merge.stdout)
    );

    let show_rebase = sor_mr.run(["resolve", "--show", "r.txt"]);
    assert_eq!(
        show_rebase.status.code(),
        Some(0),
        "{}",
        text(&show_rebase.stderr)
    );
    assert!(
        text(&show_rebase.stdout).contains("<<<<<<< ours (destination)\n"),
        "{}",
        text(&show_rebase.stdout)
    );

    let take_merge = sor_mr.run(["resolve", "--take", "ours", "m.txt"]);
    assert_eq!(
        take_merge.status.code(),
        Some(0),
        "{}",
        text(&take_merge.stderr)
    );
    assert!(
        text(&take_merge.stdout).contains("resolved m.txt (took ours)"),
        "{}",
        text(&take_merge.stdout)
    );

    let take_rebase = sor_mr.run(["resolve", "--take", "ours", "r.txt"]);
    assert_eq!(
        take_rebase.status.code(),
        Some(0),
        "{}",
        text(&take_rebase.stderr)
    );
    assert!(
        text(&take_rebase.stdout).contains("resolved r.txt (took ours)"),
        "{}",
        text(&take_rebase.stdout)
    );
}

#[cfg(unix)]
#[test]
fn resolve_tool_without_name_uses_config_env_and_path_autodetect() {
    use std::os::unix::fs::PermissionsExt;

    let sor = OrdHarness::shared("resolve-tool-default");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"before a\n");
    write_work(&sor, "b.txt", b"before b\n");
    write_work(&sor, "c.txt", b"before c\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let run_hex = record_agent_run(&sor, [0x99; 16], || {
        write_work(&sor, "a.txt", b"after a\n");
        write_work(&sor, "b.txt", b"after b\n");
        write_work(&sor, "c.txt", b"after c\n");
    });

    write_work(&sor, "a.txt", b"current a\n");
    write_work(&sor, "b.txt", b"current b\n");
    write_work(&sor, "c.txt", b"current c\n");
    with_write_repo(&sor, |repo, idx, device| {
        scan::snapshot(repo, idx, device).unwrap();
    });

    let undo = sor.run(["undo", "--run", &run_hex, "--yes"]);
    assert_eq!(undo.status.code(), Some(0), "{}", text(&undo.stderr));

    let tool_dir = TestDir::new("resolve-default-tools");
    let custom_script = tool_dir.path().join("my-custom-merge.sh");
    fs::write(
        &custom_script,
        "#!/bin/sh\nset -e\nprintf 'resolved-via-custom\\n' > \"$4\"\n",
    )
    .unwrap();
    fs::set_permissions(&custom_script, fs::Permissions::from_mode(0o755)).unwrap();

    // Fake `meld` in PATH: meld receives `--auto-merge cur base other --output <out>` ($6).
    let fake_meld = tool_dir.path().join("meld");
    fs::write(
        &fake_meld,
        "#!/bin/sh\nset -e\nprintf 'resolved-via-path-meld\\n' > \"$6\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_meld, fs::Permissions::from_mode(0o755)).unwrap();

    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", custom_script.display());

    // 1. Configured `mergetool = custom` + $ORD_MERGETOOL with omitted tool name.
    let set = sor.run(["config", "set", "mergetool", "custom"]);
    assert_eq!(set.status.code(), Some(0), "{}", text(&set.stderr));
    let out_a = sor
        .command(["resolve", "--tool", "a.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out_a.status.code(), Some(0), "{}", text(&out_a.stderr));
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"resolved-via-custom\n"
    );

    // 2. Unset config -> falls back to $ORD_MERGETOOL.
    let unset = sor.run(["config", "unset", "mergetool"]);
    assert_eq!(unset.status.code(), Some(0), "{}", text(&unset.stderr));
    let out_b = sor
        .command(["resolve", "--tool", "b.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert_eq!(out_b.status.code(), Some(0), "{}", text(&out_b.stderr));
    assert_eq!(
        fs::read(sor.work().join("b.txt")).unwrap(),
        b"resolved-via-custom\n"
    );

    // 3. No config, no $ORD_MERGETOOL -> auto-detects `meld` in PATH.
    let out_c = sor
        .command(["resolve", "--tool", "c.txt"])
        .env_remove("ORD_MERGETOOL")
        .env("PATH", tool_dir.path())
        .output()
        .unwrap();
    assert_eq!(out_c.status.code(), Some(0), "{}", text(&out_c.stderr));
    assert_eq!(
        fs::read(sor.work().join("c.txt")).unwrap(),
        b"resolved-via-path-meld\n"
    );

    let verify = sor.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(unix)]
#[test]
fn mark_resolved_unix_checks_owner_exec_bit_0610_and_0700() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("resolve-unix-exec-bit");
    create_two_text_conflicts(&ord);

    let file_a = ord.work().join("a.txt");
    fs::write(&file_a, b"resolved-a\n").unwrap();
    fs::set_permissions(&file_a, fs::Permissions::from_mode(0o610)).unwrap();

    let file_b = ord.work().join("b.txt");
    fs::write(&file_b, b"resolved-b\n").unwrap();
    fs::set_permissions(&file_b, fs::Permissions::from_mode(0o700)).unwrap();

    let out = ord.run(["resolve", "--mark-resolved", "--all"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    assert_eq!(root_entry_kind(&ord, b"a.txt"), Some(EntryKind::File));
    assert_eq!(root_entry_kind(&ord, b"b.txt"), Some(EntryKind::Executable));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));
}

#[cfg(not(unix))]
#[test]
fn mark_resolved_non_unix_preserves_executable_and_symlink_and_refuses_mixed() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide, TreeEntry};

    let ord = OrdHarness::shared("resolve-non-unix-kinds");
    init_repo(&ord);

    with_write_repo(&ord, |repo, idx, signer| {
        let store = repo.store();
        let alg = repo.config().hash;
        let params = ChunkerParams::default();

        let script_a = store_file(store, alg, b"#!/bin/sh\necho a\n", &params).unwrap();
        let script_b = store_file(store, alg, b"#!/bin/sh\necho b\n", &params).unwrap();
        let exec_conflict = Conflict {
            base: ConflictSide {
                kind: Some(EntryKind::Executable),
                target: Some(script_a.clone()),
            },
            current: ConflictSide {
                kind: Some(EntryKind::Executable),
                target: Some(script_a.clone()),
            },
            other: ConflictSide {
                kind: Some(EntryKind::Executable),
                target: Some(script_b.clone()),
            },
            origin: ConflictOrigin::Merge,
        };
        let exec_conflict_id = store.put(&exec_conflict.encode().unwrap()).unwrap();

        let nested_tree_a = Tree::new(vec![TreeEntry {
            name: b"nested.sh".to_vec(),
            kind: EntryKind::Executable,
            target: script_a.clone(),
        }])
        .unwrap();
        let nested_tree_a_id = store.put(&nested_tree_a.encode().unwrap()).unwrap();
        let nested_tree_b = Tree::new(vec![TreeEntry {
            name: b"nested.sh".to_vec(),
            kind: EntryKind::Executable,
            target: script_b.clone(),
        }])
        .unwrap();
        let nested_tree_b_id = store.put(&nested_tree_b.encode().unwrap()).unwrap();
        let dir_conflict = Conflict {
            base: ConflictSide {
                kind: None,
                target: None,
            },
            current: ConflictSide {
                kind: Some(EntryKind::Directory),
                target: Some(nested_tree_a_id),
            },
            other: ConflictSide {
                kind: Some(EntryKind::Directory),
                target: Some(nested_tree_b_id),
            },
            origin: ConflictOrigin::Merge,
        };
        let dir_conflict_id = store.put(&dir_conflict.encode().unwrap()).unwrap();

        let link_a = store_file(store, alg, b"target-a", &params).unwrap();
        let link_b = store_file(store, alg, b"target-b", &params).unwrap();
        let symlink_conflict = Conflict {
            base: ConflictSide {
                kind: None,
                target: None,
            },
            current: ConflictSide {
                kind: Some(EntryKind::Symlink),
                target: Some(link_a),
            },
            other: ConflictSide {
                kind: Some(EntryKind::Symlink),
                target: Some(link_b),
            },
            origin: ConflictOrigin::Merge,
        };
        let symlink_conflict_id = store.put(&symlink_conflict.encode().unwrap()).unwrap();

        let tree = Tree::new(vec![
            TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Conflict,
                target: dir_conflict_id,
            },
            TreeEntry {
                name: b"link".to_vec(),
                kind: EntryKind::Conflict,
                target: symlink_conflict_id,
            },
            TreeEntry {
                name: b"run.sh".to_vec(),
                kind: EntryKind::Conflict,
                target: exec_conflict_id,
            },
        ])
        .unwrap();
        let tree_id = store.put(&tree.encode().unwrap()).unwrap();
        let view = View::decode(&store.get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let change_id = store.put(&change.encode().unwrap()).unwrap();
        let next_view = View::new(change_id.clone(), view.branches().to_vec()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESTORE,
            &next_view,
            &[change_id],
            None,
        )
        .unwrap();
    });

    write_work(&ord, "run.sh", b"#!/bin/sh\necho resolved\n");
    write_work(&ord, "dir/nested.sh", b"#!/bin/sh\necho nested\n");
    write_work(&ord, "link", b"target-resolved");

    let out = ord.run(["resolve", "--mark-resolved", "run.sh", "dir", "link"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        root_entry_kind(&ord, b"run.sh"),
        Some(EntryKind::Executable)
    );
    assert_eq!(root_entry_kind(&ord, b"link"), Some(EntryKind::Symlink));
    let nested_kind = inspect(&ord, |repo, idx| {
        let root = current_tree(repo, idx);
        let dir_entry = root.get(b"dir").unwrap();
        let dir_tree = Tree::decode(&repo.store().get(&dir_entry.target).unwrap()).unwrap();
        dir_tree.get(b"nested.sh").map(|e| e.kind)
    });
    assert_eq!(nested_kind, Some(EntryKind::Executable));

    let verify = ord.run(["verify"]);
    assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stderr));

    // Isolate the mixed symlink-vs-file conflict in its own repo so the prior
    // `ord resolve --mark-resolved` snapshot does not auto-resolve `mixed`.
    let ord_mixed = OrdHarness::shared("resolve-non-unix-mixed");
    init_repo(&ord_mixed);

    with_write_repo(&ord_mixed, |repo, idx, signer| {
        let store = repo.store();
        let alg = repo.config().hash;
        let params = ChunkerParams::default();

        let link_a = store_file(store, alg, b"target-a", &params).unwrap();
        let link_b = store_file(store, alg, b"target-b", &params).unwrap();
        let mixed_conflict = Conflict {
            base: ConflictSide {
                kind: None,
                target: None,
            },
            current: ConflictSide {
                kind: Some(EntryKind::Symlink),
                target: Some(link_a),
            },
            other: ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(link_b),
            },
            origin: ConflictOrigin::Merge,
        };
        let mixed_conflict_id = store.put(&mixed_conflict.encode().unwrap()).unwrap();

        let tree = Tree::new(vec![TreeEntry {
            name: b"mixed".to_vec(),
            kind: EntryKind::Conflict,
            target: mixed_conflict_id,
        }])
        .unwrap();
        let tree_id = store.put(&tree.encode().unwrap()).unwrap();
        let view = View::decode(&store.get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let change_id = store.put(&change.encode().unwrap()).unwrap();
        let next_view = View::new(change_id.clone(), view.branches().to_vec()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESTORE,
            &next_view,
            &[change_id],
            None,
        )
        .unwrap();
    });

    write_work(&ord_mixed, "mixed", b"plain file");

    let mixed_out = ord_mixed.run(["resolve", "--mark-resolved", "mixed"]);
    assert_ne!(mixed_out.status.code(), Some(0));
    let stderr = text(&mixed_out.stderr);
    assert!(
        stderr.contains("ord resolve --take"),
        "expected ord resolve --take guidance, got: {stderr}"
    );
    assert_eq!(
        root_entry_kind(&ord_mixed, b"mixed"),
        Some(EntryKind::Conflict)
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for seq in chars.by_ref() {
                        if seq.is_ascii_alphabetic() {
                            break;
                        }
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn resolve_all_without_mergetool_and_revision_notice_flag_parity() {
    let sor = OrdHarness::shared("resolve-flag-parity");
    create_two_text_conflicts(&sor);

    // Without a configured merge tool, `ord resolve --all` routes to interactive
    // mode (which off a TTY prints the conflict list and exits 0, matching bare
    // `ord resolve`).
    let bare = sor
        .command(["resolve"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(bare.status.code(), Some(0), "{}", text(&bare.stderr));

    let all_no_tool = sor
        .command(["resolve", "--all"])
        .env_remove("ORD_MERGETOOL")
        .output()
        .unwrap();
    assert_eq!(
        all_no_tool.status.code(),
        Some(0),
        "{}",
        text(&all_no_tool.stderr)
    );
    assert_eq!(text(&all_no_tool.stdout), text(&bare.stdout));

    // `ord resolve -r <REV>` without an action flag prints the conflict list
    // plus an explicit notice explaining interactive mode targets `@`.
    let rev_out = sor.run(["resolve", "-r", "@"]);
    assert_eq!(rev_out.status.code(), Some(0), "{}", text(&rev_out.stderr));
    let rev_stdout = text(&rev_out.stdout);
    assert!(rev_stdout.contains("a.txt [text]"), "{rev_stdout}");
    assert!(rev_stdout.contains("b.txt [text]"), "{rev_stdout}");
    assert!(
        rev_stdout.contains("interactive resolve targets `@` only"),
        "{rev_stdout}"
    );
    assert!(
        rev_stdout.contains("--take")
            && rev_stdout.contains("--show")
            && rev_stdout.contains("--tool"),
        "{rev_stdout}"
    );
}

#[test]
fn resolve_show_styled_and_bounded_multi_sided_parity() {
    use pqvcs_cli::ops::record;
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{
        Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, MultiConflict, Tree, TreeEntry,
        View,
    };
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    let sor = OrdHarness::shared("resolve-show-style-multi");
    init_repo(&sor);

    with_write_repo(&sor, |repo, idx, signer| {
        let store = repo.store();
        let alg = repo.config().hash;
        let put = |b: &[u8]| store_file(store, alg, b, &ChunkerParams::default()).unwrap();

        let make_lines = |prefix: &str, count: usize| -> Vec<u8> {
            let mut s = String::new();
            for i in 1..=count {
                if i == 2 {
                    s.push_str(&format!("{prefix}-\x1b[31minj\n"));
                } else {
                    s.push_str(&format!("{prefix}-line-{i}\n"));
                }
            }
            s.into_bytes()
        };

        let three_term = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::File, put(b"c1\nours-\x1b[31mraw\nc2\n")),
            base: ConflictSide::entry(EntryKind::File, put(b"c1\nbase\nc2\n")),
            other: ConflictSide::entry(EntryKind::File, put(b"c1\ntheirs\nc2\n")),
        };
        let multi = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                ConflictSide::entry(EntryKind::File, put(&make_lines("b1", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("b2", 30))),
            ],
            adds: vec![
                ConflictSide::entry(EntryKind::File, put(&make_lines("s1", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("s2", 30))),
                ConflictSide::entry(EntryKind::File, put(&make_lines("s3", 30))),
            ],
        };

        let c_id = store.put(&three_term.encode().unwrap()).unwrap();
        let m_id = store.put(&multi.encode().unwrap()).unwrap();
        let tree = Tree::new(vec![
            TreeEntry {
                name: b"multi.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: m_id,
            },
            TreeEntry {
                name: b"three.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: c_id,
            },
        ])
        .unwrap();
        let tree_id = store.put(&tree.encode().unwrap()).unwrap();
        let view = View::decode(&store.get(idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: vec![view.working_copy.clone()],
            tree: tree_id,
            description: vec![],
            time: SystemClock.now(),
        };
        let change_id = store.put(&change.encode().unwrap()).unwrap();
        let next_view = View::new(change_id.clone(), view.branches().to_vec()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESTORE,
            &next_view,
            &[change_id],
            None,
        )
        .unwrap();
    });

    let plain = sor.run(["--color=never", "resolve", "--show", "--all"]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let plain_out = text(&plain.stdout);

    let colored = sor.run(["--color=always", "resolve", "--show", "--all"]);
    assert_eq!(colored.status.code(), Some(0), "{}", text(&colored.stderr));
    let colored_out = text(&colored.stdout);

    assert!(!plain_out.contains('\x1b'), "{plain_out}");
    assert!(colored_out.contains("\x1b["), "{colored_out}");
    assert_eq!(strip_ansi(&colored_out), plain_out);

    // Bounded multi-sided output with line numbers, hunk headers, and escaped controls.
    assert!(
        plain_out.contains("@@ conflict (3 sides, 2 bases) @@\n"),
        "{plain_out}"
    );
    assert!(
        plain_out.contains("... (20 lines omitted)\n"),
        "{plain_out}"
    );
    assert!(!plain_out.contains("s1-line-15\n"), "{plain_out}");
    assert!(plain_out.contains("@@ lines "), "{plain_out}");
    assert!(plain_out.contains(" | <<<<<<< ours\n"), "{plain_out}");
    assert!(plain_out.contains("\\x1b[31mraw\n"), "{plain_out}");
    assert!(plain_out.contains("\\x1b[31minj\n"), "{plain_out}");
}
