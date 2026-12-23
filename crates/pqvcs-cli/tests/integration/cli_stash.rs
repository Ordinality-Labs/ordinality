//! Integration tests for `ord stash` (`push`, `list`, `show`, `apply`, `pop`,
//! `drop`), 3-way reapply and conflict preservation, `--dry-run`, `--force`
//! Git-operation guards, `ord undo` / `ord redo`, `ord verify`, and `ord gc`.

use std::fs;
use std::process::Output;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, Conflict, ConflictOrigin, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;

use crate::common::git::{git_ok, git_text, ok, ord_command};
use crate::common::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    ord_command(ord, args).output().unwrap()
}

fn current_view(ord: &OrdHarness) -> View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    let bytes = repo.store().get(view_id).unwrap();
    View::decode(&bytes).unwrap()
}

fn oplog_len(ord: &OrdHarness) -> u64 {
    fs::metadata(ord.work().join(".ord").join("oplog"))
        .unwrap()
        .len()
}

#[test]
fn stash_push_list_show_drop_clean_wc_verify_and_gc() {
    let ord = OrdHarness::new("stash-lifecycle");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("alpha.txt"), b"base line 1\nbase line 2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial commit"]));

    let view_before = current_view(&ord);
    let main_before = view_before.branch(b"main").cloned();
    assert!(main_before.is_some());
    assert!(view_before.stashes().is_empty());

    // Pushing on a clean working copy exits 0 with a clear message and creates no stash.
    let clean_out = ok(ord_command(&ord, &["stash", "push", "-m", "empty"]));
    assert!(
        stdout(&clean_out).contains("nothing to stash"),
        "{}",
        stdout(&clean_out)
    );
    assert!(current_view(&ord).stashes().is_empty());

    // Make dirty edits and push stash #1.
    fs::write(ord.work().join("alpha.txt"), b"wip line 1\nbase line 2\n").unwrap();
    fs::write(ord.work().join("notes.txt"), b"scratch\n").unwrap();
    let push1 = ok(ord_command(&ord, &["stash", "push", "-m", "wip parser"]));
    assert!(stdout(&push1).contains("stash@{0}"), "{}", stdout(&push1));
    assert!(stdout(&push1).contains("wip parser"), "{}", stdout(&push1));

    // Working copy is reset to @- and main branch did not move.
    assert_eq!(
        fs::read_to_string(ord.work().join("alpha.txt")).unwrap(),
        "base line 1\nbase line 2\n"
    );
    assert!(!ord.work().join("notes.txt").exists());
    let view_after_push1 = current_view(&ord);
    assert_eq!(view_after_push1.branch(b"main").cloned(), main_before);
    assert_eq!(view_after_push1.stashes().len(), 1);

    // Push a second stash so stack ordering (newest = 0) is tested.
    fs::write(ord.work().join("alpha.txt"), b"second wip\nbase line 2\n").unwrap();
    ok(ord_command(&ord, &["stash", "push", "-m", "second wip"]));
    assert_eq!(current_view(&ord).stashes().len(), 2);

    // Saving a new commit on main preserves existing stashes.
    fs::write(ord.work().join("other.txt"), b"committed work\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "unrelated work"]));
    assert_eq!(current_view(&ord).stashes().len(), 2);

    // `list` and `show` are strictly read-only (oplog size does not change).
    let log_before_ro = oplog_len(&ord);

    let list_text = stdout(&ok(ord_command(&ord, &["stash", "list"])));
    assert!(list_text.contains("stash@{0}"), "{list_text}");
    assert!(list_text.contains("second wip"), "{list_text}");
    assert!(list_text.contains("stash@{1}"), "{list_text}");
    assert!(list_text.contains("wip parser"), "{list_text}");

    let list_json = stdout(&ok(ord_command(&ord, &["stash", "list", "--json"])));
    assert!(
        list_json.contains("\"schema\":\"ordinality.cli.v1\""),
        "{list_json}"
    );
    assert!(
        list_json.contains("\"command\":\"stash list\""),
        "{list_json}"
    );
    assert!(
        list_json.contains("\"description\":\"second wip\""),
        "{list_json}"
    );
    assert!(
        list_json.contains("\"description\":\"wip parser\""),
        "{list_json}"
    );

    let show_text = stdout(&ok(ord_command(&ord, &["stash", "show", "1"])));
    assert!(show_text.contains("stash@{1}"), "{show_text}");
    assert!(show_text.contains("wip parser"), "{show_text}");
    assert!(show_text.contains("M alpha.txt"), "{show_text}");
    assert!(show_text.contains("A notes.txt"), "{show_text}");
    assert!(show_text.contains("+wip line 1"), "{show_text}");

    let show_json = stdout(&ok(ord_command(&ord, &["stash", "show", "1", "--json"])));
    assert!(
        show_json.contains("\"command\":\"stash show\""),
        "{show_json}"
    );
    assert!(show_json.contains("\"index\":1"), "{show_json}");
    assert!(show_json.contains("\"path\":\"notes.txt\""), "{show_json}");
    assert!(show_json.contains("\"status\":\"added\""), "{show_json}");

    assert_eq!(oplog_len(&ord), log_before_ro);

    // Out-of-range index fails cleanly.
    let oob = run_ord(&ord, &["stash", "show", "5"]);
    assert_eq!(oob.status.code(), Some(1));
    assert!(stderr(&oob).contains("out of range"), "{}", stderr(&oob));

    // `ord verify` and `ord gc` pass with active stashes.
    ok(ord_command(&ord, &["verify"]));
    ok(ord_command(&ord, &["gc"]));
    ok(ord_command(&ord, &["verify"]));

    // Drop index 1, verify remaining stash is still intact and passes gc + verify.
    let drop1 = ok(ord_command(&ord, &["stash", "drop", "1"]));
    assert!(
        stdout(&drop1).contains("dropped stash@{1}"),
        "{}",
        stdout(&drop1)
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);
    ok(ord_command(&ord, &["gc"]));
    ok(ord_command(&ord, &["verify"]));

    // Drop default index 0, leaving empty stash stack.
    ok(ord_command(&ord, &["stash", "drop"]));
    assert!(current_view(&ord).stashes().is_empty());
    let empty_list = stdout(&ok(ord_command(&ord, &["stash", "list"])));
    assert!(empty_list.trim().is_empty(), "{empty_list}");

    ok(ord_command(&ord, &["gc"]));
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stash_push_does_not_run_pre_save_hooks() {
    let ord = OrdHarness::new("stash-no-hooks");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    // Configure a native pre-save hook that always fails.
    ok(ord_command(
        &ord,
        &["config", "set", "allow_tracked_pre_save_hook", "true"],
    ));
    let hooks_dir = ord.work().join(".ord").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hook_path = hooks_dir.join("pre-save");
        fs::write(&hook_path, b"#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = fs::metadata(&hook_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let hook_path = hooks_dir.join("pre-save.cmd");
        fs::write(&hook_path, b"@exit /b 1\r\n").unwrap();
    }

    fs::write(ord.work().join("file.txt"), b"dirty edit\n").unwrap();

    // `ord save` is blocked by the failing hook.
    let save_out = run_ord(&ord, &["save", "-m", "should fail"]);
    assert_eq!(save_out.status.code(), Some(1));
    assert!(
        stderr(&save_out).contains("pre-save hook"),
        "{}",
        stderr(&save_out)
    );

    // `ord stash push` must succeed without running pre-save hooks.
    ok(ord_command(&ord, &["stash", "push", "-m", "bypass hook"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "v1\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stash_apply_and_pop_merge_cleanly_and_preserve_stash_on_conflict() {
    let ord = OrdHarness::new("stash-merge-conflict");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(
        ord.work().join("doc.txt"),
        b"line 1\nline 2\nline 3\nline 4\nline 5\n",
    )
    .unwrap();
    ok(ord_command(&ord, &["save", "-m", "base doc"]));

    // Stash an edit to line 1.
    fs::write(
        ord.work().join("doc.txt"),
        b"line 1 from stash\nline 2\nline 3\nline 4\nline 5\n",
    )
    .unwrap();
    ok(ord_command(&ord, &["stash", "push", "-m", "edit line 1"]));

    // Edit non-overlapping line 5 in the working copy and save.
    fs::write(
        ord.work().join("doc.txt"),
        b"line 1\nline 2\nline 3\nline 4\nline 5 from main\n",
    )
    .unwrap();
    ok(ord_command(&ord, &["save", "-m", "edit line 5"]));

    // `ord stash apply` cleanly merges line 1 + line 5 and keeps the stash.
    let apply_out = ok(ord_command(&ord, &["stash", "apply"]));
    assert!(
        stdout(&apply_out).contains("applied stash@{0}"),
        "{}",
        stdout(&apply_out)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("doc.txt")).unwrap(),
        "line 1 from stash\nline 2\nline 3\nline 4\nline 5 from main\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    // Restore working copy back to `@-` and test clean `pop` (drops stash).
    ok(ord_command(&ord, &["restore"]));
    let pop_clean = ok(ord_command(&ord, &["stash", "pop"]));
    assert!(
        stdout(&pop_clean).contains("popped stash@{0}"),
        "{}",
        stdout(&pop_clean)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("doc.txt")).unwrap(),
        "line 1 from stash\nline 2\nline 3\nline 4\nline 5 from main\n"
    );
    assert!(current_view(&ord).stashes().is_empty());

    // Now test conflicting `pop`: stash an edit to line 1, diverge line 1 on main, then pop.
    ok(ord_command(&ord, &["restore"]));
    fs::write(
        ord.work().join("doc.txt"),
        b"line 1 stash conflict\nline 2\nline 3\nline 4\nline 5 from main\n",
    )
    .unwrap();
    ok(ord_command(
        &ord,
        &["stash", "push", "-m", "conflicting edit"],
    ));

    fs::write(
        ord.work().join("doc.txt"),
        b"line 1 main conflict\nline 2\nline 3\nline 4\nline 5 from main\n",
    )
    .unwrap();
    ok(ord_command(&ord, &["save", "-m", "main conflicting edit"]));

    let pop_conflict = ok(ord_command(&ord, &["stash", "pop"]));
    let pop_text = stdout(&pop_conflict);
    assert!(pop_text.contains("conflict"), "{pop_text}");
    assert!(pop_text.contains("kept"), "{pop_text}");

    // Stash entry MUST still be present on the stack.
    let view = current_view(&ord);
    assert_eq!(view.stashes().len(), 1);

    // Verify first-class EntryKind::Conflict with ConflictOrigin::Stash in the tree.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let wc_change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let wc_tree = Tree::decode(&repo.store().get(&wc_change.tree).unwrap()).unwrap();
    let entry = wc_tree
        .entries()
        .iter()
        .find(|e| e.name == b"doc.txt")
        .unwrap();
    assert_eq!(entry.kind, EntryKind::Conflict);
    let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
    assert_eq!(conflict.origin, ConflictOrigin::Stash);

    // Disk file has stash conflict markers and `ord resolve --list` reports doc.txt.
    let disk = fs::read_to_string(ord.work().join("doc.txt")).unwrap();
    assert!(disk.contains("<<<<<<< ours (working copy)"), "{disk}");
    assert!(disk.contains(">>>>>>> theirs (stash)"), "{disk}");

    let resolve_list = stdout(&ok(ord_command(&ord, &["resolve", "--list"])));
    assert!(resolve_list.contains("doc.txt"), "{resolve_list}");

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stash_undo_and_redo_restore_exact_view_and_working_copy() {
    let ord = OrdHarness::new("stash-undo-redo");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("app.txt"), b"clean\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "clean base"]));

    // 1. Push stash, then undo -> restores dirty file and empty stash stack; redo -> restores stash.
    fs::write(ord.work().join("app.txt"), b"dirty\n").unwrap();
    ok(ord_command(&ord, &["stash", "push", "-m", "my wip"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "clean\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    ok(ord_command(&ord, &["undo"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "dirty\n"
    );
    assert!(current_view(&ord).stashes().is_empty());

    ok(ord_command(&ord, &["redo"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "clean\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    // 2. Drop stash, then undo -> restores dropped stash!
    ok(ord_command(&ord, &["stash", "drop"]));
    assert!(current_view(&ord).stashes().is_empty());

    ok(ord_command(&ord, &["undo"]));
    assert_eq!(current_view(&ord).stashes().len(), 1);

    // 3. Pop stash, then undo -> restores clean working copy and stash entry.
    ok(ord_command(&ord, &["stash", "pop"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "dirty\n"
    );
    assert!(current_view(&ord).stashes().is_empty());

    ok(ord_command(&ord, &["undo"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "clean\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    // 4. Apply stash, then undo -> restores clean working copy.
    ok(ord_command(&ord, &["stash", "apply"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "dirty\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    ok(ord_command(&ord, &["undo"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "clean\n"
    );
    assert_eq!(current_view(&ord).stashes().len(), 1);

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stash_dry_run_is_read_only() {
    let ord = OrdHarness::new("stash-dry-run");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("f.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    fs::write(ord.work().join("f.txt"), b"edited\n").unwrap();
    let log_before = oplog_len(&ord);

    let push_dry = ok(ord_command(
        &ord,
        &["stash", "push", "--dry-run", "-m", "test"],
    ));
    assert!(
        stdout(&push_dry).contains("would stash"),
        "{}",
        stdout(&push_dry)
    );
    assert_eq!(oplog_len(&ord), log_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "edited\n"
    );
    assert!(current_view(&ord).stashes().is_empty());

    // Actually push so we can dry-run apply, pop, and drop.
    ok(ord_command(&ord, &["stash", "push", "-m", "real"]));
    let log_after_push = oplog_len(&ord);

    let apply_dry = ok(ord_command(&ord, &["stash", "apply", "--dry-run"]));
    assert!(
        stdout(&apply_dry).contains("would apply stash@{0}"),
        "{}",
        stdout(&apply_dry)
    );
    assert_eq!(oplog_len(&ord), log_after_push);
    assert_eq!(
        fs::read_to_string(ord.work().join("f.txt")).unwrap(),
        "base\n"
    );

    let pop_dry = ok(ord_command(&ord, &["stash", "pop", "--dry-run"]));
    assert!(
        stdout(&pop_dry).contains("would pop stash@{0}"),
        "{}",
        stdout(&pop_dry)
    );
    assert_eq!(oplog_len(&ord), log_after_push);
    assert_eq!(current_view(&ord).stashes().len(), 1);

    let drop_dry = ok(ord_command(&ord, &["stash", "drop", "--dry-run"]));
    assert!(
        stdout(&drop_dry).contains("would drop stash@{0}"),
        "{}",
        stdout(&drop_dry)
    );
    assert_eq!(oplog_len(&ord), log_after_push);
    assert_eq!(current_view(&ord).stashes().len(), 1);
}

#[test]
fn stash_git_in_progress_guard_and_no_git_stash_refs() {
    let ord = OrdHarness::new("stash-git-guard");
    ok(ord_command(&ord, &["init"]));

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    // Simulate an active Git merge operation.
    let head = git_text(&ord, &["rev-parse", "HEAD"]);
    fs::write(
        ord.work().join(".git").join("MERGE_HEAD"),
        format!("{head}\n"),
    )
    .unwrap();

    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();

    // Without --force, stash push is refused.
    let blocked = run_ord(&ord, &["stash", "push"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("in progress"),
        "{}",
        stderr(&blocked)
    );

    // With --force, stash push succeeds and never touches Git refs/stash.
    ok(ord_command(
        &ord,
        &["stash", "push", "--force", "-m", "forced"],
    ));
    assert_eq!(current_view(&ord).stashes().len(), 1);

    let git_stash_list = git_ok(&ord, &["stash", "list"]);
    assert!(
        String::from_utf8_lossy(&git_stash_list).trim().is_empty(),
        "ord stash must not create Git stash refs"
    );

    // Drop is also blocked without --force during active Git merge, and allowed with --force.
    let blocked_drop = run_ord(&ord, &["stash", "drop"]);
    assert_eq!(blocked_drop.status.code(), Some(1));
    assert!(
        stderr(&blocked_drop).contains("in progress"),
        "{}",
        stderr(&blocked_drop)
    );

    ok(ord_command(&ord, &["stash", "drop", "--force"]));
    assert!(current_view(&ord).stashes().is_empty());

    // Clean up simulated MERGE_HEAD and verify.
    fs::remove_file(ord.work().join(".git").join("MERGE_HEAD")).unwrap();
    ok(ord_command(&ord, &["verify"]));
}
