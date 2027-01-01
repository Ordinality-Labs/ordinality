//! Integration tests for interactive hunk selection (`-p`/`--patch`, `-i`/`--interactive`)
//! across `ord save`, `ord split`, and `ord squash`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
use pqvcs_cli::commands::split::{split_with_terminal_and_input_for_test, SplitArgs};
use pqvcs_cli::commands::squash::{squash_with_terminal_and_input_for_test, SquashArgs};
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stderr, stdout, write_work as write,
    OrdHarness,
};

fn base_ten_lines() -> String {
    (1..=10).map(|i| format!("line {i}\n")).collect::<String>()
}

#[test]
fn save_patch_selects_individual_hunks_and_undo_restores() {
    let ord = OrdHarness::shared("save-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "notes.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Modify line 1 and line 10 (two separate hunks).
    let edited = base
        .replacen("line 1\n", "LINE ONE\n", 1)
        .replacen("line 10\n", "LINE TEN\n", 1);
    write(&ord, "notes.txt", edited.as_bytes());

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: (Some("save first hunk only".to_owned())).into(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };

    // Accept hunk 1 (`y`), skip hunk 2 (`n`).
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    save_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Working copy still has both edits on disk.
    let on_disk = fs::read_to_string(ord.work().join("notes.txt")).unwrap();
    assert_eq!(on_disk, edited);

    // `ord diff` against the saved parent should show only the remaining hunk 2.
    let diff_out = ok(ord.run_in_process(["diff"]));
    let diff_text = stdout(&diff_out);
    assert!(
        diff_text.contains("LINE TEN"),
        "remaining diff should include hunk 2:\n{diff_text}"
    );
    assert!(
        !diff_text.contains("LINE ONE"),
        "hunk 1 was already saved and should not appear in working diff:\n{diff_text}"
    );

    // `ord show @-` should show hunk 1 in the saved revision.
    let show_out = ok(ord.run_in_process(["show", "@-"]));
    let show_text = stdout(&show_out);
    assert!(show_text.contains("LINE ONE"), "{show_text}");
    assert!(!show_text.contains("LINE TEN"), "{show_text}");

    ok(ord.run_in_process(["verify"]));

    // `ord undo` restores cleanly back to before the partial save.
    ok(ord.run_in_process(["undo"]));
    let diff_after_undo = ok(ord.run_in_process(["diff"]));
    let diff_undo_text = stdout(&diff_after_undo);
    assert!(diff_undo_text.contains("LINE ONE"), "{diff_undo_text}");
    assert!(diff_undo_text.contains("LINE TEN"), "{diff_undo_text}");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn save_patch_splits_compound_hunk_and_supports_whole_file_and_path_filter() {
    let ord = OrdHarness::shared("save-patch-split-hunk");
    init_repo(&ord);

    let base = "a\nb\nc\nd\ne\nf\n";
    write(&ord, "compound.txt", base.as_bytes());
    write(&ord, "remove_me.txt", b"bye\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Change `a` and `e` separated by 3 lines (`b`, `c`, `d`) — merged into 1 compound hunk at context=3.
    let edited = "A\nb\nc\nd\nE\nf\n";
    write(&ord, "compound.txt", edited.as_bytes());
    write(&ord, "added.txt", b"brand new\n");
    fs::remove_file(ord.work().join("remove_me.txt")).unwrap();

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());

    // 1. Filter to `compound.txt`, split (`s`) the compound hunk, accept first sub-hunk (`y`), skip second (`n`).
    let args = SaveArgs {
        message: (Some("first sub-hunk".to_owned())).into(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: vec![PathBuf::from("compound.txt")],
    };
    let mut input = Cursor::new(b"?\ns\ny\nn\n".to_vec());
    save_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    let show_sub = stdout(&ok(ord.run_in_process(["show", "@-"])));
    assert!(show_sub.contains("+A"), "{show_sub}");
    assert!(!show_sub.contains("+E"), "{show_sub}");

    // 2. Accept whole-file addition (`added.txt`) with `y`, skip `compound.txt` remaining hunk (`n`),
    //    and quit (`q`) before `remove_me.txt`.
    let args2 = SaveArgs {
        message: (Some("save added file only".to_owned())).into(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    // Sorted order of changed paths: added.txt, compound.txt, remove_me.txt.
    let mut input2 = Cursor::new(b"y\nn\nq\n".to_vec());
    save_with_terminal_and_input_for_test(&args2, &ctx, &key_store, true, &mut input2).unwrap();

    let show_added = stdout(&ok(ord.run_in_process(["show", "@-"])));
    assert!(show_added.contains("added.txt"), "{show_added}");
    assert!(!show_added.contains("remove_me.txt"), "{show_added}");

    // `remove_me.txt` deletion and `E` change remain in the working copy diff.
    let remaining_diff = stdout(&ok(ord.run_in_process(["diff"])));
    assert!(remaining_diff.contains("remove_me.txt"), "{remaining_diff}");
    assert!(remaining_diff.contains("+E"), "{remaining_diff}");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn split_patch_splits_revision_at_hunk_boundaries_and_replays_descendants() {
    let ord = OrdHarness::shared("split-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "app.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Revision to split: modifies both line 1 and line 10.
    let both =
        base.replacen("line 1\n", "FIRST HUNK\n", 1)
            .replacen("line 10\n", "SECOND HUNK\n", 1);
    write(&ord, "app.txt", both.as_bytes());
    ok(ord.run_in_process(["save", "-m", "both hunks"]));

    // Descendant revision on top so we verify descendant replay.
    write(&ord, "descendant.txt", b"child work\n");
    ok(ord.run_in_process(["save", "-m", "descendant"]));

    // Split `@--` (the "both hunks" revision; `@` is empty working copy, `@-` is "descendant").
    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SplitArgs {
        revision: Some("@--".to_owned()),
        paths: Vec::new(),
        patch: true,
        hunks: Vec::new(),
        expected_tree: None,
        message: Some("part one".to_owned()),
        dry_run: false,
        force: false,
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    split_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Ancestry from `@`: @ (wc) -> @- (descendant) -> @-- (part two) -> @--- (part one) -> base
    let part_one = stdout(&ok(ord.run_in_process(["show", "@---"])));
    assert!(part_one.contains("FIRST HUNK"), "{part_one}");
    assert!(!part_one.contains("SECOND HUNK"), "{part_one}");

    let part_two = stdout(&ok(ord.run_in_process(["show", "@--"])));
    assert!(part_two.contains("SECOND HUNK"), "{part_two}");
    assert!(!part_two.contains("FIRST HUNK"), "{part_two}");

    // Descendant still has both hunks and its own file.
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        both
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("descendant.txt")).unwrap(),
        "child work\n"
    );
    ok(ord.run_in_process(["verify"]));

    // `ord undo` restores the pre-split history cleanly.
    ok(ord.run_in_process(["undo"]));
    let restored = stdout(&ok(ord.run_in_process(["show", "@--"])));
    assert!(restored.contains("FIRST HUNK"), "{restored}");
    assert!(restored.contains("SECOND HUNK"), "{restored}");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn squash_patch_moves_only_selected_hunks_and_undo_restores() {
    let ord = OrdHarness::shared("squash-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "lib.txt", base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "base"]));

    // Destination revision.
    write(&ord, "dest.txt", b"dest\n");
    ok(ord.run_in_process(["save", "-m", "destination"]));

    // Source revision (`@-`) with two hunks in `lib.txt`.
    let edited = base.replacen("line 1\n", "SQUASHED HUNK\n", 1).replacen(
        "line 10\n",
        "REMAINING HUNK\n",
        1,
    );
    write(&ord, "lib.txt", edited.as_bytes());
    ok(ord.run_in_process(["save", "-m", "source"]));

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SquashArgs {
        revision: Some("@-".to_owned()),
        from: None,
        into: None,
        paths: Vec::new(),
        patch: true,
        hunks: Vec::new(),
        expected_tree: None,
        message: (Some("destination + hunk 1".to_owned())).into(),
        dry_run: false,
        force: false,
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    squash_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Destination (`@--`) should now contain SQUASHED HUNK, not REMAINING HUNK.
    let dest_show = stdout(&ok(ord.run_in_process(["show", "@--"])));
    assert!(dest_show.contains("SQUASHED HUNK"), "{dest_show}");
    assert!(!dest_show.contains("REMAINING HUNK"), "{dest_show}");

    // Source (`@-`) should retain only REMAINING HUNK.
    let src_show = stdout(&ok(ord.run_in_process(["show", "@-"])));
    assert!(src_show.contains("REMAINING HUNK"), "{src_show}");
    assert!(!src_show.contains("SQUASHED HUNK"), "{src_show}");

    // Final working copy tree still has both edits.
    assert_eq!(
        fs::read_to_string(ord.work().join("lib.txt")).unwrap(),
        edited
    );
    ok(ord.run_in_process(["verify"]));

    // `ord undo` restores cleanly.
    ok(ord.run_in_process(["undo"]));
    let src_restored = stdout(&ok(ord.run_in_process(["show", "@-"])));
    assert!(src_restored.contains("SQUASHED HUNK"), "{src_restored}");
    assert!(src_restored.contains("REMAINING HUNK"), "{src_restored}");
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn patch_mode_rejected_in_non_tty_and_with_json() {
    let ord = OrdHarness::shared("patch-non-tty");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    write(&ord, "a.txt", b"world\n");

    // 1. `ord save -p` in non-TTY subprocess is rejected.
    let save_out = ord.run_in_process(["save", "-p", "-m", "nope"]);
    assert!(!save_out.status.success());
    let save_err = stderr(&save_out);
    assert!(
        save_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{save_err}"
    );

    // 2. `ord save -i --json` is rejected.
    let json_out = ord.run_in_process(["save", "-i", "--json", "-m", "nope"]);
    assert!(!json_out.status.success());
    let json_err = stderr(&json_out);
    assert!(
        json_err.contains("--json"),
        "expected --json incompatibility error, got:\n{json_err}"
    );

    // 3. `ord split -p` in non-TTY subprocess is rejected.
    ok(ord.run_in_process(["save", "-m", "second"]));
    let split_out = ord.run_in_process(["split", "-p", "-r", "@-"]);
    assert!(!split_out.status.success());
    let split_err = stderr(&split_out);
    assert!(
        split_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{split_err}"
    );

    // 4. `ord squash -p` in non-TTY subprocess is rejected.
    let squash_out = ord.run_in_process(["squash", "-p", "-r", "@-"]);
    assert!(!squash_out.status.success());
    let squash_err = stderr(&squash_out);
    assert!(
        squash_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{squash_err}"
    );
}

#[cfg(unix)]
fn write_executable_editor(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn crlf_manual_hunk_edit_succeeds_across_all_five_patch_commands() {
    use pqvcs_cli::commands::restore::{restore_with_terminal_and_input_for_test, RestoreArgs};
    use pqvcs_cli::test_env::EnvGuard;
    use pqvcs_cli_mutate::commands::stash::{
        stash_push_with_terminal_and_input_for_test, StashPushArgs,
    };
    use pqvcs_cli_test_support::TestDir;

    let ord = OrdHarness::shared("crlf-hunk-edit-five-cmds");
    init_repo(&ord);

    let helpers = TestDir::new("crlf-hunk-edit-helpers");
    let marker = helpers.path().join("editor-ran.txt");
    // Editor 1: saves unchanged while verifying no repository write lock is held.
    let noop_editor = write_executable_editor(
        helpers.path(),
        "noop-editor.sh",
        &format!(
            "#!/bin/sh\nprintf 'ran\\n' >> '{}'\nexit 0\n",
            marker.display()
        ),
    );
    // Editor 2: edits "+BETA" to "+EDITED" and normalizes CRLF -> LF like a Unix editor.
    let lf_editor = write_executable_editor(
        helpers.path(),
        "lf-edit.sh",
        "#!/bin/sh\ntr -d '\\r' < \"$1\" | sed 's/^+BETA$/+EDITED/' > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n",
    );

    // Configure repository-local `core.editor` (tested with VISUAL/EDITOR unset).
    ok(ord.run_in_process([
        "config",
        "set",
        "core.editor",
        noop_editor.to_str().unwrap(),
    ]));

    let base = b"alpha\r\nbeta\r\ngamma\r\n";
    let modified = b"alpha\r\nBETA\r\ngamma\r\n";
    write(&ord, "sample.txt", base);
    ok(ord.run_in_process(["save", "-m", "base crlf"]));

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());

    // 1. `ord save -p` pressing `e` with repo-local `core.editor` saving unchanged.
    write(&ord, "sample.txt", modified);
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        let save_args = SaveArgs {
            message: (Some("save crlf unchanged".to_owned())).into(),
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            amend: false,
            fixup: None,
            squash: None,
            no_rebase: false,
            verbose: false,
            patch: true,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        save_with_terminal_and_input_for_test(&save_args, &ctx, &key_store, true, &mut input)
            .unwrap();
    }
    assert!(marker.is_file(), "repo-local core.editor should have run");
    assert_eq!(fs::read(ord.work().join("sample.txt")).unwrap(), modified);
    let saved_bytes = ok(ord.run_in_process(["file", "show", "-r", "@-", "sample.txt"])).stdout;
    assert_eq!(saved_bytes, modified);

    // 2. `ord save -p` pressing `e` with an LF-normalizing editor still preserves CRLF.
    let base2 = b"alpha\r\nbeta2\r\ngamma\r\n";
    let modified2 = b"alpha\r\nBETA\r\ngamma\r\n";
    write(&ord, "sample2.txt", base2);
    ok(ord.run_in_process(["save", "-m", "base2 crlf"]));
    write(&ord, "sample2.txt", modified2);
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", lf_editor.as_os_str());
        let save_args = SaveArgs {
            message: (Some("save crlf from lf editor".to_owned())).into(),
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            amend: false,
            fixup: None,
            squash: None,
            no_rebase: false,
            verbose: false,
            patch: true,
            dry_run: false,
            paths: vec![PathBuf::from("sample2.txt")],
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        save_with_terminal_and_input_for_test(&save_args, &ctx, &key_store, true, &mut input)
            .unwrap();
    }
    let edited_tree_bytes =
        ok(ord.run_in_process(["file", "show", "-r", "@-", "sample2.txt"])).stdout;
    assert_eq!(edited_tree_bytes, b"alpha\r\nEDITED\r\ngamma\r\n");
    assert_eq!(fs::read(ord.work().join("sample2.txt")).unwrap(), modified2);

    // 3. `ord restore -p` pressing `e` on CRLF file restores CRLF bytes cleanly.
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        let restore_args = RestoreArgs {
            from: None,
            patch: true,
            hunks: Vec::new(),
            expected_tree: None,
            force: false,
            dry_run: false,
            paths: vec![PathBuf::from("sample2.txt")],
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        restore_with_terminal_and_input_for_test(&restore_args, &ctx, true, &mut input).unwrap();
    }
    assert_eq!(
        fs::read(ord.work().join("sample2.txt")).unwrap(),
        b"alpha\r\nEDITED\r\ngamma\r\n"
    );

    // 4. `ord split -p` pressing `e` on first CRLF hunk and `n` on second preserves CRLF bytes.
    let split_base: String = (1..=10).map(|i| format!("line {i}\r\n")).collect();
    let split_changed =
        split_base
            .replacen("line 1\r\n", "ONE\r\n", 1)
            .replacen("line 10\r\n", "TEN\r\n", 1);
    write(&ord, "split.txt", split_base.as_bytes());
    ok(ord.run_in_process(["save", "-m", "split base"]));
    write(&ord, "split.txt", split_changed.as_bytes());
    ok(ord.run_in_process(["save", "-m", "split change"]));
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        let split_args = SplitArgs {
            revision: Some("@-".to_owned()),
            message: Some("split first".to_owned()),
            force: false,
            dry_run: false,
            patch: true,
            hunks: Vec::new(),
            expected_tree: None,
            paths: vec![PathBuf::from("split.txt")],
        };
        let mut input = Cursor::new(b"e\nn\n".to_vec());
        split_with_terminal_and_input_for_test(&split_args, &ctx, &key_store, true, &mut input)
            .unwrap();
    }
    let split_first_expected = split_base.replacen("line 1\r\n", "ONE\r\n", 1);
    assert_eq!(
        ok(ord.run_in_process(["file", "show", "-r", "@--", "split.txt"])).stdout,
        split_first_expected.as_bytes()
    );
    assert_eq!(
        ok(ord.run_in_process(["file", "show", "-r", "@-", "split.txt"])).stdout,
        split_changed.as_bytes()
    );

    // 5. `ord squash -p` pressing `e` on CRLF revision preserves CRLF bytes.
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        let squash_args = SquashArgs {
            revision: Some("@-".to_owned()),
            from: None,
            into: None,
            message: (Some("squashed crlf".to_owned())).into(),
            force: false,
            dry_run: false,
            patch: true,
            hunks: Vec::new(),
            expected_tree: None,
            paths: vec![PathBuf::from("split.txt")],
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        squash_with_terminal_and_input_for_test(&squash_args, &ctx, &key_store, true, &mut input)
            .unwrap();
    }
    assert_eq!(
        ok(ord.run_in_process(["file", "show", "-r", "@-", "split.txt"])).stdout,
        split_changed.as_bytes()
    );

    // 6. `ord stash push -p` pressing `e` on CRLF file preserves CRLF bytes.
    let stashed_edit = split_changed.replacen("line 5\r\n", "FIVE\r\n", 1);
    write(&ord, "split.txt", stashed_edit.as_bytes());
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        let stash_args = StashPushArgs {
            name: Some("crlf-stash".to_owned()),
            message: Some("stash crlf".to_owned()),
            patch: true,
            force: false,
            dry_run: false,
            paths: vec![PathBuf::from("split.txt")],
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        stash_push_with_terminal_and_input_for_test(&stash_args, &ctx, true, &mut input).unwrap();
    }
    assert_eq!(
        fs::read(ord.work().join("split.txt")).unwrap(),
        split_changed.as_bytes()
    );
    ok(ord.run_in_process(["stash", "pop", "crlf-stash"]));
    assert_eq!(
        fs::read(ord.work().join("split.txt")).unwrap(),
        stashed_edit.as_bytes()
    );
    ok(ord.run_in_process(["verify"]));
}

#[cfg(unix)]
#[test]
fn patch_selection_honors_colocated_git_core_editor_and_defers_missing_editor() {
    use pqvcs_cli::commands::restore::{restore_with_terminal_and_input_for_test, RestoreArgs};
    use pqvcs_cli::test_env::EnvGuard;
    use pqvcs_cli_test_support::TestDir;

    // 1. Missing editor does not fail `y`/`n` workflow upfront.
    let ord_no_ed = OrdHarness::shared("patch-deferred-missing-editor");
    init_repo(&ord_no_ed);
    write(&ord_no_ed, "f.txt", b"a\r\nb\r\n");
    ok(ord_no_ed.run_in_process(["save", "-m", "base"]));
    write(&ord_no_ed, "f.txt", b"a\r\nB\r\n");

    let empty_cfg = TestDir::new("patch-empty-config-home");
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        env.set("PATH", "");
        env.set("ORD_CONFIG_HOME", empty_cfg.path().as_os_str());
        let ctx = ord_no_ed.run_context();
        let restore_args = RestoreArgs {
            from: None,
            patch: true,
            hunks: Vec::new(),
            expected_tree: None,
            force: false,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        restore_with_terminal_and_input_for_test(&restore_args, &ctx, true, &mut input).unwrap();
    }
    assert_eq!(
        fs::read(ord_no_ed.work().join("f.txt")).unwrap(),
        b"a\r\nb\r\n"
    );

    // 2. Colocated Git `core.editor` takes effect when pressing `e` without holding repo lock.
    let ord_git = pqvcs_cli_test_support::git::colocated_repo("patch-colocated-git-editor");

    let helpers = TestDir::new("patch-git-editor-helpers");
    let marker = helpers.path().join("git-editor-ran.txt");
    let git_editor = write_executable_editor(
        helpers.path(),
        "git-editor.sh",
        &format!(
            "#!/bin/sh\nprintf 'git-editor\\n' > '{}'\nexit 0\n",
            marker.display()
        ),
    );
    let cfg_status = std::process::Command::new("git")
        .args(["config", "core.editor", git_editor.to_str().unwrap()])
        .current_dir(ord_git.work())
        .status()
        .unwrap();
    assert!(cfg_status.success());

    write(&ord_git, "crlf.txt", b"x\r\ny\r\n");
    ok(ord_git.run_in_process(["save", "-m", "base"]));
    write(&ord_git, "crlf.txt", b"x\r\nY\r\n");

    let ctx = ord_git.run_context();
    let key_store = KeyStore::file(ord_git.key_dir());
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.remove("EDITOR");
        env.set("ORD_CONFIG_HOME", empty_cfg.path().as_os_str());
        let save_args = SaveArgs {
            message: (Some("saved via git core.editor".to_owned())).into(),
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            amend: false,
            fixup: None,
            squash: None,
            no_rebase: false,
            verbose: false,
            patch: true,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"e\n".to_vec());
        save_with_terminal_and_input_for_test(&save_args, &ctx, &key_store, true, &mut input)
            .unwrap();
    }
    assert!(
        marker.is_file(),
        "colocated git core.editor should have run"
    );
    assert_eq!(
        ok(ord_git.run_in_process(["file", "show", "-r", "@-", "crlf.txt"])).stdout,
        b"x\r\nY\r\n"
    );
}
