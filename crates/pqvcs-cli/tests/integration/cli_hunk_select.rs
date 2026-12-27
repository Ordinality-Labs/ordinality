//! Integration tests for interactive hunk selection (`-p`/`--patch`, `-i`/`--interactive`)
//! across `ord save`, `ord split`, `ord squash`, `ord restore`, `ord shelve push`,
//! and `ord stash push`.

use std::fs;
use std::io::{self, BufRead, Cursor, Read};
use std::path::PathBuf;

use pqvcs_cli::commands::restore::{restore_with_terminal_and_input_for_test, RestoreArgs};
use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
use pqvcs_cli::commands::shelve::{shelve_push_with_terminal_and_input_for_test, ShelvePushArgs};
use pqvcs_cli::commands::split::{split_with_terminal_and_input_for_test, SplitArgs};
use pqvcs_cli::commands::squash::{squash_with_terminal_and_input_for_test, SquashArgs};
use pqvcs_cli::commands::stash::{stash_push_with_terminal_and_input_for_test, StashPushArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::error::CliError;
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
    let ord = OrdHarness::new("save-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "notes.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    // Modify line 1 and line 10 (two separate hunks).
    let edited = base
        .replacen("line 1\n", "LINE ONE\n", 1)
        .replacen("line 10\n", "LINE TEN\n", 1);
    write(&ord, "notes.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: Some("save first hunk only".to_owned()),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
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
    let diff_out = ok(ord.run(["diff"]));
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
    let show_out = ok(ord.run(["show", "@-"]));
    let show_text = stdout(&show_out);
    assert!(show_text.contains("LINE ONE"), "{show_text}");
    assert!(!show_text.contains("LINE TEN"), "{show_text}");

    ok(ord.run(["verify"]));

    // `ord undo` restores cleanly back to before the partial save.
    ok(ord.run(["undo"]));
    let diff_after_undo = ok(ord.run(["diff"]));
    let diff_undo_text = stdout(&diff_after_undo);
    assert!(diff_undo_text.contains("LINE ONE"), "{diff_undo_text}");
    assert!(diff_undo_text.contains("LINE TEN"), "{diff_undo_text}");
    ok(ord.run(["verify"]));
}

#[test]
fn save_patch_splits_compound_hunk_and_supports_whole_file_and_path_filter() {
    let ord = OrdHarness::new("save-patch-split-hunk");
    init_repo(&ord);

    let base = "a\nb\nc\nd\ne\nf\n";
    write(&ord, "compound.txt", base.as_bytes());
    write(&ord, "remove_me.txt", b"bye\n");
    ok(ord.run(["save", "-m", "base"]));

    // Change `a` and `e` separated by 3 lines (`b`, `c`, `d`) — merged into 1 compound hunk at context=3.
    let edited = "A\nb\nc\nd\nE\nf\n";
    write(&ord, "compound.txt", edited.as_bytes());
    write(&ord, "added.txt", b"brand new\n");
    fs::remove_file(ord.work().join("remove_me.txt")).unwrap();

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());

    // 1. Filter to `compound.txt`, split (`s`) the compound hunk, accept first sub-hunk (`y`), skip second (`n`).
    let args = SaveArgs {
        message: Some("first sub-hunk".to_owned()),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: vec![PathBuf::from("compound.txt")],
    };
    let mut input = Cursor::new(b"?\ns\ny\nn\n".to_vec());
    save_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    let show_sub = stdout(&ok(ord.run(["show", "@-"])));
    assert!(show_sub.contains("+A"), "{show_sub}");
    assert!(!show_sub.contains("+E"), "{show_sub}");

    // 2. Accept whole-file addition (`added.txt`) with `y`, skip `compound.txt` remaining hunk (`n`),
    //    and quit (`q`) before `remove_me.txt`.
    let args2 = SaveArgs {
        message: Some("save added file only".to_owned()),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        verbose: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    // Sorted order of changed paths: added.txt, compound.txt, remove_me.txt.
    let mut input2 = Cursor::new(b"y\nn\nq\n".to_vec());
    save_with_terminal_and_input_for_test(&args2, &ctx, &key_store, true, &mut input2).unwrap();

    let show_added = stdout(&ok(ord.run(["show", "@-"])));
    assert!(show_added.contains("added.txt"), "{show_added}");
    assert!(!show_added.contains("remove_me.txt"), "{show_added}");

    // `remove_me.txt` deletion and `E` change remain in the working copy diff.
    let remaining_diff = stdout(&ok(ord.run(["diff"])));
    assert!(remaining_diff.contains("remove_me.txt"), "{remaining_diff}");
    assert!(remaining_diff.contains("+E"), "{remaining_diff}");
    ok(ord.run(["verify"]));
}

#[test]
fn split_patch_splits_revision_at_hunk_boundaries_and_replays_descendants() {
    let ord = OrdHarness::new("split-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "app.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    // Revision to split: modifies both line 1 and line 10.
    let both =
        base.replacen("line 1\n", "FIRST HUNK\n", 1)
            .replacen("line 10\n", "SECOND HUNK\n", 1);
    write(&ord, "app.txt", both.as_bytes());
    ok(ord.run(["save", "-m", "both hunks"]));

    // Descendant revision on top so we verify descendant replay.
    write(&ord, "descendant.txt", b"child work\n");
    ok(ord.run(["save", "-m", "descendant"]));

    // Split `@--` (the "both hunks" revision; `@` is empty working copy, `@-` is "descendant").
    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SplitArgs {
        revision: Some("@--".to_owned()),
        paths: Vec::new(),
        patch: true,
        message: Some("part one".to_owned()),
        dry_run: false,
        force: false,
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    split_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Ancestry from `@`: @ (wc) -> @- (descendant) -> @-- (part two) -> @--- (part one) -> base
    let part_one = stdout(&ok(ord.run(["show", "@---"])));
    assert!(part_one.contains("FIRST HUNK"), "{part_one}");
    assert!(!part_one.contains("SECOND HUNK"), "{part_one}");

    let part_two = stdout(&ok(ord.run(["show", "@--"])));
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
    ok(ord.run(["verify"]));

    // `ord undo` restores the pre-split history cleanly.
    ok(ord.run(["undo"]));
    let restored = stdout(&ok(ord.run(["show", "@--"])));
    assert!(restored.contains("FIRST HUNK"), "{restored}");
    assert!(restored.contains("SECOND HUNK"), "{restored}");
    ok(ord.run(["verify"]));
}

#[test]
fn squash_patch_moves_only_selected_hunks_and_undo_restores() {
    let ord = OrdHarness::new("squash-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "lib.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    // Destination revision.
    write(&ord, "dest.txt", b"dest\n");
    ok(ord.run(["save", "-m", "destination"]));

    // Source revision (`@-`) with two hunks in `lib.txt`.
    let edited = base.replacen("line 1\n", "SQUASHED HUNK\n", 1).replacen(
        "line 10\n",
        "REMAINING HUNK\n",
        1,
    );
    write(&ord, "lib.txt", edited.as_bytes());
    ok(ord.run(["save", "-m", "source"]));

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SquashArgs {
        revision: Some("@-".to_owned()),
        from: None,
        into: None,
        paths: Vec::new(),
        patch: true,
        message: Some("destination + hunk 1".to_owned()),
        dry_run: false,
        force: false,
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    squash_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Destination (`@--`) should now contain SQUASHED HUNK, not REMAINING HUNK.
    let dest_show = stdout(&ok(ord.run(["show", "@--"])));
    assert!(dest_show.contains("SQUASHED HUNK"), "{dest_show}");
    assert!(!dest_show.contains("REMAINING HUNK"), "{dest_show}");

    // Source (`@-`) should retain only REMAINING HUNK.
    let src_show = stdout(&ok(ord.run(["show", "@-"])));
    assert!(src_show.contains("REMAINING HUNK"), "{src_show}");
    assert!(!src_show.contains("SQUASHED HUNK"), "{src_show}");

    // Final working copy tree still has both edits.
    assert_eq!(
        fs::read_to_string(ord.work().join("lib.txt")).unwrap(),
        edited
    );
    ok(ord.run(["verify"]));

    // `ord undo` restores cleanly.
    ok(ord.run(["undo"]));
    let src_restored = stdout(&ok(ord.run(["show", "@-"])));
    assert!(src_restored.contains("SQUASHED HUNK"), "{src_restored}");
    assert!(src_restored.contains("REMAINING HUNK"), "{src_restored}");
    ok(ord.run(["verify"]));
}

#[test]
fn patch_mode_rejected_in_non_tty_and_with_json() {
    let ord = OrdHarness::new("patch-non-tty");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");
    ok(ord.run(["save", "-m", "base"]));
    write(&ord, "a.txt", b"world\n");

    // 1. `ord save -p` in non-TTY subprocess is rejected.
    let save_out = ord.run(["save", "-p", "-m", "nope"]);
    assert!(!save_out.status.success());
    let save_err = stderr(&save_out);
    assert!(
        save_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{save_err}"
    );

    // 2. `ord save -i --json` is rejected.
    let json_out = ord.run(["save", "-i", "--json", "-m", "nope"]);
    assert!(!json_out.status.success());
    let json_err = stderr(&json_out);
    assert!(
        json_err.contains("--json"),
        "expected --json incompatibility error, got:\n{json_err}"
    );

    // 3. `ord split -p` in non-TTY subprocess is rejected.
    ok(ord.run(["save", "-m", "second"]));
    let split_out = ord.run(["split", "-p", "-r", "@-"]);
    assert!(!split_out.status.success());
    let split_err = stderr(&split_out);
    assert!(
        split_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{split_err}"
    );

    // 4. `ord squash -p` in non-TTY subprocess is rejected.
    let squash_out = ord.run(["squash", "-p", "-r", "@-"]);
    assert!(!squash_out.status.success());
    let squash_err = stderr(&squash_out);
    assert!(
        squash_err.contains("interactive terminal"),
        "expected interactive terminal error, got:\n{squash_err}"
    );

    // Modify working copy so restore/shelve/stash have changes to inspect.
    write(&ord, "a.txt", b"changed again\n");

    // 5. `ord restore -p` non-TTY and `--json` rejected.
    let restore_tty = ord.run(["restore", "-p"]);
    assert!(!restore_tty.status.success());
    assert!(
        stderr(&restore_tty).contains("interactive terminal"),
        "expected interactive terminal error, got:\n{}",
        stderr(&restore_tty)
    );
    let restore_json = ord.run(["restore", "-i", "--json"]);
    assert!(!restore_json.status.success());
    assert!(
        stderr(&restore_json).contains("--json"),
        "expected --json incompatibility error, got:\n{}",
        stderr(&restore_json)
    );

    // 6. `ord shelve push -p` non-TTY and `--json` rejected.
    let shelve_tty = ord.run(["shelve", "push", "wip", "-p"]);
    assert!(!shelve_tty.status.success());
    assert!(
        stderr(&shelve_tty).contains("interactive terminal"),
        "expected interactive terminal error, got:\n{}",
        stderr(&shelve_tty)
    );
    let shelve_json = ord.run(["shelve", "push", "wip", "-i", "--json"]);
    assert!(!shelve_json.status.success());
    assert!(
        stderr(&shelve_json).contains("--json"),
        "expected --json incompatibility error, got:\n{}",
        stderr(&shelve_json)
    );

    // 7. `ord stash push -p` non-TTY and `--json` rejected.
    let stash_tty = ord.run(["stash", "push", "-p"]);
    assert!(!stash_tty.status.success());
    assert!(
        stderr(&stash_tty).contains("interactive terminal"),
        "expected interactive terminal error, got:\n{}",
        stderr(&stash_tty)
    );
    let stash_json = ord.run(["stash", "push", "-i", "--json"]);
    assert!(!stash_json.status.success());
    assert!(
        stderr(&stash_json).contains("--json"),
        "expected --json incompatibility error, got:\n{}",
        stderr(&stash_json)
    );
}

#[test]
fn restore_patch_discards_selected_hunk_and_keeps_skipped_hunk() {
    let ord = OrdHarness::new("restore-patch-discard");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "app.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited =
        base.replacen("line 1\n", "DEBUG LOG\n", 1)
            .replacen("line 10\n", "KEEP FEATURE\n", 1);
    write(&ord, "app.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = RestoreArgs {
        from: None,
        force: false,
        patch: true,
        dry_run: false,
        paths: vec![PathBuf::from("app.txt")],
    };

    // Discard hunk 1 (`y`), keep hunk 2 (`n`).
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    restore_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    let expected_after = base.replacen("line 10\n", "KEEP FEATURE\n", 1);
    let on_disk = fs::read_to_string(ord.work().join("app.txt")).unwrap();
    assert_eq!(on_disk, expected_after);

    let diff_text = stdout(&ok(ord.run(["diff"])));
    assert!(diff_text.contains("KEEP FEATURE"), "{diff_text}");
    assert!(!diff_text.contains("DEBUG LOG"), "{diff_text}");

    let op_log = stdout(&ok(ord.run(["op", "log"])));
    assert!(
        op_log.to_ascii_lowercase().contains("restore"),
        "expected RESTORE op in op log:\n{op_log}"
    );
    ok(ord.run(["verify"]));
}

#[test]
fn restore_patch_from_revision_restores_selected_hunk_and_rejects_at() {
    let ord = OrdHarness::new("restore-patch-from-rev");
    init_repo(&ord);

    let rev1 = base_ten_lines();
    write(&ord, "app.txt", rev1.as_bytes());
    ok(ord.run(["save", "-m", "rev1"]));

    let rev2 = rev1
        .replacen("line 1\n", "REV2 ONE\n", 1)
        .replacen("line 10\n", "REV2 TEN\n", 1);
    write(&ord, "app.txt", rev2.as_bytes());
    ok(ord.run(["save", "-m", "rev2"]));

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());

    // Restoring from `@` must be rejected with RestoreFromWorkingCopy.
    let bad_args = RestoreArgs {
        from: Some("@".to_owned()),
        force: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    let mut empty_input = Cursor::new(Vec::new());
    let err = restore_with_terminal_and_input_for_test(
        &bad_args,
        &ctx,
        &key_store,
        true,
        &mut empty_input,
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::RestoreFromWorkingCopy),
        "expected RestoreFromWorkingCopy, got: {err:?}"
    );

    // Restore only hunk 1 from `@--` (rev1), keeping hunk 2 from rev2.
    let args = RestoreArgs {
        from: Some("@--".to_owned()),
        force: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    restore_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    let expected = rev1.replacen("line 10\n", "REV2 TEN\n", 1);
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        expected
    );
    ok(ord.run(["verify"]));
}

#[test]
fn restore_patch_dry_run_previews_without_mutating() {
    let ord = OrdHarness::new("restore-patch-dry-run");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "app.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited = base
        .replacen("line 1\n", "HUNK ONE\n", 1)
        .replacen("line 10\n", "HUNK TEN\n", 1);
    write(&ord, "app.txt", edited.as_bytes());

    let ops_before = stdout(&ok(ord.run(["op", "log"])));

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = RestoreArgs {
        from: None,
        force: false,
        patch: true,
        dry_run: true,
        paths: Vec::new(),
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    restore_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Disk file and oplog must be untouched.
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        edited
    );
    let ops_after = stdout(&ok(ord.run(["op", "log"])));
    assert_eq!(ops_before, ops_after);
}

#[test]
fn shelve_patch_shelves_selected_hunk_and_pop_recombines_cleanly() {
    let ord = OrdHarness::new("shelve-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "work.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited =
        base.replacen("line 1\n", "SHELVED HUNK\n", 1)
            .replacen("line 10\n", "KEPT HUNK\n", 1);
    write(&ord, "work.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = ShelvePushArgs {
        name: "wip".to_owned(),
        message: Some("park hunk 1".to_owned()),
        force: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    shelve_push_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input)
        .unwrap();

    // Shelf manifest exists with pqvcs/shelf/v1 schema.
    let shelf_path = ord.work().join(".ord").join("shelves").join("wip.json");
    let manifest_text = fs::read_to_string(&shelf_path).unwrap();
    assert!(manifest_text.contains("pqvcs/shelf/v1"), "{manifest_text}");

    // Working copy keeps only hunk 2.
    let expected_wc = base.replacen("line 10\n", "KEPT HUNK\n", 1);
    assert_eq!(
        fs::read_to_string(ord.work().join("work.txt")).unwrap(),
        expected_wc
    );

    // Shelf diff contains only hunk 1.
    let show_text = stdout(&ok(ord.run(["shelve", "show", "wip"])));
    assert!(show_text.contains("SHELVED HUNK"), "{show_text}");
    assert!(!show_text.contains("KEPT HUNK"), "{show_text}");

    // `ord shelve pop wip` cleanly 3-way recombines both hunks.
    ok(ord.run(["shelve", "pop", "wip"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("work.txt")).unwrap(),
        edited
    );
    assert!(!shelf_path.exists());
    ok(ord.run(["verify"]));
}

#[test]
fn shelve_patch_dry_run_previews_without_mutating() {
    let ord = OrdHarness::new("shelve-patch-dry-run");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "work.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited =
        base.replacen("line 1\n", "SHELVED HUNK\n", 1)
            .replacen("line 10\n", "KEPT HUNK\n", 1);
    write(&ord, "work.txt", edited.as_bytes());

    let ops_before = stdout(&ok(ord.run(["op", "log"])));

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = ShelvePushArgs {
        name: "preview".to_owned(),
        message: None,
        force: false,
        patch: true,
        dry_run: true,
        paths: Vec::new(),
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    shelve_push_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input)
        .unwrap();

    assert!(!ord
        .work()
        .join(".ord")
        .join("shelves")
        .join("preview.json")
        .exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("work.txt")).unwrap(),
        edited
    );
    assert_eq!(ops_before, stdout(&ok(ord.run(["op", "log"]))));
}

#[test]
fn stash_patch_stashes_selected_hunk_and_pop_recombines_cleanly() {
    let ord = OrdHarness::new("stash-patch-hunks");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "work.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited =
        base.replacen("line 1\n", "STASHED HUNK\n", 1)
            .replacen("line 10\n", "KEPT HUNK\n", 1);
    write(&ord, "work.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = StashPushArgs {
        message: Some("partial stash".to_owned()),
        force: false,
        patch: true,
        paths: Vec::new(),
    };
    let mut input = Cursor::new(b"y\nn\n".to_vec());
    stash_push_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input).unwrap();

    // Working copy keeps only hunk 2.
    let expected_wc = base.replacen("line 10\n", "KEPT HUNK\n", 1);
    assert_eq!(
        fs::read_to_string(ord.work().join("work.txt")).unwrap(),
        expected_wc
    );

    let list_text = stdout(&ok(ord.run(["stash", "list"])));
    assert!(list_text.contains("partial stash"), "{list_text}");

    // `ord stash pop` cleanly 3-way merges hunk 1 back onto hunk 2.
    ok(ord.run(["stash", "pop"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("work.txt")).unwrap(),
        edited
    );
    ok(ord.run(["verify"]));
}

#[test]
fn stash_push_with_paths_stashes_only_named_paths() {
    let ord = OrdHarness::new("stash-push-paths");
    init_repo(&ord);

    write(&ord, "a.txt", b"base a\n");
    write(&ord, "b.txt", b"base b\n");
    ok(ord.run(["save", "-m", "base"]));

    write(&ord, "a.txt", b"edited a\n");
    write(&ord, "b.txt", b"edited b\n");

    ok(ord.run(["stash", "push", "-m", "only a", "a.txt"]));

    // `a.txt` was stashed and reverted; `b.txt` remains edited in working copy.
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "base a\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("b.txt")).unwrap(),
        "edited b\n"
    );

    // Popping merges `a.txt` back while keeping `b.txt` edits intact.
    ok(ord.run(["stash", "pop"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("a.txt")).unwrap(),
        "edited a\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("b.txt")).unwrap(),
        "edited b\n"
    );
    ok(ord.run(["verify"]));
}

struct MutatingPromptInput<F: FnOnce()> {
    inner: Cursor<Vec<u8>>,
    hook: Option<F>,
}

impl<F: FnOnce()> Read for MutatingPromptInput<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(hook) = self.hook.take() {
            hook();
        }
        self.inner.read(buf)
    }
}

impl<F: FnOnce()> BufRead for MutatingPromptInput<F> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if let Some(hook) = self.hook.take() {
            hook();
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn patch_mode_aborts_on_concurrent_working_copy_or_oplog_modification() {
    let ord = OrdHarness::new("patch-concurrent-modify");
    init_repo(&ord);

    let base = base_ten_lines();
    write(&ord, "app.txt", base.as_bytes());
    ok(ord.run(["save", "-m", "base"]));

    let edited = base.replacen("line 1\n", "EDITED\n", 1);
    write(&ord, "app.txt", edited.as_bytes());

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());

    // 1. Concurrent working-copy file edit during `ord restore -p` prompt aborts cleanly.
    let newer_edit = base.replacen("line 1\n", "NEWER CONCURRENT EDIT\n", 1);
    let file_path = ord.work().join("app.txt");
    let newer_clone = newer_edit.clone();
    let mut input = MutatingPromptInput {
        inner: Cursor::new(b"y\n".to_vec()),
        hook: Some(move || {
            fs::write(&file_path, newer_clone.as_bytes()).unwrap();
        }),
    };
    let args = RestoreArgs {
        from: None,
        force: false,
        patch: true,
        dry_run: false,
        paths: Vec::new(),
    };
    let err = restore_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut input)
        .unwrap_err();
    assert!(
        err.to_string().contains("please retry"),
        "expected retry error on concurrent WC change, got: {err}"
    );
    // Newer concurrent edit must NOT have been overwritten.
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        newer_edit
    );

    // 2. Concurrent oplog mutation during `ord stash push -p` prompt proves no lock
    //    is held while prompting and aborts cleanly before mutating.
    let mut input2 = MutatingPromptInput {
        inner: Cursor::new(b"y\n".to_vec()),
        hook: Some(|| {
            ok(ord.run(["save", "-m", "concurrent save"]));
        }),
    };
    let stash_args = StashPushArgs {
        message: Some("should abort".to_owned()),
        force: false,
        patch: true,
        paths: Vec::new(),
    };
    let err2 = stash_push_with_terminal_and_input_for_test(
        &stash_args,
        &ctx,
        &key_store,
        true,
        &mut input2,
    )
    .unwrap_err();
    assert!(
        err2.to_string().contains("please retry"),
        "expected retry error on concurrent oplog change, got: {err2}"
    );
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    ok(ord.run(["verify"]));
}
