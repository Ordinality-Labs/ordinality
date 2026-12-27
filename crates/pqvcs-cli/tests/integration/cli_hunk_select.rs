//! Integration tests for interactive hunk selection (`-p`/`--patch`, `-i`/`--interactive`)
//! across `ord save`, `ord split`, and `ord squash`.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
use pqvcs_cli::commands::split::{split_with_terminal_and_input_for_test, SplitArgs};
use pqvcs_cli::commands::squash::{squash_with_terminal_and_input_for_test, SquashArgs};
use pqvcs_cli::commands::RunContext;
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
}
