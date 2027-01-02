use pqvcs_kernel::hash::HashAlgorithm;

use super::*;
use crate::term::strip_ansi;

#[test]
fn failure_after_a_snapshot_names_it() {
    let snapshot = ObjectId::of_encoded(HashAlgorithm::Sha384, b"snapshot");
    let error = after_snapshot(Some(&snapshot), CliError::NothingToUndo);
    match error {
        CliError::RecordedThenFailed { op, source } => {
            assert_eq!(op, id_prefix(&snapshot));
            assert!(matches!(*source, CliError::NothingToUndo));
        }
        other => panic!("expected RecordedThenFailed, got {other:?}"),
    }
}

#[test]
fn failure_without_a_snapshot_is_unchanged() {
    let error = after_snapshot(None, CliError::NothingToUndo);
    assert!(matches!(error, CliError::NothingToUndo));
}

#[test]
fn undo_dry_run_skips_untouched_sibling_directories() {
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel_test_support::CountingStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |s: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: s.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let untouched = put_tree(vec![TreeEntry {
        name: b"keep.txt".to_vec(),
        kind: EntryKind::File,
        target: blob(b"keep"),
    }]);
    let touched_from = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v2"),
        },
        TreeEntry {
            name: b"added.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"added"),
        },
    ]);
    let touched_to = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v1"),
        },
        TreeEntry {
            name: b"removed.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"removed"),
        },
    ]);
    let from_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_from,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);
    let to_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_to,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);

    let counting = CountingStore::new(&store);
    let rendered = render_dry_run_preview(
        &counting,
        "would undo test",
        &from_root,
        &to_root,
        Style::plain(),
    )
    .unwrap();
    assert_eq!(
        rendered,
        "would undo test\n\
             remove touched/added.txt\n\
             revert touched/edit.txt\n\
             restore touched/removed.txt\n\
             3 paths to change: 1 revert, 1 remove, 1 restore\n"
    );
    assert!(
        !counting.get_ids().contains(&untouched),
        "untouched sibling directory must not be decoded during undo --dry-run"
    );

    let colored = render_dry_run_preview(
        &store,
        "would undo test",
        &from_root,
        &to_root,
        Style::colored(),
    )
    .unwrap();
    assert!(
        colored.contains("\x1b["),
        "expected ANSI escapes: {colored}"
    );
    assert_eq!(strip_ansi(&colored), rendered);
}

#[test]
fn render_undo_done_formats_counts_and_all_checkout_notices() {
    use pqvcs_kernel::history::ChangeId;

    let rescue_op = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-op");
    let rescue_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rescue-rev");
    let rescue_change = ChangeId([0xab; 16]);
    let rescue_prefix: String = rescue_change.render().chars().take(8).collect();

    let report = checkout::CheckoutReport {
        rescued: vec![rescue_rev.clone()],
        rescues: vec![checkout::Rescue {
            op: rescue_op,
            revision: rescue_rev,
            change: rescue_change,
            paths: vec![b"dirty.txt".to_vec(), b"other.txt".to_vec()],
        }],
        unmaterialized: vec![b"bad\npath.txt".to_vec()],
        pending: vec![b"locked.txt".to_vec()],
        written: vec![b"a.txt".to_vec(), b"b.txt".to_vec()],
        removed: vec![b"c.txt".to_vec()],
        left: vec![b"left\x1bfile.txt".to_vec()],
    };

    let plain = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "snapshot",
        &report,
        &[],
        Style::plain(),
    );
    assert_eq!(
        plain,
        format!(
            "undid sha384:0123456789ab (snapshot)\n\
                 written a.txt\n\
                 written b.txt\n\
                 removed c.txt\n\
                 3 paths changed: 2 written, 1 removed\n\
                 rescued 2 files into {rescue_prefix}\n\
                 unmaterialized bad\\x0apath.txt\n\
                 pending locked.txt\n\
                 left left\\x1bfile.txt\n"
        )
    );
    assert!(!plain.contains('\x1b'), "plain output must have no ANSI");

    let colored = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "snapshot",
        &report,
        &[],
        Style::colored(),
    );
    assert!(
        colored.contains("\x1b["),
        "expected ANSI escapes: {colored}"
    );
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_undo_done_handles_zero_changes_and_redo_action() {
    let report = checkout::CheckoutReport::default();
    let plain = render_undo_done(
        "redid",
        "sha384:fedcba987654",
        "save",
        &report,
        &[],
        Style::plain(),
    );
    assert_eq!(
        plain,
        "redid sha384:fedcba987654 (save)\nno working-copy path changes\n"
    );
    let colored = render_undo_done(
        "redid",
        "sha384:fedcba987654",
        "save",
        &report,
        &[],
        Style::colored(),
    );
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_undo_done_includes_branch_deltas_and_escapes_control_chars() {
    use pqvcs_cli_engine::commands::log_helpers::{hex_prefix, HEX_PREFIX};

    let wc = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc");
    let r1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"r1");
    let r2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"r2");
    let r3 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"r3");

    let before = View::new(
        wc.clone(),
        vec![
            (b"drop\x1bname".to_vec(), r1.clone()),
            (b"main".to_vec(), r1.clone()),
        ],
    )
    .unwrap();
    let after = View::new(
        wc,
        vec![
            (b"add\nbranch".to_vec(), r3.clone()),
            (b"main".to_vec(), r2.clone()),
        ],
    )
    .unwrap();
    let deltas = diff_branches(Some(&before), &after);
    assert_eq!(deltas.len(), 3);

    let report = checkout::CheckoutReport {
        written: vec![b"dir/bad\nfile.txt".to_vec()],
        removed: vec![b"old\x1bfile.txt".to_vec()],
        ..Default::default()
    };

    let plain = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "branch",
        &report,
        &deltas,
        Style::plain(),
    );
    assert!(!plain.contains('\x1b'), "plain output must have no ANSI");
    let r1_hex = hex_prefix(r1.digest(), HEX_PREFIX);
    let r2_hex = hex_prefix(r2.digest(), HEX_PREFIX);
    let r3_hex = hex_prefix(r3.digest(), HEX_PREFIX);
    assert_eq!(
        plain,
        [
            "undid sha384:0123456789ab (branch)\n",
            "written dir/bad\\x0afile.txt\n",
            "removed old\\x1bfile.txt\n",
            "2 paths changed: 1 written, 1 removed\n",
            "branches (3):\n",
            &format!("  added   add\\x0abranch -> {r3_hex}\n"),
            &format!("  deleted drop\\x1bname (was {r1_hex})\n"),
            &format!("  moved   main: {r1_hex} -> {r2_hex}\n"),
        ]
        .concat()
    );

    let colored = render_undo_done(
        "undid",
        "sha384:0123456789ab",
        "branch",
        &report,
        &deltas,
        Style::colored(),
    );
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn undo_and_redo_args_accept_stat_and_patch_across_modes() {
    use clap::Parser;

    use crate::commands::redo::RedoArgs;

    #[derive(Debug)]
    struct UndoCli {
        args: UndoArgs,
    }

    impl clap::CommandFactory for UndoCli {
        fn command() -> clap::Command {
            <Self as clap::Args>::augment_args(clap::Command::new("undo"))
        }

        fn command_for_update() -> clap::Command {
            Self::command()
        }
    }

    impl clap::Parser for UndoCli {}

    impl clap::Args for UndoCli {
        fn augment_args(cmd: clap::Command) -> clap::Command {
            <UndoArgs as clap::Args>::augment_args(cmd).arg(
                pqvcs_cli_runtime::cli_args::flag("json")
                    .long("json")
                    .global(true),
            )
        }

        fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
            Self::augment_args(cmd)
        }
    }

    impl clap::FromArgMatches for UndoCli {
        fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
            Self::from_arg_matches_mut(&mut matches.clone())
        }

        fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
            Ok(Self {
                args: <UndoArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            })
        }

        fn update_from_arg_matches(
            &mut self,
            matches: &clap::ArgMatches,
        ) -> Result<(), clap::Error> {
            *self = Self::from_arg_matches(matches)?;
            Ok(())
        }
    }

    #[derive(Debug)]
    struct RedoCli {
        args: RedoArgs,
    }

    impl clap::CommandFactory for RedoCli {
        fn command() -> clap::Command {
            <Self as clap::Args>::augment_args(clap::Command::new("redo"))
        }

        fn command_for_update() -> clap::Command {
            Self::command()
        }
    }

    impl clap::Parser for RedoCli {}

    impl clap::Args for RedoCli {
        fn augment_args(cmd: clap::Command) -> clap::Command {
            <RedoArgs as clap::Args>::augment_args(cmd)
        }

        fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
            Self::augment_args(cmd)
        }
    }

    impl clap::FromArgMatches for RedoCli {
        fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
            Self::from_arg_matches_mut(&mut matches.clone())
        }

        fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
            Ok(Self {
                args: <RedoArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            })
        }

        fn update_from_arg_matches(
            &mut self,
            matches: &clap::ArgMatches,
        ) -> Result<(), clap::Error> {
            *self = Self::from_arg_matches(matches)?;
            Ok(())
        }
    }

    let cases: &[(&[&str], bool, bool)] = &[
        (&["undo", "--stat"], true, false),
        (&["undo", "--yes"], false, false),
        (&["undo", "-y", "--stat"], true, false),
        (&["undo", "--patch"], false, true),
        (&["undo", "-p"], false, true),
        (&["undo", "--stat", "-p"], true, true),
        (
            &["undo", "--op", "abcd", "--yes", "--stat", "--patch"],
            true,
            true,
        ),
        (
            &["undo", "--op", "abcd", "--selective", "--stat", "-p"],
            true,
            true,
        ),
        (&["undo", "--revision", "@-", "--stat", "-p"], true, true),
        (
            &["undo", "--run", "deadbeef", "--stat", "--patch"],
            true,
            true,
        ),
    ];
    for (argv, expect_stat, expect_patch) in cases {
        let parsed = UndoCli::try_parse_from(*argv)
            .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert_eq!(parsed.args.stat, *expect_stat, "argv={argv:?}");
        assert_eq!(parsed.args.patch, *expect_patch, "argv={argv:?}");
    }

    // Bare `ord undo -i` and selective modes accept -i/--interactive, repeatable --hunks, and path/exclude filters.
    let valid_selective: &[&[&str]] = &[
        &["undo", "-i"],
        &["undo", "--interactive"],
        &["undo", "-i", "--yes"],
        &["undo", "-i", "--stat", "-p", "--force"],
        &["undo", "--revision", "@-", "-i"],
        &["undo", "--run", "deadbeef", "--interactive"],
        &["undo", "--op", "abcd", "--selective", "-i"],
        &[
            "undo",
            "--revision",
            "@-",
            "--hunks",
            "src/lib.rs:1,3",
            "--hunks",
            "README.md:1",
            "--dry-run",
            "-p",
        ],
        &[
            "undo", "--run", "deadbeef", "--hunks", "a.txt:2", "--yes", "--json",
        ],
        &[
            "undo",
            "--op",
            "abcd",
            "--selective",
            "--hunks",
            "src/lib.rs:1,3",
            "--yes",
            "--json",
        ],
        &[
            "undo",
            "--op",
            "abcd",
            "--selective",
            "--exclude",
            "keep.txt",
            "src/",
        ],
    ];
    for argv in valid_selective {
        let parsed = UndoCli::try_parse_from(*argv)
            .unwrap_or_else(|e| panic!("expected valid selective argv {argv:?}: {e}"));
        if argv.contains(&"-i") || argv.contains(&"--interactive") {
            assert!(parsed.args.interactive, "argv={argv:?}");
        }
        if argv.contains(&"--hunks") {
            assert!(!parsed.args.hunks.is_empty(), "argv={argv:?}");
        }
    }

    // Invalid flag combinations must be rejected by clap.
    let invalid: &[&[&str]] = &[
        &["undo", "-i", "--json"],
        &["undo", "-i", "--dry-run"],
        &["undo", "-i", "--hunks", "a.txt:1"],
        &["undo", "--op", "abcd", "-i"],
        &["undo", "--hunks", "a.txt:1"],
        &["undo", "--op", "abcd", "--hunks", "a.txt:1"],
        &["undo", "a.txt"],
        &["undo", "--exclude", "a.txt"],
        &["undo", "--op", "abcd", "a.txt"],
        &["undo", "--op", "abcd", "--exclude", "a.txt"],
        &["undo", "--revision", "@-", "-i", "--hunks", "a.txt:1"],
        &["undo", "--revision", "@-", "-i", "--dry-run"],
        &["undo", "--revision", "@-", "-i", "--json"],
        &["undo", "--run", "deadbeef", "-i", "--dry-run"],
        &["undo", "--op", "abcd", "--selective", "-i", "--json"],
    ];
    for argv in invalid {
        assert!(
            UndoCli::try_parse_from(*argv).is_err(),
            "expected clap to reject {argv:?}"
        );
    }

    let redo_cases: &[(&[&str], bool, bool)] = &[
        (&["redo"], false, false),
        (&["redo", "--stat"], true, false),
        (&["redo", "--patch"], false, true),
        (&["redo", "-p"], false, true),
        (&["redo", "-n", "--stat", "-p"], true, true),
    ];
    for (argv, expect_stat, expect_patch) in redo_cases {
        let parsed = RedoCli::try_parse_from(*argv)
            .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        assert_eq!(parsed.args.stat, *expect_stat, "argv={argv:?}");
        assert_eq!(parsed.args.patch, *expect_patch, "argv={argv:?}");
    }
}

#[test]
fn render_tree_diff_preview_skips_untouched_subtrees_and_preserves_ansi_parity() {
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel_test_support::CountingStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |s: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: s.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let untouched_blob = blob(b"untouched content\n");
    let untouched = put_tree(vec![TreeEntry {
        name: b"keep.txt".to_vec(),
        kind: EntryKind::File,
        target: untouched_blob.clone(),
    }]);
    let touched_from = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"line1\nv2\n"),
        },
        TreeEntry {
            name: b"added.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"added\n"),
        },
    ]);
    let touched_to = put_tree(vec![
        TreeEntry {
            name: b"edit.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"line1\nv1\n"),
        },
        TreeEntry {
            name: b"removed.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"removed\n"),
        },
    ]);
    let from_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_from,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);
    let to_root = put_tree(vec![
        TreeEntry {
            name: b"touched".to_vec(),
            kind: EntryKind::Directory,
            target: touched_to,
        },
        TreeEntry {
            name: b"untouched".to_vec(),
            kind: EntryKind::Directory,
            target: untouched.clone(),
        },
    ]);

    let counting = CountingStore::new(&store);
    let plain = render_tree_diff_preview(
        &counting,
        &from_root,
        &to_root,
        true,
        true,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    )
    .unwrap();
    assert!(!plain.contains('\x1b'), "plain output must have no ANSI");
    assert!(
        plain.contains("3 files changed"),
        "missing stat summary:\n{plain}"
    );
    assert!(
        plain.contains("diff --ord a/touched/edit.txt b/touched/edit.txt"),
        "{plain}"
    );
    assert!(
        plain.contains("-v2\n") && plain.contains("+v1\n"),
        "{plain}"
    );
    assert!(
        !counting.get_ids().contains(&untouched),
        "untouched sibling directory must not be decoded during --stat/--patch preview"
    );
    assert!(
        !counting.get_ids().contains(&untouched_blob),
        "untouched sibling blob must not be read during --stat/--patch preview"
    );

    let colored = render_tree_diff_preview(
        &store,
        &from_root,
        &to_root,
        true,
        true,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    )
    .unwrap();
    assert!(
        colored.contains("\x1b["),
        "expected ANSI escapes: {colored}"
    );
    assert_eq!(strip_ansi(&colored), plain);

    // No-op flags and equal trees produce empty output without reading blobs.
    let noop_counting = CountingStore::new(&store);
    assert_eq!(
        render_tree_diff_preview(
            &noop_counting,
            &from_root,
            &to_root,
            false,
            false,
            Style::plain(),
            PatchRenderMode::Raw,
        )
        .unwrap(),
        ""
    );
    assert_eq!(
        render_tree_diff_preview(
            &noop_counting,
            &from_root,
            &from_root,
            true,
            true,
            Style::plain(),
            PatchRenderMode::Raw,
        )
        .unwrap(),
        ""
    );
    assert!(noop_counting.get_ids().is_empty());
}

#[test]
fn redo_target_label_resolves_original_and_falls_back_cleanly() {
    use std::collections::HashMap;

    use pqvcs_kernel::crypto::KeyId;

    use super::redo_target_label_with;
    use crate::ops::IndexedOp;

    let make_op =
        |position: usize, tag: &[u8], op_type: u64, second_input: Option<ObjectId>| IndexedOp {
            position,
            op_id: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
            signer: KeyId([0u8; 48]),
            op_type,
            run: None,
            input_view: Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"in")),
            second_input,
            output_view: ObjectId::of_encoded(HashAlgorithm::Sha384, b"out"),
            created: Vec::new(),
            client_time: 0,
            undone: false,
        };

    let save_op = make_op(1, b"save-op", op_type::SAVE, None);
    let undo_of_save = make_op(2, b"undo-save", op_type::UNDO, Some(save_op.op_id.clone()));
    let undo_without_second = make_op(3, b"undo-none", op_type::UNDO, None);
    let undo_unknown = make_op(
        4,
        b"undo-unknown",
        op_type::UNDO,
        Some(ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing")),
    );
    let nested_undo = make_op(
        5,
        b"nested-undo",
        op_type::UNDO,
        Some(undo_of_save.op_id.clone()),
    );

    let ops: HashMap<ObjectId, &IndexedOp> = [
        (save_op.op_id.clone(), &save_op),
        (undo_of_save.op_id.clone(), &undo_of_save),
        (undo_without_second.op_id.clone(), &undo_without_second),
        (undo_unknown.op_id.clone(), &undo_unknown),
        (nested_undo.op_id.clone(), &nested_undo),
    ]
    .into_iter()
    .collect();
    let lookup = |id: &ObjectId| ops.get(id).copied();

    assert_eq!(
        redo_target_label_with(lookup, &undo_of_save),
        (id_prefix(&save_op.op_id), "save".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &undo_without_second),
        (id_prefix(&undo_without_second.op_id), "undo".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &undo_unknown),
        (id_prefix(&undo_unknown.op_id), "undo".to_owned())
    );
    assert_eq!(
        redo_target_label_with(lookup, &nested_undo),
        (id_prefix(&nested_undo.op_id), "undo".to_owned())
    );
}
