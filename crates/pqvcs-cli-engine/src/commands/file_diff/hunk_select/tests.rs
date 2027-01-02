use std::io::Cursor;

use super::*;
use crate::term::strip_ansi;

fn dummy_entry() -> Entry {
    Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy"),
    }
}

fn no_editor() -> Result<InteractiveEditor, CliError> {
    Err(CliError::Editor("no editor configured".to_owned()))
}

fn text_candidate(path: &[u8], before: &[u8], after: &[u8]) -> FileDiffCandidate {
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    FileDiffCandidate {
        path: path.to_vec(),
        kind: FileDiffKind::TextHunks {
            base_bytes: before.to_vec(),
            base_entry: dummy_entry(),
            target_kind: EntryKind::File,
            hunks,
        },
    }
}

#[test]
fn split_hunk_splits_compound_hunk_into_non_overlapping_subhunks() {
    let before = b"a\nb\nc\nd\ne\n";
    let after = b"a\nB\nc\nD\ne\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1, "expected one compound hunk");

    let parts = split_hunk(&hunks[0]).expect("compound hunk must be splittable");
    assert_eq!(parts.len(), 2);

    // First sub-hunk only
    assert_eq!(
        apply_hunks_exact(before, &[parts[0].clone()]).unwrap(),
        b"a\nB\nc\nd\ne\n"
    );
    // Second sub-hunk only
    assert_eq!(
        apply_hunks_exact(before, &[parts[1].clone()]).unwrap(),
        b"a\nb\nc\nD\ne\n"
    );
    // Both sub-hunks together
    assert_eq!(apply_hunks_exact(before, &parts).unwrap(), after);
}

#[test]
fn split_hunk_returns_none_for_atomic_hunk() {
    let before = b"line1\nline2\nline3\n";
    let after = b"line1\nLINE2\nline3\n";
    let hunks = diff_text_hunks(before, after, DEFAULT_CONTEXT_LINES);
    assert_eq!(hunks.len(), 1);
    assert!(split_hunk(&hunks[0]).is_none());
}

#[test]
fn prompt_select_hunks_handles_split_accept_skip_all_drop_quit_help() {
    let before = b"a\nb\nc\nd\ne\n";
    let after = b"a\nB\nc\nD\ne\n";
    let candidates = vec![text_candidate(b"file.txt", before, after)];

    let mut input = Cursor::new(b"?\ns\ny\nn\n");
    let mut out = Vec::new();
    let selection = prompt_select_hunks(
        &candidates,
        "Save",
        &mut input,
        &mut out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &no_editor(),
    )
    .unwrap();
    assert!(selection.has_accepted());
    let SelectedFile::TextHunks {
        accepted, rejected, ..
    } = &selection.files[0]
    else {
        panic!("expected TextHunks");
    };
    assert_eq!(accepted.len(), 1);
    assert_eq!(rejected.len(), 1);
    assert_eq!(
        apply_hunks_exact(before, accepted).unwrap(),
        b"a\nB\nc\nd\ne\n"
    );
    assert_eq!(
        apply_hunks_exact(before, rejected).unwrap(),
        b"a\nb\nc\nD\ne\n"
    );

    let output = String::from_utf8(out).unwrap();
    assert!(!output.contains('\x1b'));
    assert!(output.contains("k - go back to the previous hunk"));
    assert!(output.contains("u - undo the last decision (including splits)"));
    assert!(output.contains("[1/1] Save this hunk"));
    assert!(output.contains("[1/2] Save this hunk"));
    assert!(output.contains("[2/2] Save this hunk"));
    assert!(output.contains("done: 1 hunk selected, 1 skipped\n"));
}

#[test]
fn styled_output_matches_plain_after_strip_ansi_and_emits_intraline_emphasis() {
    let before = b"let count = 1;\nno_newline_old";
    let after = b"let count = 2;\nno_newline_new";

    let added_lines: String = (1..=25).map(|i| format!("added line {i}\n")).collect();
    let added_preview = format_whole_file_preview(added_lines.as_bytes(), '+');
    let deleted_preview = format_whole_file_preview(b"goodbye\nworld\n", '-');

    let candidates = vec![
        text_candidate(b"src/lib.rs", before, after),
        FileDiffCandidate {
            path: b"new.txt".to_vec(),
            kind: FileDiffKind::WholeFile {
                before: None,
                after: Some(dummy_entry()),
                summary: "new file (100644)".to_owned(),
                preview: added_preview,
            },
        },
        FileDiffCandidate {
            path: b"old.txt".to_vec(),
            kind: FileDiffKind::WholeFile {
                before: Some(dummy_entry()),
                after: None,
                summary: "deleted file (100644)".to_owned(),
                preview: deleted_preview,
            },
        },
    ];

    let editor = no_editor();
    let script = b"y\ny\nn\n";
    let mut plain_in = Cursor::new(script);
    let mut plain_out = Vec::new();
    prompt_select_hunks(
        &candidates,
        "Save",
        &mut plain_in,
        &mut plain_out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();

    let mut color_in = Cursor::new(script);
    let mut color_out = Vec::new();
    prompt_select_hunks(
        &candidates,
        "Save",
        &mut color_in,
        &mut color_out,
        Style::colored(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();

    let plain = String::from_utf8(plain_out).unwrap();
    let colored = String::from_utf8(color_out).unwrap();

    assert!(
        !plain.contains('\x1b'),
        "Style::plain() must emit zero ANSI escapes:\n{plain}"
    );
    assert_eq!(strip_ansi(&colored), plain);

    // Semantic headers and markers
    assert!(colored.contains("\x1b[1m--- a/src/lib.rs\x1b[0m"));
    assert!(colored.contains("\x1b[1m+++ b/src/lib.rs\x1b[0m"));
    assert!(colored.contains("\x1b[1;36m@@ "));
    assert!(colored.contains("\x1b[2m\\ No newline at end of file\x1b[0m"));

    // Bounded intraline emphasis on paired -/+ lines (`1` -> `2`)
    assert!(
        colored.contains("\x1b[1;7;31m1\x1b[0m"),
        "expected deleted intraline emphasis:\n{colored}"
    );
    assert!(
        colored.contains("\x1b[1;7;32m2\x1b[0m"),
        "expected added intraline emphasis:\n{colored}"
    );

    // Whole-file previews and truncation marker
    assert!(colored.contains("\x1b[32m+added line 1\x1b[0m"));
    assert!(colored.contains("\x1b[2m  ... (truncated)\x1b[0m"));
    assert!(colored.contains("\x1b[31m-goodbye\x1b[0m"));

    // Progress counters and final summary
    assert!(colored.contains("\x1b[1m[1/1]\x1b[0m Save this hunk"));
    assert!(colored.contains("\x1b[1m[2/3]\x1b[0m Save this file"));
    assert!(colored.contains("\x1b[1m[3/3]\x1b[0m Save this file"));
    assert!(colored.contains(
        "\x1b[1;32mdone:\x1b[0m 1 hunk selected, 0 skipped; 1 file selected, 1 skipped\n"
    ));
}

#[test]
fn untrusted_ansi_bytes_are_escaped_before_styling() {
    let before = b"safe \x1b[31mred\n";
    let after = b"safe \x1b[32mgreen\n";
    let candidates = vec![text_candidate(b"evil\x1b[2J.txt", before, after)];

    let editor = no_editor();
    let mut plain_in = Cursor::new(b"y\n");
    let mut plain_out = Vec::new();
    prompt_select_hunks(
        &candidates,
        "Save",
        &mut plain_in,
        &mut plain_out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();

    let mut color_in = Cursor::new(b"y\n");
    let mut color_out = Vec::new();
    prompt_select_hunks(
        &candidates,
        "Save",
        &mut color_in,
        &mut color_out,
        Style::colored(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();

    let plain = String::from_utf8(plain_out).unwrap();
    let colored = String::from_utf8(color_out).unwrap();

    assert!(!plain.contains('\x1b'));
    assert!(!colored.contains("\x1b[2J"));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn back_and_undo_navigation_updates_progress_and_undoes_splits() {
    let before = b"a\nb\nc\nd\ne\n";
    let after = b"a\nB\nc\nD\ne\n";
    let candidates = vec![text_candidate(b"compound.txt", before, after)];

    // 1. Try `k` and `u` at index 1 (no-ops with feedback).
    // 2. Split (`s`) -> [1/2], accept sub-hunk 1 (`y`) -> [2/2].
    // 3. Step back (`k`) -> [1/2], change mind to skip (`n`) -> [2/2].
    // 4. Undo (`u`) -> back to [1/2], undo (`u`) -> back to [1/2] (before first `y`),
    //    undo (`u`) -> collapses split back to [1/1]!
    // 5. Accept whole compound hunk (`y`).
    let script = b"k\nu\ns\ny\nk\nn\nu\nu\nu\ny\n";
    let mut input = Cursor::new(script);
    let mut out = Vec::new();
    let selection = prompt_select_hunks(
        &candidates,
        "Include",
        &mut input,
        &mut out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &no_editor(),
    )
    .unwrap();

    let SelectedFile::TextHunks {
        accepted, rejected, ..
    } = &selection.files[0]
    else {
        panic!("expected TextHunks");
    };
    assert_eq!(accepted.len(), 1);
    assert!(rejected.is_empty());
    assert_eq!(apply_hunks_exact(before, accepted).unwrap(), after);

    let output = String::from_utf8(out).unwrap();
    assert!(output.contains("No previous hunk.\n"));
    assert!(output.contains("Nothing to undo.\n"));
    assert!(output.contains("Split into 2 hunks.\n"));
    assert!(output.contains("[1/2] Include this hunk"));
    assert!(output.contains("[2/2] Include this hunk"));
    // After undoing the split, progress returns to [1/1]
    assert!(
        output.matches("[1/1] Include this hunk").count() >= 2,
        "expected [1/1] prompt before split and after undoing split:\n{output}"
    );
    assert!(output.contains("done: 1 hunk selected, 0 skipped\n"));
}

#[test]
fn progress_updates_across_multi_hunk_all_drop_and_invalid_hint() {
    let before: String = (1..=20).map(|i| format!("line {i}\n")).collect();
    let after = before
        .replacen("line 1\n", "ONE\n", 1)
        .replacen("line 10\n", "TEN\n", 1)
        .replacen("line 20\n", "TWENTY\n", 1);
    let candidates = vec![text_candidate(
        b"multi.txt",
        before.as_bytes(),
        after.as_bytes(),
    )];

    // Invalid input -> hint mentions k and u; accept hunk 1 (`y`), step back (`k`),
    // skip hunk 1 (`n`), accept remaining (`a`).
    let mut input = Cursor::new(b"x\ny\nk\nn\na\n");
    let mut out = Vec::new();
    let editor = no_editor();
    let selection = prompt_select_hunks(
        &candidates,
        "Squash",
        &mut input,
        &mut out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();

    let SelectedFile::TextHunks {
        accepted, rejected, ..
    } = &selection.files[0]
    else {
        panic!("expected TextHunks");
    };
    assert_eq!(accepted.len(), 2);
    assert_eq!(rejected.len(), 1);

    let output = String::from_utf8(out).unwrap();
    assert!(output.contains("Invalid response; enter y, n, s, e, k, g, u, a, d, q, or ?.\n"));
    assert!(output.contains("[1/3] Squash this hunk"));
    assert!(output.contains("[2/3] Squash this hunk"));
    assert!(output.contains("done: 2 hunks selected, 1 skipped\n"));

    // Test `d` (drop remaining)
    let mut input_d = Cursor::new(b"y\nd\n");
    let mut out_d = Vec::new();
    let sel_d = prompt_select_hunks(
        &candidates,
        "Squash",
        &mut input_d,
        &mut out_d,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();
    let SelectedFile::TextHunks {
        accepted: acc_d,
        rejected: rej_d,
        ..
    } = &sel_d.files[0]
    else {
        panic!("expected TextHunks");
    };
    assert_eq!(acc_d.len(), 1);
    assert_eq!(rej_d.len(), 2);
    assert!(String::from_utf8(out_d)
        .unwrap()
        .contains("done: 1 hunk selected, 2 skipped\n"));
}

#[test]
fn quit_and_eof_emit_styled_selection_summary() {
    let before: String = (1..=10).map(|i| format!("line {i}\n")).collect();
    let after = before
        .replacen("line 1\n", "ONE\n", 1)
        .replacen("line 10\n", "TEN\n", 1);
    let candidates = vec![text_candidate(
        b"notes.txt",
        before.as_bytes(),
        after.as_bytes(),
    )];

    let editor = no_editor();
    // Explicit `q` after accepting hunk 1
    let mut q_in = Cursor::new(b"y\nq\n");
    let mut q_out = Vec::new();
    let q_sel = prompt_select_hunks(
        &candidates,
        "Save",
        &mut q_in,
        &mut q_out,
        Style::colored(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();
    assert!(q_sel.has_accepted());
    let q_text = String::from_utf8(q_out).unwrap();
    assert!(q_text.contains("\x1b[1;33mquit:\x1b[0m 1 hunk selected, 1 skipped\n"));

    // EOF on first hunk
    let mut eof_in = Cursor::new(b"");
    let mut eof_out = Vec::new();
    let eof_sel = prompt_select_hunks(
        &candidates,
        "Save",
        &mut eof_in,
        &mut eof_out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();
    assert!(!eof_sel.has_accepted());
    let eof_text = String::from_utf8(eof_out).unwrap();
    assert!(eof_text.contains("\nquit: 0 hunks selected, 2 skipped\n"));
}

#[test]
fn materialize_selected_and_remaining_share_warm_tree_cache_with_ancestor_only_reads() {
    use pqvcs_cli_core::wc::tree::{build_tree, validate_ord_tree_budget_cached, TreeStatsIndex};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::Tree;
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel::KernelError;
    use std::cell::RefCell;

    struct TreeReadCounter<'a> {
        inner: &'a dyn ObjectStore,
        tree_reads: RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for TreeReadCounter<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            let bytes = self.inner.get(id)?;
            if Tree::decode(&bytes).is_ok() {
                self.tree_reads.borrow_mut().push(id.clone());
            }
            Ok(bytes)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let alg = HashAlgorithm::Sha384;
    let store = MemoryStore::new(alg);
    let mut base_flat = BTreeMap::new();
    for d1 in 0..6u8 {
        for d2 in 0..4u8 {
            for f in 0..2u8 {
                let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                let content = format!("line 1 ({d1},{d2},{f})\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\nline 9\nline 10\n");
                let blob_id =
                    store_file(&store, alg, content.as_bytes(), &ChunkerParams::default()).unwrap();
                base_flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob_id,
                    },
                );
            }
        }
    }
    let base_tree = build_tree(&store, &base_flat).unwrap();

    let target_path = b"d2/s1/f0.txt".to_vec();
    let base_bytes = b"line 1 (2,1,0)\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\nline 9\nline 10\n";
    let target_bytes = b"LINE 1 (2,1,0)\nline 2\nline 3\nline 4\nline 5\nline 6\nline 7\nline 8\nline 9\nLINE 10\n";
    let target_blob = store_file(&store, alg, target_bytes, &ChunkerParams::default()).unwrap();
    let mut target_flat = base_flat.clone();
    let base_entry = base_flat.get(&target_path).unwrap().clone();
    target_flat.insert(
        target_path.clone(),
        Entry {
            kind: EntryKind::File,
            target: target_blob,
        },
    );
    let target_tree = build_tree(&store, &target_flat).unwrap();

    // Pre-populate persistent TreeStatsIndex with both base_tree and target_tree root stats
    // (simulating warm `.ord/tree-stats.cache` from prior scans/saves).
    let mut index = TreeStatsIndex::default();
    let mut warmup = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut warmup, &base_tree, b"").unwrap();
    validate_ord_tree_budget_cached(&mut warmup, &target_tree, b"").unwrap();
    index.insert(
        base_tree.clone(),
        warmup.cached_root_stats(&base_tree).unwrap(),
    );
    index.insert(
        target_tree.clone(),
        warmup.cached_root_stats(&target_tree).unwrap(),
    );

    let hunks = diff_text_hunks(base_bytes, target_bytes, 1);
    assert_eq!(hunks.len(), 2);
    let selection = HunkSelection {
        files: vec![SelectedFile::TextHunks {
            path: target_path.clone(),
            base_bytes: base_bytes.to_vec(),
            base_entry,
            target_kind: EntryKind::File,
            accepted: vec![hunks[0].clone()],
            rejected: vec![hunks[1].clone()],
        }],
        aborted: false,
    };

    let counter = TreeReadCounter {
        inner: &store,
        tree_reads: RefCell::new(Vec::new()),
    };
    let mut shared_cache = TreeCache::new(&counter);
    shared_cache.seed_stats_from_index(&index);

    let selected_tree =
        materialize_selected_tree(&mut shared_cache, &counter, alg, &base_tree, &selection)
            .unwrap();
    let remaining_tree =
        materialize_remaining_tree(&mut shared_cache, &counter, alg, &target_tree, &selection)
            .unwrap();

    assert_ne!(selected_tree, base_tree);
    assert_ne!(remaining_tree, target_tree);
    assert_ne!(selected_tree, remaining_tree);
    // Out of 31 total directories in each tree (62 across both), warm delta
    // patching must read only the 3 ancestor trees per call (<= 6 total).
    let reads = counter.tree_reads.borrow().len();
    assert!(
        reads <= 6,
        "warm shared TreeCache hunk materialization should read only O(depth) ancestors, got {reads}"
    );
}

#[test]
fn missing_editor_error_is_deferred_until_e_and_crlf_display_has_no_x0d() {
    let before = b"alpha\r\nbeta\r\nmid\rinner\r\n";
    let after = b"alpha\r\nBETA\r\nmid\rinner\r\n";
    let candidates = vec![text_candidate(b"win.txt", before, after)];
    let editor = no_editor();

    // Pressing `e` reports the deferred editor error without aborting, then `y` succeeds.
    let mut input = Cursor::new(b"e\ny\n");
    let mut out = Vec::new();
    let selection = prompt_select_hunks(
        &candidates,
        "Restore",
        &mut input,
        &mut out,
        Style::plain(),
        DiffSyntaxMode::Auto,
        &editor,
    )
    .unwrap();
    assert!(selection.has_accepted());

    let output = String::from_utf8(out).unwrap();
    assert!(
        output.contains("Edit rejected: no editor configured\n"),
        "{output}"
    );
    assert!(output.contains(" alpha\n"), "{output}");
    assert!(output.contains("-beta\n"), "{output}");
    assert!(output.contains("+BETA\n"), "{output}");
    assert!(output.contains(" mid\\x0dinner\n"), "{output}");
    assert!(!output.contains("alpha\\x0d"), "{output}");
    assert!(!output.contains("BETA\\x0d"), "{output}");
}

#[test]
fn prompt_select_hunks_highlights_syntax_and_honors_never_and_bounds() {
    let long_ctx = format!("let s = \"{}\";\n", "a".repeat(1100));
    let before = format!(
        "fn main() {{\n    let msg = \"old\";\n    let n = 42;\n    // \x1b[31mraw\n{long_ctx}}}\n"
    );
    let after = format!(
        "fn main() {{\n    let msg = \"new\";\n    let n = 42;\n    // \x1b[31mraw\n{long_ctx}}}\n"
    );
    let candidates = vec![
        text_candidate(b"src/lib.rs", before.as_bytes(), after.as_bytes()),
        text_candidate(b"notes.unknownext", b"fn a() {}\n", b"fn b() {}\n"),
    ];
    let editor = no_editor();
    let style = Style::colored();

    let run = |s: Style, mode: DiffSyntaxMode| {
        let mut input = Cursor::new(b"y\ny\n");
        let mut out = Vec::new();
        prompt_select_hunks(&candidates, "Save", &mut input, &mut out, s, mode, &editor).unwrap();
        String::from_utf8(out).unwrap()
    };

    let plain = run(Style::plain(), DiffSyntaxMode::Auto);
    let auto_colored = run(style, DiffSyntaxMode::Auto);
    let never_colored = run(style, DiffSyntaxMode::Never);

    assert!(!plain.contains('\x1b'));
    assert_eq!(strip_ansi(&auto_colored), plain);
    assert_eq!(strip_ansi(&never_colored), plain);

    // Context and changed Rust tokens receive syntax SGR when enabled.
    assert!(
        auto_colored.contains(&style.syntax_keyword("fn")),
        "expected Rust keyword highlight on context line:\n{auto_colored}"
    );
    assert!(
        auto_colored.contains(&style.syntax_keyword("let")),
        "expected Rust keyword highlight on changed line:\n{auto_colored}"
    );
    assert!(
        auto_colored.contains(&style.syntax_number("42")),
        "expected Rust number highlight on context line:\n{auto_colored}"
    );
    // Embedded ANSI control bytes are escaped before styling.
    assert!(!auto_colored.contains("\x1b[31mraw"));
    assert!(auto_colored.contains("\\x1b[31mraw"));
    // Oversized line (> 1024 bytes) skips syntax tokenization.
    assert!(auto_colored.contains(&format!(" {long_ctx}")));

    // DiffSyntaxMode::Never suppresses syntax SGR while keeping diff/header styling.
    assert!(!never_colored.contains(&style.syntax_keyword("fn")));
    assert!(!never_colored.contains(&style.syntax_keyword("let")));
    assert!(never_colored.contains(&style.header("--- a/src/lib.rs")));

    // Unknown extension falls back to plain context line without syntax SGR.
    let unknown_section = auto_colored
        .split("--- a/notes.unknownext")
        .nth(1)
        .expect("unknownext section");
    assert!(!unknown_section.contains(&style.syntax_keyword("fn")));
}
