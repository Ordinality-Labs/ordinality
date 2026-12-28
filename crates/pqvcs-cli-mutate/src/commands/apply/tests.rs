use pqvcs_cli_engine::commands::apply_core::hunk::{
    apply_hunks_exact, diagnose_bytes_line_ending_mismatch, diagnose_hunk_line_ending_mismatch,
    expected_deleted_file, materialize_created_file, synthesize_three_way, LineEndingMismatch,
};

use super::parser::{parse_patch, strip_and_validate_path, HunkLineKind, PatchOp};
use crate::wc::merge::{merge_text, MergeOutcome};

#[test]
fn parses_standard_unified_diff_modify_create_delete() {
    let patch = b"\
diff --git a/src/a.txt b/src/a.txt
--- a/src/a.txt
+++ b/src/a.txt
@@ -1,3 +1,3 @@
 alpha
-beta
+BETA
 gamma
diff --git a/new.txt b/new.txt
new file mode 100755
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+#!/bin/sh
+echo hi
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1,2 +0,0 @@
-gone1
-gone2
";
    let files = parse_patch(patch, 1, false).unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].path, b"src/a.txt");
    assert_eq!(files[0].op, PatchOp::Modify);
    assert_eq!(files[0].hunks.len(), 1);

    assert_eq!(files[1].path, b"new.txt");
    assert_eq!(files[1].op, PatchOp::Create);
    assert!(files[1].executable);
    assert_eq!(
        materialize_created_file(&files[1].hunks).unwrap(),
        b"#!/bin/sh\necho hi\n"
    );

    assert_eq!(files[2].path, b"old.txt");
    assert_eq!(files[2].op, PatchOp::Delete);
    assert_eq!(
        expected_deleted_file(&files[2].hunks).unwrap(),
        b"gone1\ngone2\n"
    );
}

#[test]
fn handles_no_newline_at_end_of_file_markers() {
    let patch = b"\
--- a/file.txt
+++ b/file.txt
@@ -1,2 +1,2 @@
 first
-second
\\ No newline at end of file
+SECOND
\\ No newline at end of file
";
    let files = parse_patch(patch, 1, false).unwrap();
    let applied = apply_hunks_exact(b"first\nsecond", &files[0].hunks).unwrap();
    assert_eq!(applied, b"first\nSECOND");

    // Adding a trailing newline where none existed.
    let patch_add_nl = b"\
--- a/file.txt
+++ b/file.txt
@@ -1 +1 @@
-hello
\\ No newline at end of file
+hello
";
    let files2 = parse_patch(patch_add_nl, 1, false).unwrap();
    let applied2 = apply_hunks_exact(b"hello", &files2[0].hunks).unwrap();
    assert_eq!(applied2, b"hello\n");

    // Reversing restores the missing trailing newline.
    let files2_rev = parse_patch(patch_add_nl, 1, true).unwrap();
    let reverted = apply_hunks_exact(b"hello\n", &files2_rev[0].hunks).unwrap();
    assert_eq!(reverted, b"hello");
}

#[test]
fn reverse_swaps_create_delete_and_hunk_lines() {
    let patch = b"\
--- a/notes.txt
+++ b/notes.txt
@@ -1,3 +1,4 @@
 one
-two
+TWO
+two-point-five
 three
";
    let forward = parse_patch(patch, 1, false).unwrap();
    let updated = apply_hunks_exact(b"one\ntwo\nthree\n", &forward[0].hunks).unwrap();
    assert_eq!(updated, b"one\nTWO\ntwo-point-five\nthree\n");

    let reversed = parse_patch(patch, 1, true).unwrap();
    let back = apply_hunks_exact(&updated, &reversed[0].hunks).unwrap();
    assert_eq!(back, b"one\ntwo\nthree\n");
}

#[test]
fn rejects_binary_summary_without_payload() {
    let summary = b"\
diff --git a/img.png b/img.png
index 1111111..2222222 100644
Binary files a/img.png and b/img.png differ
";
    let err = parse_patch(summary, 1, false).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("--binary"), "{msg}");
}

#[test]
fn parses_pure_rename_and_copy_with_reverse() {
    let rename_only = b"\
diff --git a/old.rs b/new.rs
similarity index 100%
rename from old.rs
rename to new.rs
";
    let fwd = parse_patch(rename_only, 1, false).unwrap();
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].op, PatchOp::Rename);
    assert_eq!(fwd[0].old_path.as_deref(), Some(b"old.rs".as_slice()));
    assert_eq!(fwd[0].path, b"new.rs");
    assert!(fwd[0].hunks.is_empty());

    let rev = parse_patch(rename_only, 1, true).unwrap();
    assert_eq!(rev.len(), 1);
    assert_eq!(rev[0].op, PatchOp::Rename);
    assert_eq!(rev[0].old_path.as_deref(), Some(b"new.rs".as_slice()));
    assert_eq!(rev[0].path, b"old.rs");

    let copy_only = b"\
diff --git a/src.txt b/dst.txt
similarity index 100%
copy from src.txt
copy to dst.txt
";
    let fwd_copy = parse_patch(copy_only, 1, false).unwrap();
    assert_eq!(fwd_copy.len(), 1);
    assert_eq!(fwd_copy[0].op, PatchOp::Copy);
    assert_eq!(fwd_copy[0].old_path.as_deref(), Some(b"src.txt".as_slice()));
    assert_eq!(fwd_copy[0].path, b"dst.txt");

    let rev_copy = parse_patch(copy_only, 1, true).unwrap();
    assert_eq!(rev_copy.len(), 1);
    assert_eq!(rev_copy[0].op, PatchOp::Delete);
    assert_eq!(rev_copy[0].old_path.as_deref(), Some(b"src.txt".as_slice()));
    assert_eq!(rev_copy[0].path, b"dst.txt");
}

#[test]
fn rejects_unsafe_rename_and_copy_paths() {
    let bad_rename = b"\
diff --git a/old.rs b/../escape.rs
similarity index 100%
rename from old.rs
rename to ../escape.rs
";
    assert!(parse_patch(bad_rename, 1, false).is_err());

    let bad_copy = b"\
diff --git a/.ord/config b/copy.txt
similarity index 100%
copy from .ord/config
copy to copy.txt
";
    assert!(parse_patch(bad_copy, 1, false).is_err());
}

#[test]
fn rejects_unsafe_and_unportable_paths() {
    assert!(strip_and_validate_path(b"/etc/passwd", 0).is_err());
    assert!(strip_and_validate_path(b"/etc/passwd", 1).is_err());
    assert!(strip_and_validate_path(b"a/../escape.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/sub/../../escape.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/.ord/config", 1).is_err());
    assert!(strip_and_validate_path(b"a/.git/HEAD", 1).is_err());
    assert!(strip_and_validate_path(b"a/.o\xe2\x80\x8crd/config", 1).is_err());
    assert!(strip_and_validate_path(b"a/CON.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/NUL", 1).is_err());
    assert!(strip_and_validate_path(b"a/foo\\bar.txt", 1).is_err());
    assert!(strip_and_validate_path(b"a/foo\0bar.txt", 1).is_err());
    assert!(strip_and_validate_path(b"C:/Windows/win.ini", 0).is_err());

    assert_eq!(
        strip_and_validate_path(b"a/src/lib.rs", 1).unwrap(),
        b"src/lib.rs"
    );
    assert_eq!(
        strip_and_validate_path(b"src/lib.rs", 0).unwrap(),
        b"src/lib.rs"
    );
    assert_eq!(
        strip_and_validate_path(b"prefix/a/src/lib.rs", 2).unwrap(),
        b"src/lib.rs"
    );
}

#[test]
fn three_way_synthesis_merges_clean_hunk_and_conflicts_overlapping_hunk() {
    let patch = b"\
--- a/doc.txt
+++ b/doc.txt
@@ -1,3 +1,3 @@
 line1
-line2_base
+line2_patch
 line3
";
    let files = parse_patch(patch, 1, false).unwrap();
    let ours = b"line1\nline2_ours\nline3\n";
    assert!(apply_hunks_exact(ours, &files[0].hunks).is_err());

    let (base, theirs) = synthesize_three_way(ours, &files[0].hunks);
    assert_eq!(base, b"line1\nline2_base\nline3\n");
    assert_eq!(theirs, b"line1\nline2_patch\nline3\n");

    let outcome = merge_text(ours, &base, &theirs);
    assert!(
        matches!(outcome, MergeOutcome::Conflict { hunks: 1, .. }),
        "{outcome:?}"
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn sample_apply_args(save: bool) -> super::ApplyArgs {
    super::ApplyArgs {
        strip: 1,
        reverse: false,
        check: false,
        dry_run: false,
        three_way: true,
        save,
        message: None,
        no_verify: false,
        force: false,
        patches: Vec::new(),
    }
}

fn sample_apply_plan(with_conflicts: bool) -> super::ApplyPlan {
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::{Change, ChangeId};

    let tree = ObjectId::of_encoded(HashAlgorithm::Sha384, b"apply-test-tree");
    let current = Change {
        id: ChangeId([0x11; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: Vec::new(),
        time: 0,
    };
    let mut files = vec![
        super::FileOutcome {
            path: b"new.rs".to_vec(),
            old_path: None,
            status: super::FileOutcomeStatus::Created,
            hunks: 1,
            binary: false,
        },
        super::FileOutcome {
            path: b"src/lib.rs".to_vec(),
            old_path: None,
            status: super::FileOutcomeStatus::Modified,
            hunks: 2,
            binary: false,
        },
        super::FileOutcome {
            path: b"old.rs".to_vec(),
            old_path: None,
            status: super::FileOutcomeStatus::Deleted,
            hunks: 1,
            binary: false,
        },
        super::FileOutcome {
            path: b"dst.rs".to_vec(),
            old_path: Some(b"src.rs".to_vec()),
            status: super::FileOutcomeStatus::Renamed,
            hunks: 0,
            binary: false,
        },
        super::FileOutcome {
            path: b"img.png".to_vec(),
            old_path: Some(b"orig.png".to_vec()),
            status: super::FileOutcomeStatus::Copied,
            hunks: 0,
            binary: true,
        },
    ];
    let mut conflicts = Vec::new();
    if with_conflicts {
        files.push(super::FileOutcome {
            path: b"bad\x1bconflict.txt".to_vec(),
            old_path: None,
            status: super::FileOutcomeStatus::Conflicted,
            hunks: 1,
            binary: false,
        });
        conflicts.push(b"bad\x1bconflict.txt".to_vec());
    }
    super::ApplyPlan {
        current,
        target_tree: tree,
        files,
        conflicts,
        hunks_applied: 4,
        hunks_conflicted: usize::from(with_conflicts),
        cached_trees: crate::wc::tree::CachedTrees::empty(),
    }
}

#[test]
fn render_apply_human_preserves_plain_and_colored_parity_across_modes() {
    use crate::term::Style;

    // 1. Normal apply with --save and saved change prefix.
    let plan_clean = sample_apply_plan(false);
    let args_saved = sample_apply_args(true);
    let plain_saved = super::render_apply_human(
        "applied",
        &args_saved,
        &plan_clean,
        Some("chg_1234"),
        Style::plain(),
    );
    let colored_saved = super::render_apply_human(
        "applied",
        &args_saved,
        &plan_clean,
        Some("chg_1234"),
        Style::colored(),
    );
    assert!(!plain_saved.contains('\x1b'));
    assert!(colored_saved.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_saved), plain_saved);
    assert!(plain_saved.starts_with("applied patch to 5 files (saved chg_1234)\n"));
    assert!(plain_saved.contains("  copied orig.png -> img.png (binary)\n"));

    // 2. --check mode with --save requested (no saved_change_id yet).
    let plain_check =
        super::render_apply_human("check ok", &args_saved, &plan_clean, None, Style::plain());
    let colored_check =
        super::render_apply_human("check ok", &args_saved, &plan_clean, None, Style::colored());
    assert!(!plain_check.contains('\x1b'));
    assert!(colored_check.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_check), plain_check);
    assert!(plain_check.starts_with("check ok patch to 5 files (with --save)\n"));

    // 3. --dry-run mode with conflicts and untrusted control bytes in path.
    let plan_conflicted = sample_apply_plan(true);
    let args_plain = sample_apply_args(false);
    let plain_dry = super::render_apply_human(
        "would apply",
        &args_plain,
        &plan_conflicted,
        None,
        Style::plain(),
    );
    let colored_dry = super::render_apply_human(
        "would apply",
        &args_plain,
        &plan_conflicted,
        None,
        Style::colored(),
    );
    assert!(!plain_dry.contains('\x1b'));
    assert!(colored_dry.contains("\x1b["));
    assert_eq!(strip_ansi(&colored_dry), plain_dry);
    assert!(plain_dry.contains("  conflicted bad\\x1bconflict.txt (1 hunk)\n"));
    assert!(plain_dry.contains("conflicts (1) recorded; run 'ord resolve --list'"));
    assert!(plain_dry.contains("  conflict bad\\x1bconflict.txt\n"));
}

#[test]
fn plan_apply_direct_and_three_way_reuse_warm_cached_trees_without_walking_siblings() {
    use std::cell::RefCell;
    use std::collections::HashSet;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
    use pqvcs_kernel::store::{MemoryStore, ObjectStore};
    use pqvcs_kernel::KernelError;

    use super::plan::plan_apply;
    use crate::wc::portable::NameFolding;
    use crate::wc::state::FlatEntries;
    use crate::wc::tree::{EmptyDirs, TreeCache};

    struct CountingStore<'a> {
        inner: &'a MemoryStore,
        reads: RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a MemoryStore) -> Self {
            Self {
                inner,
                reads: RefCell::new(Vec::new()),
            }
        }

        fn read_ids(&self) -> Vec<ObjectId> {
            self.reads.borrow().clone()
        }
    }

    impl ObjectStore for CountingStore<'_> {
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.reads.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(bytes)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_tree = |entries: Vec<TreeEntry>| -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    };

    let target_blob = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"line1\nline2_ours\nline3\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let target_dir = put_tree(vec![TreeEntry {
        name: b"doc.txt".to_vec(),
        kind: EntryKind::File,
        target: target_blob,
    }]);

    let mut root_entries = vec![TreeEntry {
        name: b"target".to_vec(),
        kind: EntryKind::Directory,
        target: target_dir,
    }];
    let mut sibling_tree_ids = HashSet::new();
    for i in 0..6u8 {
        let sib_blob = store_file(
            &store,
            HashAlgorithm::Sha384,
            format!("sibling-{i}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let nested_dir = put_tree(vec![TreeEntry {
            name: b"leaf.txt".to_vec(),
            kind: EntryKind::File,
            target: sib_blob,
        }]);
        let sib_dir = put_tree(vec![TreeEntry {
            name: b"sub".to_vec(),
            kind: EntryKind::Directory,
            target: nested_dir.clone(),
        }]);
        sibling_tree_ids.insert(nested_dir);
        sibling_tree_ids.insert(sib_dir.clone());
        root_entries.push(TreeEntry {
            name: format!("sib{i}").into_bytes(),
            kind: EntryKind::Directory,
            target: sib_dir,
        });
    }
    let root_tree = put_tree(root_entries);

    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: root_tree.clone(),
        description: Vec::new(),
        time: 0,
    };
    let wc_rev = store.put(&wc_change.encode().unwrap()).unwrap();
    let view = View::new(wc_rev, Vec::new()).unwrap();

    // Warm CachedTrees via flatten_entries (same as snapshot_with_context / run_dry_run).
    let mut warm_cache = TreeCache::new(&store);
    let mut flat = FlatEntries::new();
    warm_cache
        .flatten_entries(&root_tree, &mut flat, None, EmptyDirs::Keep)
        .unwrap();
    let warm_trees = warm_cache.into_cached_trees();

    // 1. Direct apply (exact match on target/doc.txt).
    let direct_patch = parse_patch(
        b"\
--- a/target/doc.txt
+++ b/target/doc.txt
@@ -1,3 +1,3 @@
 line1
-line2_ours
+line2_direct
 line3
",
        1,
        false,
    )
    .unwrap();

    let cold_direct_store = CountingStore::new(&store);
    let cold_direct = plan_apply(
        &cold_direct_store,
        HashAlgorithm::Sha384,
        view.default_working_copy(),
        &direct_patch,
        false,
        NameFolding::default(),
        None,
    )
    .unwrap();
    assert!(
        cold_direct_store
            .read_ids()
            .iter()
            .any(|id| sibling_tree_ids.contains(id)),
        "cold direct plan_apply should walk unchanged sibling directories"
    );

    let warm_direct_store = CountingStore::new(&store);
    let warm_direct = plan_apply(
        &warm_direct_store,
        HashAlgorithm::Sha384,
        view.default_working_copy(),
        &direct_patch,
        false,
        NameFolding::default(),
        Some(warm_trees.clone()),
    )
    .unwrap();
    assert_eq!(warm_direct.target_tree, cold_direct.target_tree);
    assert_eq!(warm_direct.conflicts, cold_direct.conflicts);
    assert!(
        warm_direct_store
            .read_ids()
            .iter()
            .all(|id| !sibling_tree_ids.contains(id)),
        "warm direct plan_apply must not read unchanged sibling directories"
    );

    // 2. 3-way apply (conflicting hunk on target/doc.txt triggers patch_tree x2 + merge_trees_with_cache).
    let three_way_patch = parse_patch(
        b"\
--- a/target/doc.txt
+++ b/target/doc.txt
@@ -1,3 +1,3 @@
 line1
-line2_base
+line2_theirs
 line3
",
        1,
        false,
    )
    .unwrap();

    let cold_3w_store = CountingStore::new(&store);
    let cold_3w = plan_apply(
        &cold_3w_store,
        HashAlgorithm::Sha384,
        view.default_working_copy(),
        &three_way_patch,
        true,
        NameFolding::default(),
        None,
    )
    .unwrap();
    assert_eq!(cold_3w.conflicts, vec![b"target/doc.txt".to_vec()]);

    let warm_3w_store = CountingStore::new(&store);
    let warm_3w = plan_apply(
        &warm_3w_store,
        HashAlgorithm::Sha384,
        view.default_working_copy(),
        &three_way_patch,
        true,
        NameFolding::default(),
        Some(warm_trees),
    )
    .unwrap();
    assert_eq!(warm_3w.target_tree, cold_3w.target_tree);
    assert_eq!(warm_3w.conflicts, cold_3w.conflicts);
    assert!(
        warm_3w_store
            .read_ids()
            .iter()
            .all(|id| !sibling_tree_ids.contains(id)),
        "warm 3-way plan_apply must not read unchanged sibling directories"
    );
}

#[test]
fn parses_and_applies_crlf_patch_with_stripped_empty_context_line() {
    // Empty context line between `alpha` and `beta` lost its leading space,
    // leaving a raw `\r\n` line inside the hunk.
    let patch = concat!(
        "--- a/win.txt\r\n",
        "+++ b/win.txt\r\n",
        "@@ -1,3 +1,3 @@\r\n",
        " alpha\r\n",
        "\r\n",
        "-beta\r\n",
        "+BETA\r\n",
    )
    .as_bytes();

    let files = parse_patch(patch, 1, false).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].hunks.len(), 1);
    let empty_ctx = &files[0].hunks[0].lines[1];
    assert_eq!(empty_ctx.kind, HunkLineKind::Context);
    assert_eq!(empty_ctx.content, b"\r");
    assert!(empty_ctx.has_newline);
    assert_eq!(empty_ctx.to_bytes(), b"\r\n");

    let original = b"alpha\r\n\r\nbeta\r\n";
    let applied = apply_hunks_exact(original, &files[0].hunks).unwrap();
    assert_eq!(applied, b"alpha\r\n\r\nBETA\r\n");

    let reversed = parse_patch(patch, 1, true).unwrap();
    let reverted = apply_hunks_exact(&applied, &reversed[0].hunks).unwrap();
    assert_eq!(reverted, original);

    // Non-empty lines starting with `\r` remain malformed.
    let malformed = concat!(
        "--- a/win.txt\r\n",
        "+++ b/win.txt\r\n",
        "@@ -1,2 +1,2 @@\r\n",
        "\rgarbage\n",
        "-beta\r\n",
        "+BETA\r\n",
    )
    .as_bytes();
    assert!(parse_patch(malformed, 1, false).is_err());
}

#[test]
fn diagnoses_hunk_and_delete_line_ending_mismatches_accurately() {
    let crlf_patch = concat!(
        "--- a/file.txt\r\n",
        "+++ b/file.txt\r\n",
        "@@ -1,3 +1,3 @@\r\n",
        " alpha\r\n",
        "-beta\r\n",
        "+BETA\r\n",
        " gamma\r\n",
    )
    .as_bytes();
    let crlf_files = parse_patch(crlf_patch, 1, false).unwrap();

    let lf_patch = concat!(
        "--- a/file.txt\n",
        "+++ b/file.txt\n",
        "@@ -1,3 +1,3 @@\n",
        " alpha\n",
        "-beta\n",
        "+BETA\n",
        " gamma\n",
    )
    .as_bytes();
    let lf_files = parse_patch(lf_patch, 1, false).unwrap();

    // CRLF patch against LF working copy.
    let lf_wc = b"alpha\nbeta\ngamma\n";
    assert!(apply_hunks_exact(lf_wc, &crlf_files[0].hunks).is_err());
    assert_eq!(
        diagnose_hunk_line_ending_mismatch(lf_wc, &crlf_files[0].hunks),
        Some(LineEndingMismatch::PatchCrlfWorkingCopyLf)
    );

    // LF patch against CRLF working copy.
    let crlf_wc = b"alpha\r\nbeta\r\ngamma\r\n";
    assert!(apply_hunks_exact(crlf_wc, &lf_files[0].hunks).is_err());
    assert_eq!(
        diagnose_hunk_line_ending_mismatch(crlf_wc, &lf_files[0].hunks),
        Some(LineEndingMismatch::PatchLfWorkingCopyCrlf)
    );

    // Mixed line endings between patch and working copy.
    let mixed_wc = b"alpha\r\nbeta\ngamma\r\n";
    let mixed_patch = concat!(
        "--- a/file.txt\n",
        "+++ b/file.txt\n",
        "@@ -1,3 +1,3 @@\n",
        " alpha\n",
        "-beta\r\n",
        "+BETA\r\n",
        " gamma\n",
    )
    .as_bytes();
    let mixed_files = parse_patch(mixed_patch, 1, false).unwrap();
    assert_eq!(
        diagnose_hunk_line_ending_mismatch(mixed_wc, &mixed_files[0].hunks),
        Some(LineEndingMismatch::Mixed)
    );

    // Genuine content mismatch does not report a line-ending mismatch.
    let drifted_wc = b"alpha\ndrifted\ngamma\n";
    assert_eq!(
        diagnose_hunk_line_ending_mismatch(drifted_wc, &crlf_files[0].hunks),
        None
    );

    // Missing trailing newline is not a CRLF vs LF mismatch.
    let no_nl_wc = b"alpha\nbeta\ngamma";
    assert_eq!(
        diagnose_hunk_line_ending_mismatch(no_nl_wc, &lf_files[0].hunks),
        None
    );

    // Delete-file whole-bytes diagnosis.
    assert_eq!(
        diagnose_bytes_line_ending_mismatch(lf_wc, crlf_wc),
        Some(LineEndingMismatch::PatchCrlfWorkingCopyLf)
    );
    assert_eq!(
        diagnose_bytes_line_ending_mismatch(crlf_wc, lf_wc),
        Some(LineEndingMismatch::PatchLfWorkingCopyCrlf)
    );
    assert_eq!(diagnose_bytes_line_ending_mismatch(lf_wc, lf_wc), None);
    assert_eq!(
        diagnose_bytes_line_ending_mismatch(drifted_wc, crlf_wc),
        None
    );
}

mod folding;
