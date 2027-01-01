use std::fs;

use pqvcs_cli_core::error::CliError;

use super::{canonical_folding, case_folding, make_temp_dir, Materializer};
use crate::wc::materialize::listing::{FoldedListing, FoldedMatch};

#[cfg(unix)]
#[test]
fn create_regular_file_sets_executable_and_preserves_non_executable_mode() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::MemoryStore;

    use super::{file_entry, materialize_tree_full, store_blob, tree_from_entries};
    use crate::wc::portable::NameFolding;
    use crate::wc::state::Entry;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let exec_entry = Entry {
        kind: EntryKind::Executable,
        target: store_blob(&store, b"#!/bin/sh\necho ok\n"),
    };
    let plain_entry = file_entry(&store, b"plain text\n");
    let tree = tree_from_entries(
        &store,
        &[
            (b"bin/run.sh", exec_entry),
            (b"docs/readme.txt", plain_entry),
        ],
    );

    let root = make_temp_dir("unix-perms");
    materialize_tree_full(&store, root.path(), &tree, NameFolding::default()).unwrap();

    let exec_mode = fs::symlink_metadata(root.path().join("bin/run.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        exec_mode, 0o755,
        "executable file should have explicit 0o755 mode"
    );

    let plain_mode = fs::symlink_metadata(root.path().join("docs/readme.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        plain_mode & 0o111,
        0,
        "non-executable file must not have execute bits set (mode={plain_mode:o})"
    );
    assert_eq!(
        plain_mode & 0o600,
        0o600,
        "non-executable file must remain owner read/write (mode={plain_mode:o})"
    );
}

#[test]
fn folded_listing_lookup_match_classifies_exact_sibling_and_absent() {
    let cf = case_folding();
    let mut listing = FoldedListing::new();
    assert_eq!(listing.lookup_match(cf, b"Mix.txt"), FoldedMatch::Absent);

    listing.insert(cf, b"Mix.txt");
    assert_eq!(listing.lookup_match(cf, b"Mix.txt"), FoldedMatch::Exact);
    assert_eq!(
        listing.lookup_match(cf, b"mix.txt"),
        FoldedMatch::FoldedSibling
    );
    assert_eq!(listing.lookup_match(cf, b"other.txt"), FoldedMatch::Absent);

    // Coexisting case variants both report Exact; a third variant reports FoldedSibling.
    listing.insert(cf, b"mix.txt");
    assert_eq!(listing.lookup_match(cf, b"Mix.txt"), FoldedMatch::Exact);
    assert_eq!(listing.lookup_match(cf, b"mix.txt"), FoldedMatch::Exact);
    assert_eq!(
        listing.lookup_match(cf, b"MIX.txt"),
        FoldedMatch::FoldedSibling
    );

    // Removing one variant downgrades it to FoldedSibling; removing the last yields Absent.
    listing.remove(cf, b"Mix.txt");
    assert_eq!(
        listing.lookup_match(cf, b"Mix.txt"),
        FoldedMatch::FoldedSibling
    );
    assert_eq!(listing.lookup_match(cf, b"mix.txt"), FoldedMatch::Exact);

    listing.remove(cf, b"mix.txt");
    assert_eq!(listing.lookup_match(cf, b"Mix.txt"), FoldedMatch::Absent);
    assert_eq!(listing.lookup_match(cf, b"mix.txt"), FoldedMatch::Absent);

    // Canonical normalization folding classifies NFC vs NFD in a single lookup.
    let nf = canonical_folding();
    let nfc = "caf\u{e9}.txt".as_bytes();
    let nfd = "cafe\u{301}.txt".as_bytes();
    let mut norm_listing = FoldedListing::new();
    norm_listing.insert(nf, nfc);
    assert_eq!(norm_listing.lookup_match(nf, nfc), FoldedMatch::Exact);
    assert_eq!(
        norm_listing.lookup_match(nf, nfd),
        FoldedMatch::FoldedSibling
    );
    norm_listing.remove(nf, nfc);
    assert_eq!(norm_listing.lookup_match(nf, nfd), FoldedMatch::Absent);
}

#[test]
fn exact_dirs_cache_evicts_removed_and_pruned_ancestors() {
    let root = make_temp_dir("exact-dirs-evict");
    fs::create_dir_all(root.path().join("a/b/c")).unwrap();
    fs::write(root.path().join("a/b/c/leaf.txt"), b"data").unwrap();
    fs::create_dir_all(root.path().join("a/keep")).unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    assert!(mat.exact_spelling_exists(b"a/b/c/leaf.txt").unwrap());
    assert!(mat.exact_dirs.contains(b"a".as_slice()));
    assert!(mat.exact_dirs.contains(b"a/b".as_slice()));
    assert!(mat.exact_dirs.contains(b"a/b/c".as_slice()));

    // Removing `a/b` must evict `a/b` and descendant `a/b/c` while keeping `a`.
    mat.remove_path_if_exists(b"a/b").unwrap();
    assert!(mat.exact_dirs.contains(b"a".as_slice()));
    assert!(!mat.exact_dirs.contains(b"a/b".as_slice()));
    assert!(!mat.exact_dirs.contains(b"a/b/c".as_slice()));
    assert!(!mat.ensure_exact_dir_spelling(b"a/b").unwrap());
    assert!(!mat.exact_spelling_exists(b"a/b/c/leaf.txt").unwrap());

    // Pruning an empty directory must also evict it from `exact_dirs`.
    assert!(mat.ensure_exact_dir_spelling(b"a/keep").unwrap());
    assert!(mat.exact_dirs.contains(b"a/keep".as_slice()));
    mat.prune_empty_parents(b"a/keep/removed.txt").unwrap();
    assert!(!mat.exact_dirs.contains(b"a/keep".as_slice()));
    assert!(!mat.ensure_exact_dir_spelling(b"a/keep").unwrap());
}

#[test]
fn prepare_write_target_refuses_folded_parent_bucket_and_preserves_none_listing_fallback() {
    let root = make_temp_dir("folded-parent-refusal");
    fs::create_dir_all(root.path().join("Sub")).unwrap();
    fs::write(root.path().join("Sub/file.txt"), b"keep").unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    // Simulate a case-insensitive filesystem where `ensure_listing(b"sub")`
    // resolves to `Sub/` and exposes `file.txt`, even though `b"sub"` fails
    // `ensure_exact_dir_spelling`.
    let mut sub_listing = FoldedListing::new();
    sub_listing.insert(case_folding(), b"file.txt");
    mat.listings.insert(b"sub".to_vec(), Some(sub_listing));

    // Exact leaf under mismatched parent must still be refused as a folded sibling.
    let err_exact_leaf = mat.prepare_write_target(b"sub/file.txt").unwrap_err();
    assert!(
        matches!(err_exact_leaf, CliError::Bisect(_)),
        "expected Bisect error for exact leaf under folded parent, got {err_exact_leaf:?}"
    );
    // Folded leaf under mismatched parent must also be refused.
    let err_folded_leaf = mat.prepare_write_target(b"sub/FILE.TXT").unwrap_err();
    assert!(
        matches!(err_folded_leaf, CliError::Bisect(_)),
        "expected Bisect error for folded leaf under folded parent, got {err_folded_leaf:?}"
    );
    // Absent leaf under mismatched parent is allowed.
    mat.prepare_write_target(b"sub/new.txt").unwrap();
    assert_eq!(fs::read(root.path().join("Sub/file.txt")).unwrap(), b"keep");

    // When `ensure_listing(parent)` is `None`:
    // 1. Mismatched parent returns Ok(()) without deleting.
    mat.listings.insert(b"sub".to_vec(), None);
    mat.prepare_write_target(b"sub/file.txt").unwrap();
    assert_eq!(fs::read(root.path().join("Sub/file.txt")).unwrap(), b"keep");

    // 2. Exact parent falls back to `remove_path_if_exists`.
    mat.listings.insert(b"Sub".to_vec(), None);
    mat.prepare_write_target(b"Sub/file.txt").unwrap();
    assert!(!root.path().join("Sub/file.txt").exists());
}
