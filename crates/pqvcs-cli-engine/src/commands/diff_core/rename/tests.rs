use std::collections::BTreeMap;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;

use super::*;
use crate::wc::tree::build_tree;

#[test]
fn resolves_exact_and_fuzzy_renames_and_respects_threshold() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();

    let original = b"line 1\nline 2\nline 3\nline 4\nline 5\n";
    let edited = b"line 1\nline 2\nline 3\nline 4\nline 5 edited\n";
    let unrelated = b"completely different content\n";

    let orig_id = store_file(&store, HashAlgorithm::Sha384, original, &params).unwrap();
    let edit_id = store_file(&store, HashAlgorithm::Sha384, edited, &params).unwrap();
    let unrel_id = store_file(&store, HashAlgorithm::Sha384, unrelated, &params).unwrap();

    let mut parent_entries = BTreeMap::new();
    parent_entries.insert(
        b"src/old.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: orig_id.clone(),
        },
    );
    let parent_tree = build_tree(&store, &parent_entries).unwrap();

    // Exact rename (100% similarity).
    let mut exact_entries = BTreeMap::new();
    exact_entries.insert(
        b"src/new.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: orig_id.clone(),
        },
    );
    let exact_tree = build_tree(&store, &exact_entries).unwrap();
    let mut tree_cache = TreeCache::new(&store);
    let exact = find_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &exact_tree,
        &orig_id,
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("exact rename should match");
    assert_eq!(exact.old_path, b"src/old.rs");
    assert_eq!(exact.old_names, vec![b"src".to_vec(), b"old.rs".to_vec()]);
    assert_eq!(exact.similarity, 100);

    // Fuzzy rename above threshold.
    let mut fuzzy_entries = BTreeMap::new();
    fuzzy_entries.insert(
        b"src/new.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: edit_id.clone(),
        },
    );
    let fuzzy_tree = build_tree(&store, &fuzzy_entries).unwrap();
    let fuzzy = find_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &fuzzy_tree,
        &edit_id,
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("fuzzy rename should match above 50%");
    assert_eq!(fuzzy.old_path, b"src/old.rs");
    assert!(fuzzy.similarity >= 50 && fuzzy.similarity < 100);

    // Threshold above similarity should return None.
    let strict = find_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &fuzzy_tree,
        &edit_id,
        99,
    )
    .unwrap();
    assert!(strict.is_none());

    // Unrelated content should not match.
    let mut unrel_entries = BTreeMap::new();
    unrel_entries.insert(
        b"src/other.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: unrel_id.clone(),
        },
    );
    let unrel_tree = build_tree(&store, &unrel_entries).unwrap();
    let none = find_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &unrel_tree,
        &unrel_id,
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap();
    assert!(none.is_none());
}
