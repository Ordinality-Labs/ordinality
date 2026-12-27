#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_git::git::binary::test_support::TestDir;
use pqvcs_cli_git::git::refs::files_txn::{
    exact_loose_ref_spelling_cached, has_case_colliding_loose_ref, has_folded_packed_df_conflict,
    has_packed_df_conflict, DirListingCache,
};

fn sample_id() -> GitId {
    GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap()
}

#[test]
fn packed_df_conflict_checks_ancestors_descendants_and_prefix_edges() {
    let mut packed = BTreeMap::new();
    packed.insert(b"refs/heads/foo".to_vec(), sample_id());
    packed.insert(b"refs/heads/dir/leaf".to_vec(), sample_id());
    packed.insert(b"refs/heads/bar-baz".to_vec(), sample_id());
    packed.insert(b"refs/heads/bar.baz".to_vec(), sample_id());
    packed.insert(b"refs/heads/bar0".to_vec(), sample_id());

    // Ancestor conflict: creating child under existing ref.
    assert!(has_packed_df_conflict(&packed, b"refs/heads/foo/bar"));
    assert!(has_packed_df_conflict(&packed, b"refs/heads/foo/a/b"));

    // Descendant conflict: creating parent of existing ref.
    assert!(has_packed_df_conflict(&packed, b"refs/heads/dir"));

    // Exact match is not a D/F conflict.
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/foo"));
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/dir/leaf"));

    // Prefix edge cases: similar prefixes without `/` boundary must not conflict.
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/foobar"));
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/bar"));
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/fo"));
    assert!(!has_packed_df_conflict(&packed, b"refs/heads/dir2"));
}

#[test]
fn folded_packed_df_conflict_checks_case_insensitive_ancestors_descendants_and_edges() {
    let raw_keys: &[&[u8]] = &[
        b"refs/heads/Foo",
        b"refs/heads/Dir/Leaf",
        b"refs/heads/Bar-Baz",
        b"refs/heads/Bar0",
    ];
    let mut folded: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    for key in raw_keys {
        folded
            .entry(fold_key(key))
            .or_default()
            .push((*key).to_vec());
    }

    // Ancestor conflict with differing case.
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/foo/sub")
    ));
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"REFS/HEADS/FOO/SUB")
    ));

    // Descendant conflict with differing case.
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/dir")
    ));
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/DIR")
    ));

    // Exact folded match is not a D/F conflict (handled by case-collision check).
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/foo")
    ));

    // Prefix edge cases must not conflict.
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/foobar")
    ));
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/FOOBAR")
    ));
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_key(b"refs/heads/bar")
    ));
}

#[test]
fn dir_listing_cache_reads_each_directory_at_most_once_per_phase() {
    let dir = TestDir::new("dir-listing-cache-test");
    let common_dir = dir.path();
    let heads = common_dir.join("refs/heads");
    fs::create_dir_all(&heads).unwrap();
    fs::write(heads.join("alpha"), "1111\n").unwrap();
    fs::write(heads.join("beta"), "2222\n").unwrap();
    fs::write(heads.join("Gamma"), "3333\n").unwrap();

    // Precheck phase: check multiple refs under refs/heads sharing one cache.
    let mut precheck = DirListingCache::new();
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/alpha", &mut precheck).unwrap());
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/beta", &mut precheck).unwrap());
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/delta", &mut precheck).unwrap());
    assert!(has_case_colliding_loose_ref(common_dir, b"refs/heads/gamma", &mut precheck).unwrap());
    // Unique directories traversed: common_dir, common_dir/refs, common_dir/refs/heads.
    assert_eq!(precheck.read_dir_calls, 3);

    // Under-lock phase: fresh cache verifies exact spelling for multiple refs.
    let mut under_lock = DirListingCache::new();
    assert!(
        exact_loose_ref_spelling_cached(common_dir, b"refs/heads/alpha", &mut under_lock).unwrap()
    );
    assert!(
        exact_loose_ref_spelling_cached(common_dir, b"refs/heads/beta", &mut under_lock).unwrap()
    );
    assert!(
        exact_loose_ref_spelling_cached(common_dir, b"refs/heads/Gamma", &mut under_lock).unwrap()
    );
    assert!(
        !exact_loose_ref_spelling_cached(common_dir, b"refs/heads/gamma", &mut under_lock).unwrap()
    );
    assert_eq!(under_lock.read_dir_calls, 3);
}
