#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{
    exact_loose_ref_spelling_cached, has_case_colliding_loose_ref, has_folded_packed_df_conflict,
    has_packed_df_conflict, DirListingCache,
};
use crate::git::binary::test_support::TestDir;
use pqvcs_cli_core::wc::portable::fold_key;

fn sample_id() -> GitId {
    GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap()
}

fn files_test_config() -> crate::git::config::GitConfig {
    crate::git::config::GitConfig {
        autocrlf: crate::git::config::AutoCrlf::False,
        eol: crate::git::config::Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        editor: None,
        excludes_file: None,
        attributes_file: None,
        attributes_file_exists: false,
        info_attributes_exists: false,
        object_format: ObjectFormat::Sha1,
        ref_storage: crate::git::config::RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        hooks_path: None,
        lfs_storage: None,
        filters: BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        partial_clone_remote: None,
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
        remote_fetches: BTreeMap::new(),
    }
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

#[test]
fn packed_refs_lock_contention_falls_back_and_cleans_up_locks_and_dirs() {
    let dir = TestDir::new("files-txn-packed-lock-busy");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let cfg = files_test_config();
    let id = sample_id();
    let hex_id = format!("{}\n", hex::encode(id.bytes()));

    let common_dir = git.common_dir();
    fs::write(common_dir.join("refs/heads/main"), &hex_id).unwrap();
    fs::write(common_dir.join("refs/heads/to-delete"), &hex_id).unwrap();

    // Hold packed-refs.lock externally to simulate a concurrent git pack-refs.
    let packed_lock_path = common_dir.join("packed-refs.lock");
    fs::write(&packed_lock_path, b"held").unwrap();

    let updates = [
        super::RefUpdate {
            name: b"refs/heads/nested-dir/child".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        super::RefUpdate {
            name: b"refs/heads/to-delete".to_vec(),
            new: None,
            old: Some(id.clone()),
        },
    ];
    let head = super::HeadUpdate {
        old: pqvcs_kernel::git::HeadState::Attached(b"refs/heads/main".to_vec()),
        new: pqvcs_kernel::git::HeadState::Attached(b"refs/heads/main".to_vec()),
    };

    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &updates, Some(&head), "ord: busy").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(packed_lock_path.is_file(), "external lock must stay intact");
    assert!(!git.git_dir().join("HEAD.lock").exists());
    assert!(!common_dir.join("refs/heads/to-delete.lock").exists());
    assert!(!common_dir.join("refs/heads/nested-dir/child.lock").exists());
    assert!(
        !common_dir.join("refs/heads/nested-dir").exists(),
        "empty parent dir created in Step 1 must be pruned on fallback"
    );
    assert!(common_dir.join("refs/heads/to-delete").is_file());
}

#[test]
fn post_lock_packed_df_conflict_falls_back_and_prunes_created_dirs() {
    let dir = TestDir::new("files-txn-packed-df-prune");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let cfg = files_test_config();
    let id = sample_id();

    let common_dir = git.common_dir();
    fs::write(
        common_dir.join("packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted \n{} refs/heads/foo\n",
            hex::encode(id.bytes())
        ),
    )
    .unwrap();

    let updates = [super::RefUpdate {
        name: b"refs/heads/foo/bar".to_vec(),
        new: Some(id),
        old: None,
    }];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &updates, None, "ord: df").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(!common_dir.join("refs/heads/foo/bar.lock").exists());
    assert!(
        !common_dir.join("refs/heads/foo").exists(),
        "empty parent dir created in Step 1 must be pruned on packed D/F fallback"
    );
}
