#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{
    exact_loose_ref_spelling_cached, has_case_colliding_loose_ref, has_folded_packed_df_conflict,
    has_packed_df_conflict, inspect_loose_ref_spelling, try_apply_files_transaction,
    DirListingCache, FilesTxnOutcome, LooseRefSpelling, PackedRefsLoader,
};
use crate::git::binary::test_support::TestDir;
use crate::git::binary::Git;
use crate::git::config::{read_uncached, RefStorage};
use crate::git::refs::{fold_ref_key, RefUpdate};
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};

fn sample_id() -> GitId {
    GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap()
}

/// The folding of a `core.ignorecase=true` repo whose volume does not
/// normalize names.
fn case_insensitive() -> NameFolding {
    NameFolding {
        case: true,
        normalization: Normalization::None,
    }
}

fn files_test_config() -> crate::git::config::GitConfig {
    crate::git::config::GitConfig {
        autocrlf: crate::git::config::AutoCrlf::False,
        eol: crate::git::config::Eol::Native,
        symlinks: true,
        ignorecase: false,
        normalization: Normalization::None,
        name: None,
        email: None,
        editor: None,
        commit_template: None,
        excludes_file: None,
        attributes_file: None,
        attributes_file_exists: false,
        info_attributes_exists: false,
        object_format: ObjectFormat::Sha1,
        ref_storage: crate::git::config::RefStorage::Files,
        sparse_checkout: false,
        sparse_checkout_cone: None,
        worktree: None,
        bare: false,
        hooks_path: None,
        lfs_storage: None,
        filters: BTreeMap::new(),
        filter_required: std::collections::BTreeSet::new(),
        non_deterministic_filters: std::collections::BTreeSet::new(),
        partial_clone_remote: None,
        partial_clone_filter: None,
        branch_remotes: BTreeMap::new(),
        branch_merges: BTreeMap::new(),
        local_tracking_branches: std::collections::BTreeSet::new(),
        remote_fetches: BTreeMap::new(),
        remote_urls: BTreeMap::new(),
        remote_push_urls: BTreeMap::new(),
        has_url_rewrites: false,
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
    let case_only = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    let raw_keys: &[&[u8]] = &[
        b"refs/heads/Foo",
        b"refs/heads/Dir/Leaf",
        b"refs/heads/Bar-Baz",
        b"refs/heads/Bar0",
    ];
    let mut folded: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    for key in raw_keys {
        folded
            .entry(fold_ref_key(case_only, key))
            .or_default()
            .push((*key).to_vec());
    }

    // Ancestor conflict with differing case.
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/foo/sub")
    ));
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"REFS/HEADS/FOO/SUB")
    ));

    // Descendant conflict with differing case.
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/dir")
    ));
    assert!(has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/DIR")
    ));

    // Exact folded match is not a D/F conflict (handled by case-collision check).
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/foo")
    ));

    // Prefix edge cases must not conflict.
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/foobar")
    ));
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/FOOBAR")
    ));
    assert!(!has_folded_packed_df_conflict(
        &folded,
        &fold_ref_key(case_only, b"refs/heads/bar")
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

    let case_only = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // Precheck phase: check multiple refs under refs/heads sharing one cache.
    let mut precheck = DirListingCache::new(case_only);
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/alpha", &mut precheck).unwrap());
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/beta", &mut precheck).unwrap());
    assert!(!has_case_colliding_loose_ref(common_dir, b"refs/heads/delta", &mut precheck).unwrap());
    assert!(has_case_colliding_loose_ref(common_dir, b"refs/heads/gamma", &mut precheck).unwrap());
    // Unique directories traversed: common_dir, common_dir/refs, common_dir/refs/heads.
    assert_eq!(precheck.read_dir_calls, 3);

    // Under-lock phase: fresh cache verifies exact spelling for multiple refs.
    let mut under_lock = DirListingCache::new(case_only);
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
fn dir_listing_cache_detects_normalization_colliding_loose_refs() {
    let dir = TestDir::new("dir-listing-cache-norm");
    let common_dir = dir.path();
    let heads = common_dir.join("refs/heads");
    fs::create_dir_all(&heads).unwrap();
    fs::write(heads.join("caf\u{00e9}"), "1111\n").unwrap();
    // CJK compatibility ideograph U+F900 (canonical NFD U+8C48, excluded on HFS+).
    fs::write(heads.join("\u{f900}"), "2222\n").unwrap();

    for norm in [Normalization::Canonical, Normalization::Hfs] {
        for case in [false, true] {
            let mut cache = DirListingCache::new(NameFolding {
                case,
                normalization: norm,
            });
            assert!(
                has_case_colliding_loose_ref(
                    common_dir,
                    "refs/heads/cafe\u{0301}".as_bytes(),
                    &mut cache
                )
                .unwrap(),
                "NFD cafe should collide with loose NFC cafe under {norm:?} case={case}"
            );
            assert!(
                !has_case_colliding_loose_ref(
                    common_dir,
                    "refs/heads/caf\u{00e9}".as_bytes(),
                    &mut cache
                )
                .unwrap(),
                "exact NFC cafe should not collide with itself"
            );
        }
    }

    // Canonical folds U+F900 -> U+8C48, while HFS+ excludes U+F900 from decomposition.
    let mut canonical = DirListingCache::new(NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    });
    assert!(has_case_colliding_loose_ref(
        common_dir,
        "refs/heads/\u{8c48}".as_bytes(),
        &mut canonical
    )
    .unwrap());
    let mut hfs = DirListingCache::new(NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    });
    assert!(
        !has_case_colliding_loose_ref(common_dir, "refs/heads/\u{8c48}".as_bytes(), &mut hfs)
            .unwrap()
    );
}

#[test]
fn try_apply_files_transaction_falls_back_when_deleting_nfd_ref_with_packed_nfc_equivalent() {
    let dir = TestDir::new("files-txn-norm-packed-fallback");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let status = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());

    let git = Git::find(&root).unwrap();
    let common_dir = git.common_dir();
    let oid = sample_id();
    let hex = "1111111111111111111111111111111111111111";

    // Write NFC ref in packed-refs and NFD ref as a loose ref.
    let packed_path = common_dir.join("packed-refs");
    fs::write(
        &packed_path,
        format!("# pack-refs with: peeled fully-peeled sorted \n{hex} refs/heads/caf\u{00e9}\n"),
    )
    .unwrap();
    let loose_nfd = common_dir.join("refs/heads").join("cafe\u{0301}");
    fs::create_dir_all(loose_nfd.parent().unwrap()).unwrap();
    fs::write(&loose_nfd, format!("{hex}\n")).unwrap();

    let updates = vec![RefUpdate {
        name: "refs/heads/cafe\u{0301}".as_bytes().to_vec(),
        old: Some(oid),
        new: None,
    }];

    let base_cfg = read_uncached(&git).unwrap();
    for norm in [Normalization::Canonical, Normalization::Hfs] {
        for ignorecase in [false, true] {
            let mut cfg = base_cfg.clone();
            cfg.ref_storage = RefStorage::Files;
            cfg.ignorecase = ignorecase;
            cfg.normalization = norm;
            let outcome =
                try_apply_files_transaction(&cfg, &git, &updates, None, "test norm fallback")
                    .unwrap();
            assert!(
                matches!(outcome, FilesTxnOutcome::FallbackToGit),
                "expected FallbackToGit for norm={norm:?} ignorecase={ignorecase}"
            );
            assert!(
                loose_nfd.exists(),
                "loose NFD ref must remain untouched when falling back to git"
            );
        }
    }
}

#[test]
fn inspect_loose_ref_spelling_checks_collisions_and_exact_spelling_in_single_pass() {
    let dir = TestDir::new("inspect-loose-ref-spelling-test");
    let common_dir = dir.path();
    let heads = common_dir.join("refs/heads");
    fs::create_dir_all(&heads).unwrap();
    fs::write(heads.join("alpha"), "1111\n").unwrap();
    fs::write(heads.join("Gamma"), "2222\n").unwrap();
    fs::create_dir_all(heads.join("Sub")).unwrap();
    fs::write(heads.join("Sub/leaf"), "3333\n").unwrap();

    let mut cache = DirListingCache::new(case_insensitive());
    assert_eq!(
        inspect_loose_ref_spelling(common_dir, b"refs/heads/alpha", &mut cache).unwrap(),
        LooseRefSpelling::ExactMatch
    );
    assert_eq!(
        inspect_loose_ref_spelling(common_dir, b"refs/heads/delta", &mut cache).unwrap(),
        LooseRefSpelling::NoCollisionMissing
    );
    assert_eq!(
        inspect_loose_ref_spelling(common_dir, b"refs/heads/gamma", &mut cache).unwrap(),
        LooseRefSpelling::CaseCollision
    );
    assert_eq!(
        inspect_loose_ref_spelling(common_dir, b"refs/heads/sub/leaf", &mut cache).unwrap(),
        LooseRefSpelling::CaseCollision
    );
    // Unique directories traversed: common_dir, common_dir/refs, common_dir/refs/heads.
    assert_eq!(cache.read_dir_calls, 3);

    assert_eq!(
        inspect_loose_ref_spelling(common_dir, b"refs/heads/Sub/leaf", &mut cache).unwrap(),
        LooseRefSpelling::ExactMatch
    );
    // Adds only common_dir/refs/heads/Sub.
    assert_eq!(cache.read_dir_calls, 4);
}

#[test]
fn packed_refs_loader_defers_parsing_on_ignorecase_loose_updates() {
    let dir = TestDir::new("packed-refs-loader-lazy-test");
    let common_dir = dir.path();
    let hex1 = "1111111111111111111111111111111111111111";
    let hex2 = "2222222222222222222222222222222222222222";
    let packed_content = format!(
        "# pack-refs with: peeled fully-peeled sorted\n\
         {hex1} refs/heads/Feature\n\
         {hex1} refs/heads/Dir/Leaf\n\
         {hex1} refs/tags/v1\n\
         ^{hex2}\n"
    );
    fs::write(common_dir.join("packed-refs"), packed_content).unwrap();

    let id1 = sample_id();
    let id2 = GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap();

    // Non-colliding update of a loose ref scans raw packed-refs once without parsing OIDs.
    let update_main = RefUpdate {
        name: b"refs/heads/main".to_vec(),
        old: Some(id1.clone()),
        new: Some(id2.clone()),
    };
    let mut loader = PackedRefsLoader::new(common_dir, ObjectFormat::Sha1, case_insensitive());
    assert!(!loader.has_folding_packed_conflict(&[&update_main]).unwrap());
    assert_eq!(loader.raw_reads, 1);
    assert_eq!(loader.parse_calls, 0);

    // Exact-case match of an existing packed ref for an update is not a case collision.
    let update_exact = RefUpdate {
        name: b"refs/heads/Feature".to_vec(),
        old: Some(id1.clone()),
        new: Some(id2.clone()),
    };
    assert!(!loader
        .has_folding_packed_conflict(&[&update_exact])
        .unwrap());
    assert_eq!(loader.raw_reads, 1);
    assert_eq!(loader.parse_calls, 0);

    // Case-colliding packed ref triggers fallback without parsing OIDs.
    let update_case_collision = RefUpdate {
        name: b"refs/heads/feature".to_vec(),
        old: Some(id1.clone()),
        new: Some(id2.clone()),
    };
    assert!(loader
        .has_folding_packed_conflict(&[&update_case_collision])
        .unwrap());
    assert_eq!(loader.parse_calls, 0);

    // Folded D/F conflicts on creates (both ancestor and descendant) trigger fallback.
    let create_parent = RefUpdate {
        name: b"refs/heads/dir".to_vec(),
        old: None,
        new: Some(id2.clone()),
    };
    assert!(loader
        .has_folding_packed_conflict(&[&create_parent])
        .unwrap());
    let create_child = RefUpdate {
        name: b"refs/heads/feature/sub".to_vec(),
        old: None,
        new: Some(id2.clone()),
    };
    assert!(loader
        .has_folding_packed_conflict(&[&create_child])
        .unwrap());
    assert_eq!(loader.parse_calls, 0);

    // Deletions of exact or folded packed refs trigger fallback.
    let delete_folded = RefUpdate {
        name: b"refs/heads/feature".to_vec(),
        old: Some(id1),
        new: None,
    };
    assert!(loader
        .has_folding_packed_conflict(&[&delete_folded])
        .unwrap());
    assert_eq!(loader.parse_calls, 0);

    // Calling packed() lazily parses the cached raw bytes without re-reading the file.
    let packed = loader.packed().unwrap().expect("valid packed-refs");
    assert!(packed.contains_key(b"refs/heads/Feature".as_slice()));
    assert!(packed.contains_key(b"refs/tags/v1".as_slice()));
    assert_eq!(loader.raw_reads, 1);
    assert_eq!(loader.parse_calls, 1);

    // Malformed packed-refs (refs/tags without peeled header) triggers fallback.
    let bad_dir = TestDir::new("packed-refs-loader-malformed-test");
    fs::write(
        bad_dir.path().join("packed-refs"),
        format!("{hex1} refs/tags/v1\n"),
    )
    .unwrap();
    let mut bad_loader =
        PackedRefsLoader::new(bad_dir.path(), ObjectFormat::Sha1, case_insensitive());
    assert!(bad_loader
        .has_folding_packed_conflict(&[&update_main])
        .unwrap());
    assert_eq!(bad_loader.parse_calls, 0);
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

#[test]
fn intra_transaction_exact_df_conflict_falls_back_in_both_orders() {
    let dir = TestDir::new("files-txn-intra-exact-df");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let cfg = files_test_config();
    let id = sample_id();
    let common_dir = git.common_dir();

    let parent_first = [
        RefUpdate {
            name: b"refs/heads/foo".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &parent_first, None, "ord: df").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(!common_dir.join("refs/heads/foo").exists());
    assert!(!common_dir.join("refs/heads/foo.lock").exists());

    let child_first = [
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/foo".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &child_first, None, "ord: df").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(!common_dir.join("refs/heads/foo").exists());
    assert!(!common_dir.join("refs/heads/foo.lock").exists());

    // Prefix edge case without `/` boundary must still apply in process.
    let non_conflicting = [
        RefUpdate {
            name: b"refs/heads/foo".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/foobar".to_vec(),
            new: Some(id),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &non_conflicting, None, "ord: ok").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::Applied));
    assert!(common_dir.join("refs/heads/foo").is_file());
    assert!(common_dir.join("refs/heads/foobar").is_file());
}

#[test]
fn intra_transaction_case_folded_df_conflict_falls_back_in_both_orders() {
    let dir = TestDir::new("files-txn-intra-folded-df");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let mut cfg = files_test_config();
    cfg.ignorecase = true;
    let id = sample_id();
    let common_dir = git.common_dir();

    let parent_first = [
        RefUpdate {
            name: b"refs/heads/Foo".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &parent_first, None, "ord: df").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(!common_dir.join("refs/heads/Foo").exists());
    assert!(!common_dir.join("refs/heads/Foo.lock").exists());
    assert!(!common_dir.join("refs/heads/foo").exists());

    let child_first = [
        RefUpdate {
            name: b"refs/heads/foo/bar".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/Foo".to_vec(),
            new: Some(id),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &child_first, None, "ord: df").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(!common_dir.join("refs/heads/Foo").exists());
    assert!(!common_dir.join("refs/heads/Foo.lock").exists());
    assert!(!common_dir.join("refs/heads/foo").exists());
}

#[test]
fn step1_and_step2_aborts_prune_empty_dirs_and_preserve_non_empty_and_roots() {
    let dir = TestDir::new("files-txn-abort-prune-dirs");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let cfg = files_test_config();
    let id1 = sample_id();
    let id2 = GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap();
    let hex1 = format!("{}\n", hex::encode(id1.bytes()));
    let common_dir = git.common_dir();

    fs::write(common_dir.join("refs/heads/main"), &hex1).unwrap();
    fs::create_dir_all(common_dir.join("refs/heads/existing")).unwrap();
    fs::write(common_dir.join("refs/heads/existing/sibling"), &hex1).unwrap();

    // Step 1 lock-acquire failure: hold a lock on a later sorted ref.
    let held_lock = common_dir.join("refs/heads/z-busy.lock");
    fs::write(&held_lock, b"held").unwrap();

    let step1_updates = [
        RefUpdate {
            name: b"refs/heads/existing/new-leaf".to_vec(),
            new: Some(id1.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/fresh/deep/a".to_vec(),
            new: Some(id1.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/fresh/deep/b".to_vec(),
            new: Some(id1.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/z-busy".to_vec(),
            new: Some(id1.clone()),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &step1_updates, None, "ord: busy").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::FallbackToGit));
    assert!(held_lock.is_file(), "external lock must stay intact");
    assert!(!common_dir.join("refs/heads/fresh").exists());
    assert!(!common_dir
        .join("refs/heads/existing/new-leaf.lock")
        .exists());
    assert!(common_dir.join("refs/heads/existing/sibling").is_file());
    assert!(common_dir.join("refs/heads").is_dir());
    fs::remove_file(&held_lock).unwrap();

    // Step 2 CAS abort (RefError::Moved): newly created shared parent dirs must be pruned.
    let step2_updates = [
        RefUpdate {
            name: b"refs/heads/aborted/nested/a".to_vec(),
            new: Some(id1.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/aborted/nested/b".to_vec(),
            new: Some(id1),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/main".to_vec(),
            new: Some(id2.clone()),
            old: Some(id2),
        },
    ];
    let err = super::try_apply_files_transaction(&cfg, &git, &step2_updates, None, "ord: cas")
        .err()
        .expect("CAS mismatch must abort with RefError::Moved");
    assert!(matches!(err, super::RefError::Moved));
    assert!(!common_dir.join("refs/heads/aborted").exists());
    assert!(!common_dir.join("refs/heads/main.lock").exists());
    assert!(common_dir.join("refs/heads").is_dir());
}

#[test]
fn committed_absence_check_prunes_empty_parent_dirs() {
    let dir = TestDir::new("files-txn-absence-check-prune");
    let work = dir.path();
    let init = crate::git::binary::test_support::real_git(work, &["init", "-q", "-b", "main"]);
    assert!(init.status.success(), "git init failed: {init:?}");
    let git = crate::git::binary::Git::find(work).unwrap();
    let cfg = files_test_config();
    let id = sample_id();
    let common_dir = git.common_dir();

    let updates = [
        RefUpdate {
            name: b"refs/heads/absent-dir/deep/leaf-a".to_vec(),
            new: None,
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/absent-dir/deep/leaf-b".to_vec(),
            new: None,
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
    ];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &updates, None, "ord: absent").unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::Applied));
    assert!(common_dir.join("refs/heads/created").is_file());
    assert!(
        !common_dir.join("refs/heads/absent-dir").exists(),
        "empty parent dirs created for (None, None) absence checks must be pruned"
    );
    assert!(common_dir.join("refs/heads").is_dir());

    // Creating a ref at the former parent directory path must now succeed in process.
    let create_parent = [RefUpdate {
        name: b"refs/heads/absent-dir".to_vec(),
        new: Some(id),
        old: None,
    }];
    let outcome =
        super::try_apply_files_transaction(&cfg, &git, &create_parent, None, "ord: create")
            .unwrap();
    assert!(matches!(outcome, super::FilesTxnOutcome::Applied));
    assert!(common_dir.join("refs/heads/absent-dir").is_file());
}
