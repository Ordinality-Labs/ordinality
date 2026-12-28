#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{
    exact_loose_ref_spelling_cached, has_case_colliding_loose_ref, has_folded_packed_df_conflict,
    has_packed_df_conflict, try_apply_files_transaction, DirListingCache, FilesTxnOutcome,
};
use crate::git::binary::test_support::TestDir;
use crate::git::binary::Git;
use crate::git::config::{read_uncached, RefStorage};
use crate::git::refs::{fold_ref_key, RefUpdate};
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};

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
