use std::fs;

use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};
use pqvcs_cli_git::git::config::RefStorage;
use pqvcs_cli_git::git::refs::{
    files_ref_present, read_files_state, read_head_and_commit, read_head_link, read_state,
    transaction, FastRead, HeadLink, RefUpdate,
};
use pqvcs_cli_git::git::sync::split_df_swap_deletions;
use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::{commit_file, find_git, git_ok, init_scratch, test_config};

const CAFE_NFC: &str = "refs/heads/caf\u{00e9}";
const CAFE_NFD: &str = "refs/heads/cafe\u{0301}";
const CAFE_UPPER_NFC: &str = "refs/heads/CAF\u{00c9}";
const CAFE_UPPER_NFD: &str = "refs/heads/CAFE\u{0301}";
const CJK_F900: &str = "refs/heads/\u{f900}";
const CJK_8C48: &str = "refs/heads/\u{8c48}";

#[test]
fn loose_nfd_ref_shadows_packed_nfc_ref_across_canonical_and_hfs_modes() {
    let scratch = init_scratch("norm-loose-shadows-packed");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let git_dir = scratch.git_dir();

    // Put NFC ref in packed-refs and NFD ref as a loose file.
    fs::write(
        git_dir.join("packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted\n{} {CAFE_NFC}\n",
            hex::encode(first.bytes())
        ),
    )
    .unwrap();
    let loose_nfd = git_dir.join("refs/heads").join("cafe\u{0301}");
    fs::write(&loose_nfd, format!("{}\n", hex::encode(second.bytes()))).unwrap();
    // Point HEAD at the NFC spelling to verify folded HEAD resolution too.
    fs::write(git_dir.join("HEAD"), format!("ref: {CAFE_NFC}\n")).unwrap();

    for normalization in [Normalization::Canonical, Normalization::Hfs] {
        for case in [false, true] {
            let folding = NameFolding {
                case,
                normalization,
            };
            let FastRead::State(state) =
                read_files_state(&git_dir, ObjectFormat::Sha1, folding).unwrap()
            else {
                panic!("expected FastRead::State for {folding:?}");
            };
            assert!(
                !state.refs.contains_key(CAFE_NFC.as_bytes()),
                "packed NFC ref must be shadowed by loose NFD ref under {folding:?}: {:?}",
                state.refs.keys().collect::<Vec<_>>()
            );
            assert_eq!(
                state.refs.get(CAFE_NFD.as_bytes()),
                Some(&second),
                "loose NFD ref must win under {folding:?}"
            );
            assert_eq!(
                state.head,
                HeadState::Attached(CAFE_NFD.as_bytes().to_vec()),
                "HEAD in NFC must resolve to canonical loose NFD ref under {folding:?}"
            );
        }
    }

    // With Normalization::None and case: false, both NFC and NFD remain distinct.
    let FastRead::State(exact) =
        read_files_state(&git_dir, ObjectFormat::Sha1, NameFolding::default()).unwrap()
    else {
        panic!("expected FastRead::State for exact mode");
    };
    assert_eq!(exact.refs.get(CAFE_NFC.as_bytes()), Some(&first));
    assert_eq!(exact.refs.get(CAFE_NFD.as_bytes()), Some(&second));
    assert_eq!(
        exact.head,
        HeadState::Attached(CAFE_NFC.as_bytes().to_vec())
    );
}

#[test]
fn hfs_excludes_cjk_compatibility_ideograph_while_canonical_folds_it() {
    let scratch = init_scratch("norm-hfs-vs-canonical-cjk");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let git_dir = scratch.git_dir();

    fs::write(
        git_dir.join("packed-refs"),
        format!(
            "# pack-refs with: peeled fully-peeled sorted\n{} {CJK_F900}\n",
            hex::encode(first.bytes())
        ),
    )
    .unwrap();
    fs::write(
        git_dir.join("refs/heads").join("\u{8c48}"),
        format!("{}\n", hex::encode(second.bytes())),
    )
    .unwrap();

    // APFS / Canonical folds U+F900 and U+8C48 together.
    for case in [false, true] {
        let folding = NameFolding {
            case,
            normalization: Normalization::Canonical,
        };
        let FastRead::State(state) =
            read_files_state(&git_dir, ObjectFormat::Sha1, folding).unwrap()
        else {
            panic!("expected FastRead::State for {folding:?}");
        };
        assert!(!state.refs.contains_key(CJK_F900.as_bytes()));
        assert_eq!(state.refs.get(CJK_8C48.as_bytes()), Some(&second));
    }

    // HFS+ TN1150 excludes U+F900..=U+FAFF so both entries remain distinct.
    for case in [false, true] {
        let folding = NameFolding {
            case,
            normalization: Normalization::Hfs,
        };
        let FastRead::State(state) =
            read_files_state(&git_dir, ObjectFormat::Sha1, folding).unwrap()
        else {
            panic!("expected FastRead::State for {folding:?}");
        };
        assert_eq!(state.refs.get(CJK_F900.as_bytes()), Some(&first));
        assert_eq!(state.refs.get(CJK_8C48.as_bytes()), Some(&second));
    }
}

#[test]
fn read_head_and_commit_and_head_link_matches_handle_nfc_nfd_and_case() {
    let scratch = init_scratch("norm-head-and-commit");
    let head = commit_file(&scratch, "a.txt", "first");
    let git_dir = scratch.git_dir();
    let Some(git) = find_git(&scratch) else {
        return;
    };

    fs::write(
        git_dir.join("refs/heads").join("cafe\u{0301}"),
        format!("{}\n", hex::encode(head.bytes())),
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), format!("ref: {CAFE_NFC}\n")).unwrap();

    for normalization in [Normalization::Canonical, Normalization::Hfs] {
        for case in [false, true] {
            let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            cfg.ignorecase = case;
            cfg.normalization = normalization;
            let state = read_state(&git_dir, &cfg, &git).unwrap();
            let (head_state, resolved) = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
            assert_eq!(head_state, state.head);
            assert_eq!(
                head_state,
                HeadState::Attached(CAFE_NFD.as_bytes().to_vec())
            );
            assert_eq!(resolved, Some(head.clone()));

            let link = read_head_link(&git_dir, &cfg, &git).unwrap();
            assert_eq!(link, HeadLink::Symbolic(CAFE_NFC.as_bytes().to_vec()));
            let folding = NameFolding {
                case,
                normalization,
            };
            assert!(super::head_link_matches(
                &link,
                &HeadState::Attached(CAFE_NFD.as_bytes().to_vec()),
                folding
            ));
            assert_eq!(
                super::head_link_matches(
                    &link,
                    &HeadState::Attached(CAFE_UPPER_NFD.as_bytes().to_vec()),
                    folding
                ),
                case
            );
        }
    }

    // Reftable returns NameFolding::default() even if cfg.normalization is set.
    let mut reftable_cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    reftable_cfg.ignorecase = true;
    reftable_cfg.normalization = Normalization::Canonical;
    assert!(!files_ref_present(
        &git_dir,
        CAFE_NFC.as_bytes(),
        NameFolding {
            case: false,
            normalization: Normalization::Canonical
        }
    )
    .unwrap());
    assert!(files_ref_present(
        &git_dir,
        CAFE_NFD.as_bytes(),
        NameFolding {
            case: false,
            normalization: Normalization::Canonical
        }
    )
    .unwrap());
}

#[test]
fn split_df_swap_deletions_detects_nfc_nfd_collisions_for_files_and_skips_reftable() {
    let id = super::fixed_id(0x22);
    let updates = vec![
        RefUpdate {
            name: CAFE_NFC.as_bytes().to_vec(),
            old: Some(id.clone()),
            new: None,
        },
        RefUpdate {
            name: CAFE_NFD.as_bytes().to_vec(),
            old: None,
            new: Some(id.clone()),
        },
    ];

    // Exact (no case, no normalization): not a collision.
    let exact_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    assert!(split_df_swap_deletions(&exact_cfg, &updates).is_none());

    // Canonical & HFS with case=false or case=true: must split.
    for normalization in [Normalization::Canonical, Normalization::Hfs] {
        for case in [false, true] {
            let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            cfg.ignorecase = case;
            cfg.normalization = normalization;
            let (deletes, rest) =
                split_df_swap_deletions(&cfg, &updates).expect("NFC/NFD delete+create must split");
            assert_eq!(deletes.len(), 1);
            assert_eq!(deletes[0].name, CAFE_NFC.as_bytes());
            assert_eq!(rest.len(), 1);
            assert_eq!(rest[0].name, CAFE_NFD.as_bytes());
        }
    }

    // Reftable ignores folding completely.
    let mut reftable_cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    reftable_cfg.ignorecase = true;
    reftable_cfg.normalization = Normalization::Canonical;
    assert!(split_df_swap_deletions(&reftable_cfg, &updates).is_none());

    // Mixed case + NFD swap splits only when case is also true.
    let mixed_updates = vec![
        RefUpdate {
            name: CAFE_UPPER_NFC.as_bytes().to_vec(),
            old: Some(id.clone()),
            new: None,
        },
        RefUpdate {
            name: CAFE_NFD.as_bytes().to_vec(),
            old: None,
            new: Some(id),
        },
    ];
    let mut norm_only = test_config(ObjectFormat::Sha1, RefStorage::Files);
    norm_only.normalization = Normalization::Canonical;
    assert!(split_df_swap_deletions(&norm_only, &mixed_updates).is_none());
    norm_only.ignorecase = true;
    assert!(split_df_swap_deletions(&norm_only, &mixed_updates).is_some());
}

#[test]
fn deleting_loose_nfd_ref_with_packed_nfc_falls_back_cleanly() {
    let scratch = init_scratch("norm-delete-loose-packed");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let git_dir = scratch.git_dir();

    // Pack the NFC ref, then write a loose NFD ref pointing to `second`.
    git_ok(
        &scratch,
        &["branch", "caf\u{00e9}", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    fs::write(
        git_dir.join("refs/heads").join("cafe\u{0301}"),
        format!("{}\n", hex::encode(second.bytes())),
    )
    .unwrap();

    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.normalization = Normalization::Canonical;

    // Deleting the loose NFD ref must not resurrect the packed NFC entry.
    let updates = [RefUpdate {
        name: CAFE_NFD.as_bytes().to_vec(),
        old: Some(second),
        new: None,
    }];
    transaction(&cfg, &git, &updates, None, "delete nfd branch").unwrap();
    assert!(!git_dir.join("refs/heads").join("cafe\u{0301}").exists());
}
