use pqvcs_cli_git::git::drift::{
    base_for_ref, branch_for_ref, parked_message, parked_ref_for_branch, ref_for_branch,
    ref_paths_collide, ParkedNumbering,
};

#[test]
fn managed_refs_map_to_view_branches() {
    assert_eq!(branch_for_ref(b"refs/heads/main"), Some(b"main".to_vec()));
    assert_eq!(
        branch_for_ref(b"refs/heads/feature/topic"),
        Some(b"feature/topic".to_vec())
    );
    assert_eq!(
        branch_for_ref(b"refs/ord/parked/feature%2Ftopic/12"),
        Some(b"parked:feature/topic:12".to_vec())
    );
    assert_eq!(branch_for_ref(b"refs/ord/parked/feature/topic/12"), None);
    assert_eq!(branch_for_ref(b"refs/ord/parked/main/x1"), None);
    assert_eq!(branch_for_ref(b"refs/ord/other/main/1"), None);
    assert_eq!(branch_for_ref(b"refs/tags/v1"), None);
}

#[test]
fn view_branches_map_to_managed_refs() {
    assert_eq!(ref_for_branch(b"main"), b"refs/heads/main");
    assert_eq!(
        ref_for_branch(b"parked:feature/topic:12"),
        b"refs/ord/parked/feature%2Ftopic/12"
    );
    assert_eq!(
        ref_for_branch(b"parked:not-a-number"),
        b"refs/heads/parked:not-a-number"
    );
}

#[test]
fn parked_ref_percent_encoding_round_trips_and_rejects_malformed() {
    for base in [
        b"main".as_slice(),
        b"foo/1",
        b"foo%2F1",
        b"a/b%25c%d",
        b"percent%",
    ] {
        let view_branch = [b"parked:", base, b":7"].concat();
        let git_ref = ref_for_branch(&view_branch);
        assert_eq!(branch_for_ref(&git_ref), Some(view_branch));
        assert_eq!(base_for_ref(&git_ref), Some(base.to_vec()));
    }
    assert_eq!(
        ref_for_branch(b"parked:foo/1:1"),
        b"refs/ord/parked/foo%2F1/1"
    );
    assert_eq!(
        ref_for_branch(b"parked:foo%2F1:1"),
        b"refs/ord/parked/foo%252F1/1"
    );
    assert_ne!(
        ref_for_branch(b"parked:foo/1:1"),
        ref_for_branch(b"parked:foo%2F1:1")
    );

    for malformed in [
        b"refs/ord/parked/foo/1/1".as_slice(),
        b"refs/ord/parked/foo%2f1/1",
        b"refs/ord/parked/foo%201/1",
        b"refs/ord/parked/foo%2/1",
        b"refs/ord/parked/foo%/1",
    ] {
        assert_eq!(branch_for_ref(malformed), None, "{malformed:?}");
        assert_eq!(base_for_ref(malformed), None, "{malformed:?}");
    }
}

#[test]
fn parked_numbering_uses_the_highest_decimal_number() {
    let mut numbering = ParkedNumbering::default();
    numbering.observe_branch(b"parked:main:009");
    numbering.observe_ref(b"refs/ord/parked/main/10");
    numbering.observe_ref(b"refs/ord/parked/feature%2Fx/1");
    let first = numbering.allocate(b"main");
    assert_eq!(first.branch, b"parked:main:11");
    assert_eq!(first.git_ref, b"refs/ord/parked/main/11");
    assert_eq!(numbering.allocate(b"main").branch, b"parked:main:12");
    let feature = numbering.allocate(b"feature/x");
    assert_eq!(feature.branch, b"parked:feature/x:2");
    assert_eq!(feature.git_ref, b"refs/ord/parked/feature%2Fx/2");
    assert_eq!(numbering.allocate(b"HEAD").branch, b"parked:HEAD:1");
}

#[test]
fn parked_numbering_avoids_foo_and_foo_slash_1_collisions_in_both_orders() {
    let mut foo_first = ParkedNumbering::default();
    let a = foo_first.allocate(b"foo");
    let b = foo_first.allocate(b"foo/1");
    assert_eq!(a.branch, b"parked:foo:1");
    assert_eq!(a.git_ref, b"refs/ord/parked/foo/1");
    assert_eq!(b.branch, b"parked:foo/1:1");
    assert_eq!(b.git_ref, b"refs/ord/parked/foo%2F1/1");
    assert!(!ref_paths_collide(
        &a.git_ref,
        &b.git_ref,
        pqvcs_cli_core::wc::portable::NameFolding::default()
    ));

    let mut nested_first = ParkedNumbering::default();
    let c = nested_first.allocate(b"foo/1");
    let d = nested_first.allocate(b"foo");
    assert_eq!(c.branch, b"parked:foo/1:1");
    assert_eq!(c.git_ref, b"refs/ord/parked/foo%2F1/1");
    assert_eq!(d.branch, b"parked:foo:1");
    assert_eq!(d.git_ref, b"refs/ord/parked/foo/1");
    assert!(!ref_paths_collide(
        &c.git_ref,
        &d.git_ref,
        pqvcs_cli_core::wc::portable::NameFolding::default()
    ));
}

#[test]
fn parked_numbering_skips_slots_colliding_with_legacy_unencoded_refs() {
    let mut numbering = ParkedNumbering::default();
    numbering.observe_ref(b"refs/ord/parked/foo/1/1");
    numbering.observe_ref(b"refs/ord/parked/foo/2/9");
    let allocated = numbering.allocate(b"foo");
    assert_eq!(allocated.branch, b"parked:foo:3");
    assert_eq!(allocated.git_ref, b"refs/ord/parked/foo/3");

    let nested = numbering.allocate(b"foo/1");
    assert_eq!(nested.branch, b"parked:foo/1:1");
    assert_eq!(nested.git_ref, b"refs/ord/parked/foo%2F1/1");
}

#[test]
fn parked_numbering_does_not_overflow_large_decimal_refs() {
    let mut numbering = ParkedNumbering::default();
    numbering.observe_ref(b"refs/ord/parked/main/99999999999999999999999999");
    assert_eq!(
        numbering.allocate(b"main").branch,
        b"parked:main:100000000000000000000000000"
    );
}

#[test]
fn parked_message_shell_quotes_cherry_pick_ref() {
    let message = parked_message(
        b"parked:main/'$(id):1",
        b"refs/ord/parked/main/'$(id)/1",
        b"shell branch",
        "zzyxwvut",
    );
    assert!(
        message.contains("git cherry-pick 'refs/ord/parked/main/'\\''$(id)/1'"),
        "{message}"
    );
    assert!(
        !message.contains("git cherry-pick refs/ord/parked/main/'$(id)/1"),
        "{message}"
    );
}

#[test]
fn parked_message_escapes_git_derived_text() {
    let message = parked_message(
        b"parked:feature\nx:2",
        b"refs/ord/parked/feature\nx/2",
        b"line one\x1b[31m\nline two",
        "zzyxwvut",
    );
    assert_eq!(
        message,
        "parked parked:feature\\x0ax:2 (git ref refs/ord/parked/feature\\x0ax/2): line one\\x1b[31m; get it back with 'ord cherry-pick zzyxwvut', 'ord restore --from zzyxwvut', or 'git cherry-pick 'refs/ord/parked/feature\\x0ax/2''"
    );
    assert!(!message.contains(['\x1b', '\n']));
}

#[test]
fn base_for_ref_maps_tags_to_distinct_namespace_without_branch_collision() {
    assert_eq!(base_for_ref(b"refs/heads/v1"), Some(b"v1".to_vec()));
    assert_eq!(base_for_ref(b"refs/tags/v1"), Some(b"tags/v1".to_vec()));
    assert_eq!(
        base_for_ref(b"refs/tags/release/v1"),
        Some(b"tags/release/v1".to_vec())
    );
    assert_eq!(base_for_ref(b"refs/tags/"), None);

    let mut numbering = ParkedNumbering::default();
    let branch_parked = numbering.allocate(&base_for_ref(b"refs/heads/v1").unwrap());
    let tag_parked = numbering.allocate(&base_for_ref(b"refs/tags/v1").unwrap());
    assert_eq!(branch_parked.branch, b"parked:v1:1");
    assert_eq!(branch_parked.git_ref, b"refs/ord/parked/v1/1");
    assert_eq!(tag_parked.branch, b"parked:tags/v1:1");
    assert_eq!(tag_parked.git_ref, b"refs/ord/parked/tags%2Fv1/1");
    assert_ne!(branch_parked.branch, tag_parked.branch);
    assert_ne!(branch_parked.git_ref, tag_parked.git_ref);
    assert_eq!(
        branch_for_ref(&tag_parked.git_ref),
        Some(tag_parked.branch.clone())
    );
    assert_eq!(
        ref_for_branch(&tag_parked.branch),
        tag_parked.git_ref.clone()
    );
    assert_eq!(base_for_ref(&tag_parked.git_ref), Some(b"tags/v1".to_vec()));
}

#[test]
fn parked_numbering_folds_keys_when_ignorecase_is_true() {
    let case_only = pqvcs_cli_core::wc::portable::NameFolding {
        case: true,
        normalization: pqvcs_cli_core::wc::portable::Normalization::None,
    };
    let mut numbering = ParkedNumbering::new(case_only);
    numbering.observe_ref(b"refs/ord/parked/Main/1");
    let allocated = numbering.allocate(b"main");
    assert_eq!(allocated.branch, b"parked:main:2");
    assert_eq!(allocated.git_ref, b"refs/ord/parked/main/2");

    let next = numbering.allocate(b"MAIN");
    assert_eq!(next.branch, b"parked:MAIN:3");
    assert_eq!(next.git_ref, b"refs/ord/parked/MAIN/3");

    numbering.observe_branch(b"parked:Feature:4");
    let feature = numbering.allocate(b"feature");
    assert_eq!(feature.branch, b"parked:feature:5");
    assert_eq!(feature.git_ref, b"refs/ord/parked/feature/5");

    // Unicode simple-uppercase folding matches `fold_key`.
    numbering.observe_ref("refs/ord/parked/Café/1".as_bytes());
    let unicode = numbering.allocate("café".as_bytes());
    assert_eq!(unicode.branch, "parked:café:2".as_bytes());
    assert_eq!(unicode.git_ref, "refs/ord/parked/café/2".as_bytes());
}

#[test]
fn parked_numbering_keeps_exact_bytes_when_ignorecase_is_false() {
    let mut numbering = ParkedNumbering::new(pqvcs_cli_core::wc::portable::NameFolding::default());
    numbering.observe_ref(b"refs/ord/parked/Main/1");
    numbering.observe_ref(b"refs/ord/parked/Foo/1/2");

    let main = numbering.allocate(b"main");
    assert_eq!(main.branch, b"parked:main:1");
    assert_eq!(main.git_ref, b"refs/ord/parked/main/1");

    let upper = numbering.allocate(b"Main");
    assert_eq!(upper.branch, b"parked:Main:2");
    assert_eq!(upper.git_ref, b"refs/ord/parked/Main/2");

    let foo = numbering.allocate(b"foo");
    assert_eq!(foo.branch, b"parked:foo:1");
    assert_eq!(foo.git_ref, b"refs/ord/parked/foo/1");
}

#[test]
fn parked_numbering_skips_case_colliding_prefix_refs_when_ignorecase_is_true() {
    let case_only = pqvcs_cli_core::wc::portable::NameFolding {
        case: true,
        normalization: pqvcs_cli_core::wc::portable::Normalization::None,
    };
    let exact = pqvcs_cli_core::wc::portable::NameFolding::default();
    assert!(ref_paths_collide(
        b"refs/ord/parked/Foo/1",
        b"refs/ord/parked/foo/1",
        case_only
    ));
    assert!(ref_paths_collide(
        b"refs/ord/parked/Foo/1",
        b"refs/ord/parked/foo/1/2",
        case_only
    ));
    assert!(ref_paths_collide(
        b"refs/ord/parked/foo/1/2",
        b"refs/ord/parked/Foo/1",
        case_only
    ));
    assert!(!ref_paths_collide(
        b"refs/ord/parked/Foo/1",
        b"refs/ord/parked/foo/1/2",
        exact
    ));

    let mut numbering = ParkedNumbering::new(case_only);
    numbering.observe_ref(b"refs/ord/parked/Foo/1/2");
    let allocated = numbering.allocate(b"foo");
    assert_eq!(allocated.branch, b"parked:foo:2");
    assert_eq!(allocated.git_ref, b"refs/ord/parked/foo/2");
}

#[test]
fn parked_ref_for_branch_encodes_slashes_and_percents_and_rejects_malformed() {
    assert_eq!(
        parked_ref_for_branch(b"parked:main:1"),
        Some(b"refs/ord/parked/main/1".to_vec())
    );
    assert_eq!(
        parked_ref_for_branch(b"parked:feature/sub:2"),
        Some(b"refs/ord/parked/feature%2Fsub/2".to_vec())
    );
    assert_eq!(
        parked_ref_for_branch(b"parked:100%done:3"),
        Some(b"refs/ord/parked/100%25done/3".to_vec())
    );
    assert_eq!(
        parked_ref_for_branch(b"parked:team/100%2Ffix:4"),
        Some(b"refs/ord/parked/team%2F100%252Ffix/4".to_vec())
    );

    for malformed in [
        b"main".as_slice(),
        b"parked:",
        b"parked::1",
        b"parked:main",
        b"parked:main:",
        b"parked:main:abc",
        b"parked:feature/x:1a",
    ] {
        assert_eq!(parked_ref_for_branch(malformed), None, "{malformed:?}");
    }
}

#[test]
fn parked_numbering_and_ref_paths_collide_fold_nfc_nfd_on_normalizing_volumes() {
    use pqvcs_cli_core::wc::portable::{NameFolding, Normalization};

    let nfc_ref = "refs/ord/parked/caf\u{00e9}/1".as_bytes();
    let nfd_ref = "refs/ord/parked/cafe\u{0301}/1".as_bytes();
    let nfd_child = "refs/ord/parked/cafe\u{0301}/1/2".as_bytes();

    // Without normalization, NFC and NFD are distinct.
    assert!(!ref_paths_collide(nfc_ref, nfd_ref, NameFolding::default()));
    assert!(!ref_paths_collide(
        nfc_ref,
        nfd_child,
        NameFolding::default()
    ));

    for norm in [Normalization::Canonical, Normalization::Hfs] {
        for case in [false, true] {
            let folding = NameFolding {
                case,
                normalization: norm,
            };
            assert!(
                ref_paths_collide(nfc_ref, nfd_ref, folding),
                "NFC and NFD must collide under {folding:?}"
            );
            assert!(
                ref_paths_collide(nfc_ref, nfd_child, folding),
                "NFC parent and NFD child must collide under {folding:?}"
            );

            let mut numbering = ParkedNumbering::new(folding);
            numbering.observe_ref(nfc_ref);
            let allocated = numbering.allocate("cafe\u{0301}".as_bytes());
            assert_eq!(
                allocated.branch,
                "parked:cafe\u{0301}:2".as_bytes(),
                "NFD allocation must advance past NFC slot under {folding:?}"
            );
            assert_eq!(
                allocated.git_ref,
                "refs/ord/parked/cafe\u{0301}/2".as_bytes()
            );
        }
    }

    // HFS+ CJK exclusion: U+F900 and U+8C48 collide under Canonical, not under Hfs.
    let cjk_compat = "refs/ord/parked/\u{f900}/1".as_bytes();
    let cjk_canon = "refs/ord/parked/\u{8c48}/1".as_bytes();
    assert!(ref_paths_collide(
        cjk_compat,
        cjk_canon,
        NameFolding {
            case: false,
            normalization: Normalization::Canonical,
        }
    ));
    assert!(!ref_paths_collide(
        cjk_compat,
        cjk_canon,
        NameFolding {
            case: false,
            normalization: Normalization::Hfs,
        }
    ));
}
