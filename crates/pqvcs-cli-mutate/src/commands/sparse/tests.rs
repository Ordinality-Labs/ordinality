use super::{dir_may_match_cone_dirs, path_matches_cone_dirs};

#[test]
fn dir_may_match_cone_dirs_includes_ancestors_targets_and_descendants_only() {
    let dirs = vec!["packages/app".to_owned(), "/libs/core/".to_owned()];

    // Ancestors of a cone target must be traversed.
    assert!(dir_may_match_cone_dirs(b"packages", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs", &dirs));

    // Exact cone targets and their descendants must be traversed.
    assert!(dir_may_match_cone_dirs(b"packages/app", &dirs));
    assert!(dir_may_match_cone_dirs(b"packages/app/src", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs/core", &dirs));
    assert!(dir_may_match_cone_dirs(b"libs/core/util", &dirs));

    // Out-of-cone siblings and prefix-colliding names must be pruned.
    assert!(!dir_may_match_cone_dirs(b"packages/other", &dirs));
    assert!(!dir_may_match_cone_dirs(b"packages/app2", &dirs));
    assert!(!dir_may_match_cone_dirs(b"package", &dirs));
    assert!(!dir_may_match_cone_dirs(b"docs", &dirs));

    // Root-only cone matches root files without descending into subdirectories.
    assert!(!dir_may_match_cone_dirs(b"packages", &[]));
    assert!(path_matches_cone_dirs(b"README.md", &[], true));
    assert!(!path_matches_cone_dirs(b"packages/a.rs", &[], true));

    // Empty/root cone directory matches everything.
    assert!(dir_may_match_cone_dirs(
        b"anything/here",
        &[String::from("/")]
    ));
}
