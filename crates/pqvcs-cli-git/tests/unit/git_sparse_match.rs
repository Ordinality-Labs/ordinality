//! Unit tests for target-tree sparse-checkout pattern matching
//! (`SparseCheckoutMatcher`) in cone and non-cone modes.

use pqvcs_cli_git::git::sparse_match::SparseCheckoutMatcher;

#[test]
fn cone_mode_matches_root_files_parent_dirs_and_recursive_cones() {
    let patterns = b"\
/*
!/*/
/packages/
!/packages/*/
/packages/app/
";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, true, false);

    // Root files are included; sibling top-level dirs are excluded.
    assert!(matcher.matches(b"README.md"));
    assert!(!matcher.matches(b"other/file.txt"));

    // Immediate files in parent dir `packages/` are included, sibling subdirs excluded.
    assert!(matcher.matches(b"packages/Cargo.toml"));
    assert!(!matcher.matches(b"packages/other/lib.rs"));

    // Everything recursively under `packages/app/` is included.
    assert!(matcher.matches(b"packages/app/main.rs"));
    assert!(matcher.matches(b"packages/app/sub/deep/mod.rs"));
}

#[test]
fn cone_mode_respects_ignore_case_and_escaped_names() {
    let patterns = b"\
/*
!/*/
/My\\ Dir/
";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, true, true);
    assert!(matcher.matches(b"my dir/file.txt"));
    assert!(matcher.matches(b"MY DIR/sub/file.txt"));
    assert!(!matcher.matches(b"other/file.txt"));
}

#[test]
fn cone_mode_falls_back_to_non_cone_for_arbitrary_patterns() {
    let patterns = b"\
/*.md
/src/
!/src/generated/
";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, true, false);
    assert!(matcher.matches(b"README.md"));
    assert!(!matcher.matches(b"LICENSE"));
    assert!(matcher.matches(b"src/lib.rs"));
    assert!(!matcher.matches(b"src/generated/out.rs"));
}

#[test]
fn non_cone_mode_supports_wildcards_directories_and_negations() {
    let patterns = b"\
# comments and blank lines are ignored

/*.md
/dir-a/
!/dir-a/secret.txt
*.toml
";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, false, false);

    assert!(matcher.matches(b"README.md"));
    assert!(!matcher.matches(b"other.txt"));
    assert!(matcher.matches(b"dir-a/a.txt"));
    assert!(matcher.matches(b"dir-a/sub/x.txt"));
    assert!(!matcher.matches(b"dir-a/secret.txt"));
    assert!(!matcher.matches(b"dir-b/b.txt"));
    assert!(matcher.matches(b"dir-b/Cargo.toml"));
}

#[test]
fn non_cone_mode_respects_ignore_case() {
    let patterns = b"/Dir-A/\n!/dir-a/skip.txt\n";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, false, true);
    assert!(matcher.matches(b"dir-a/keep.txt"));
    assert!(!matcher.matches(b"DIR-A/SKIP.TXT"));
    assert!(!matcher.matches(b"dir-b/other.txt"));
}
