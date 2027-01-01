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

#[test]
fn may_match_dir_prunes_out_of_cone_dirs_while_visiting_ancestors_and_descendants() {
    let patterns = b"\
/*
!/*/
/packages/
!/packages/*/
/packages/app/
";
    let matcher = SparseCheckoutMatcher::from_bytes(patterns, true, false);

    assert!(matcher.may_match_dir(b""));
    assert!(matcher.may_match_dir(b"packages"));
    assert!(matcher.may_match_dir(b"packages/app"));
    assert!(matcher.may_match_dir(b"packages/app/src"));
    assert!(matcher.may_match_dir(b"/packages/app/"));

    assert!(!matcher.may_match_dir(b"packages/other"));
    assert!(!matcher.may_match_dir(b"packages/app2"));
    assert!(!matcher.may_match_dir(b"package"));
    assert!(!matcher.may_match_dir(b"docs"));

    // Root-only cone does not descend into any subdirectory.
    let root_only = SparseCheckoutMatcher::from_bytes(b"/*\n!/*/\n", true, false);
    assert!(root_only.matches(b"README.md"));
    assert!(!root_only.may_match_dir(b"packages"));
}

#[test]
fn may_match_dir_respects_ignore_case_and_never_prunes_non_cone() {
    let cone =
        SparseCheckoutMatcher::from_bytes(b"/*\n!/*/\n/Src/\n!/Src/*/\n/Src/App/\n", true, true);
    assert!(cone.may_match_dir(b"SRC"));
    assert!(cone.may_match_dir(b"src/app"));
    assert!(cone.may_match_dir(b"SRC/APP/Sub"));
    assert!(!cone.may_match_dir(b"src/other"));

    let non_cone = SparseCheckoutMatcher::from_bytes(b"*.rs\n", false, false);
    assert!(non_cone.may_match_dir(b"any/nested/dir"));
}

#[test]
fn from_set_paths_cone_includes_ancestor_immediate_files_and_normalizes_backslashes() {
    let matcher =
        SparseCheckoutMatcher::from_set_paths(&[String::from(r"SRC\Sub\App")], true, true);

    assert!(matcher.matches(b"README.md"));
    assert!(matcher.matches(b"src/immediate.txt"));
    assert!(matcher.matches(b"src/sub/immediate.txt"));
    assert!(matcher.matches(b"src/sub/app/main.rs"));
    assert!(matcher.matches(b"SRC/SUB/APP/deep/mod.rs"));

    assert!(!matcher.matches(b"src/other/file.txt"));
    assert!(!matcher.matches(b"src/sub/other/file.txt"));
    assert!(!matcher.matches(b"docs/guide.md"));

    assert!(matcher.may_match_dir(b"src"));
    assert!(matcher.may_match_dir(b"src/sub"));
    assert!(matcher.may_match_dir(b"src/sub/app"));
    assert!(matcher.may_match_dir(b"src/sub/app/deep"));
    assert!(!matcher.may_match_dir(b"src/other"));
    assert!(!matcher.may_match_dir(b"docs"));
}

#[test]
fn from_add_paths_combines_existing_cone_and_non_cone_rules() {
    let existing_cone = b"/*\n!/*/\n/dir-a/\n";
    let added_cone = SparseCheckoutMatcher::from_add_paths(
        Some(existing_cone),
        &[String::from("a/b/c")],
        true,
        false,
    );
    assert!(added_cone.matches(b"README.md"));
    assert!(added_cone.matches(b"dir-a/x.txt"));
    assert!(added_cone.matches(b"a/immediate.txt"));
    assert!(added_cone.matches(b"a/b/immediate.txt"));
    assert!(added_cone.matches(b"a/b/c/deep.txt"));
    assert!(!added_cone.matches(b"a/other/skip.txt"));
    assert!(!added_cone.matches(b"dir-b/y.txt"));

    // Non-cone add merges patterns and does not prune subdirectories.
    let existing_non_cone = b"/*.md\n";
    let added_non_cone = SparseCheckoutMatcher::from_add_paths(
        Some(existing_non_cone),
        &[String::from("*.rs")],
        false,
        false,
    );
    assert!(added_non_cone.matches(b"README.md"));
    assert!(added_non_cone.matches(b"a/b/c/lib.rs"));
    assert!(!added_non_cone.matches(b"a/b/c/data.txt"));
    assert!(added_non_cone.may_match_dir(b"a/b/c"));

    // Non-cone existing file under cone_mode=true falls back to non-cone merging.
    let fallback = SparseCheckoutMatcher::from_add_paths(
        Some(b"/*.md"),
        &[String::from(r"src\*.rs")],
        true,
        true,
    );
    assert!(fallback.matches(b"readme.md"));
    assert!(fallback.matches(b"SRC/lib.rs"));
    assert!(!fallback.matches(b"other/lib.rs"));
    assert!(fallback.may_match_dir(b"other"));
}
