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

#[test]
fn load_project_set_and_project_add_use_cached_sparse_checkout_cone_defaults() {
    use std::fs;

    use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::config::GitConfig;

    let dir = TestDir::new("sparse-match-cone-defaults");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let init = real_git(&root, &["init", "--quiet", "--template="]);
    assert!(init.status.success(), "{init:?}");
    let git = Git::find(&root).unwrap();

    // Write valid cone patterns to `.git/info/sparse-checkout`.
    // Note: `core.sparseCheckoutCone` is NOT set in `.git/config` at all,
    // proving `load`/`project_set`/`project_add` read `cfg.sparse_checkout_cone`.
    let sparse_path = git.sparse_checkout_path();
    fs::create_dir_all(sparse_path.parent().unwrap()).unwrap();
    fs::write(
        &sparse_path,
        b"/*\n!/*/\n/packages/\n!/packages/*/\n/packages/app/\n",
    )
    .unwrap();

    // `load`: `None` defaults to non-cone (`false`), `Some(true)` uses cone, `Some(false)` uses non-cone.
    let cfg_none = GitConfig {
        sparse_checkout: true,
        sparse_checkout_cone: None,
        ..GitConfig::default()
    };
    let loaded_none = SparseCheckoutMatcher::load(&git, &cfg_none).unwrap();
    assert!(
        loaded_none.may_match_dir(b"unrelated/dir"),
        "load with sparse_checkout_cone=None must default to non-cone (no dir pruning)"
    );

    let cfg_true = GitConfig {
        sparse_checkout: true,
        sparse_checkout_cone: Some(true),
        ..GitConfig::default()
    };
    let loaded_true = SparseCheckoutMatcher::load(&git, &cfg_true).unwrap();
    assert!(loaded_true.matches(b"packages/app/main.rs"));
    assert!(loaded_true.may_match_dir(b"packages"));
    assert!(!loaded_true.may_match_dir(b"unrelated/dir"));

    let cfg_false = GitConfig {
        sparse_checkout: true,
        sparse_checkout_cone: Some(false),
        ..GitConfig::default()
    };
    let loaded_false = SparseCheckoutMatcher::load(&git, &cfg_false).unwrap();
    assert!(loaded_false.may_match_dir(b"unrelated/dir"));

    // `project_set`: `None` defaults to cone (`true`), `Some(true)` uses cone, `Some(false)` uses non-cone.
    let paths = [String::from("packages/app")];
    let set_none = SparseCheckoutMatcher::project_set(&git, &cfg_none, false, &paths).unwrap();
    assert!(set_none.matches(b"packages/app/main.rs"));
    assert!(!set_none.may_match_dir(b"unrelated"));

    let set_true = SparseCheckoutMatcher::project_set(&git, &cfg_true, false, &paths).unwrap();
    assert!(!set_true.may_match_dir(b"unrelated"));

    let set_no_cone_flag =
        SparseCheckoutMatcher::project_set(&git, &cfg_true, true, &paths).unwrap();
    assert!(set_no_cone_flag.may_match_dir(b"unrelated"));

    let set_false = SparseCheckoutMatcher::project_set(&git, &cfg_false, false, &paths).unwrap();
    assert!(set_false.may_match_dir(b"unrelated"));

    // `project_add`: `None` defaults to cone (`true`), `Some(true)` uses cone, `Some(false)` uses non-cone.
    let add_paths = [String::from("libs/core")];
    let add_none = SparseCheckoutMatcher::project_add(&git, &cfg_none, &add_paths).unwrap();
    assert!(add_none.matches(b"packages/app/main.rs"));
    assert!(add_none.matches(b"libs/core/lib.rs"));
    assert!(add_none.may_match_dir(b"libs"));
    assert!(!add_none.may_match_dir(b"unrelated"));

    let add_true = SparseCheckoutMatcher::project_add(&git, &cfg_true, &add_paths).unwrap();
    assert!(!add_true.may_match_dir(b"unrelated"));

    let add_false = SparseCheckoutMatcher::project_add(&git, &cfg_false, &add_paths).unwrap();
    assert!(add_false.may_match_dir(b"unrelated"));
}

#[test]
fn may_match_dir_handles_deep_prefixes_parent_ancestors_and_ignore_case() {
    let patterns = b"\
/*
!/*/
/A/B/C/D/
!/X/Y/Z/*/
";
    for ignore_case in [false, true] {
        let matcher = SparseCheckoutMatcher::from_bytes(patterns, true, ignore_case);

        // Deep recursive cone ancestors, target, and descendants.
        assert!(matcher.may_match_dir(b"A"));
        assert!(matcher.may_match_dir(b"A/B"));
        assert!(matcher.may_match_dir(b"A/B/C"));
        assert!(matcher.may_match_dir(b"A/B/C/D"));
        assert!(matcher.may_match_dir(b"A/B/C/D/E/F"));

        // Sibling prefixes that share string prefix but not path boundary must not match.
        assert!(!matcher.may_match_dir(b"A/B/C/D2"));
        assert!(!matcher.may_match_dir(b"A/B/Other"));
        assert!(!matcher.may_match_dir(b"AB"));

        // Deep parent-only cone (`!/X/Y/Z/*/`) must visit ancestors and `X/Y/Z` itself,
        // but prune subdirectories inside `X/Y/Z`.
        assert!(matcher.may_match_dir(b"X"));
        assert!(matcher.may_match_dir(b"X/Y"));
        assert!(matcher.may_match_dir(b"X/Y/Z"));
        assert!(!matcher.may_match_dir(b"X/Y/Z/child"));
        assert!(matcher.matches(b"X/Y/Z/immediate.txt"));
        assert!(!matcher.matches(b"X/Y/Z/child/nested.txt"));

        // Case folding behavior.
        assert_eq!(matcher.may_match_dir(b"a/b/c"), ignore_case);
        assert_eq!(matcher.may_match_dir(b"a/b/c/d/e"), ignore_case);
        assert_eq!(matcher.may_match_dir(b"x/y"), ignore_case);
        assert_eq!(matcher.may_match_dir(b"x/y/z"), ignore_case);
        assert!(!matcher.may_match_dir(b"x/y/z/child"));
        assert_eq!(matcher.matches(b"a/b/c/d/file.rs"), ignore_case);
        assert_eq!(matcher.matches(b"x/y/z/immediate.txt"), ignore_case);
    }
}
