//! Unit tests for `pqvcs_cli_git::git::remotes` upstream-tracking helpers.

use pqvcs_cli_git::git::remotes::{has_configured_branch_upstream, parse_upstream_track};

#[test]
fn parse_upstream_track_handles_all_git_track_variants() {
    assert_eq!(parse_upstream_track(""), (0, 0, false));
    assert_eq!(parse_upstream_track("   "), (0, 0, false));
    assert_eq!(parse_upstream_track("gone"), (0, 0, true));
    assert_eq!(parse_upstream_track(" gone "), (0, 0, true));
    assert_eq!(parse_upstream_track("ahead 3"), (3, 0, false));
    assert_eq!(parse_upstream_track("behind 7"), (0, 7, false));
    assert_eq!(parse_upstream_track("ahead 2, behind 5"), (2, 5, false));
    assert_eq!(parse_upstream_track("behind 4, ahead 1"), (1, 4, false));
    // Malformed / unknown values do not panic and default safely.
    assert_eq!(parse_upstream_track("ahead nope"), (0, 0, false));
    assert_eq!(parse_upstream_track("something else"), (0, 0, false));
}

#[test]
fn has_configured_branch_upstream_preserves_fast_path_and_detects_tracking() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-remotes-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    // Missing config falls through to `true` so linked worktrees / unusual layouts are not skipped.
    assert!(has_configured_branch_upstream(&dir));

    // Config without `[branch ...]` section triggers zero-child-process fast path (`false`).
    std::fs::write(
        dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = /tmp/remote.git\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with `[branch ...]` but no `merge` key also skips spawning Git.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[branch \"main\"]\n\tremote = origin\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with both `[branch ...]` and `merge` (case-insensitive) returns `true`.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[Branch \"main\"]\n\tremote = origin\n\tMerge = refs/heads/main\n",
    )
    .expect("write config");
    assert!(has_configured_branch_upstream(&dir));

    let _ = std::fs::remove_dir_all(&dir);
}
