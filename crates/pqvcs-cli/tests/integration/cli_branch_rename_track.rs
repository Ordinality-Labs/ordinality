//! Integration tests for `ord branch rename`, `ord branch track`,
//! `ord branch untrack`, `ord branch create --track`, and `ord switch -c --track`
//! across standalone and colocated Git repositories.

use std::fs;
use std::process::Output;

use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_git::git::remotes::has_configured_branch_upstream;
use pqvcs_cli_test_support::git::{
    colocated_with_untracked_bare_origin, git_text, read_git_local_config as git_config_get,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

#[test]
fn standalone_branch_rename_and_undo() {
    let ord = OrdHarness::shared("branch-rename-standalone");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create `feat` and switch to it.
    ok_ord_in_process(&ord, &["switch", "-c", "feat"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat".to_vec()))
    );

    // Renaming active branch with omitted `<old>` supports `feat` -> `feat/a` (no self-collision).
    let ren = ok_ord_in_process(&ord, &["branch", "rename", "feat/a"]);
    assert!(
        stdout(&ren).contains("renamed branch feat -> feat/a"),
        "{}",
        stdout(&ren)
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat/a".to_vec()))
    );

    // `ord undo` restores `feat` in View and `.ord/head`.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat".to_vec()))
    );
    let list_after_undo = stdout(&ok_ord_in_process(&ord, &["branch", "list"]));
    assert!(list_after_undo.contains("* feat"), "{list_after_undo}");
    assert!(!list_after_undo.contains("feat/a"), "{list_after_undo}");

    // Renaming to an invalid name, self, existing target without --force, or path-prefix conflict fails.
    let bad = run_ord(&ord, &["branch", "rename", "feat", "bad..name"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        stderr(&bad).contains("invalid branch name"),
        "{}",
        stderr(&bad)
    );

    let same = run_ord(&ord, &["branch", "rename", "feat", "feat"]);
    assert_eq!(same.status.code(), Some(1));
    assert!(stderr(&same).contains("to itself"), "{}", stderr(&same));

    let exists = run_ord(&ord, &["branch", "rename", "feat", "main"]);
    assert_eq!(exists.status.code(), Some(1));
    assert!(
        stderr(&exists).contains("already exists"),
        "{}",
        stderr(&exists)
    );

    ok_ord_in_process(&ord, &["branch", "create", "topic/one"]);
    let conflict = run_ord(&ord, &["branch", "rename", "feat", "topic"]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(
        stderr(&conflict).contains("conflicts with existing branch"),
        "{}",
        stderr(&conflict)
    );

    // Overwriting an existing branch with `--force` succeeds and emits valid JSON.
    let force_json = ok_ord_in_process(
        &ord,
        &["branch", "rename", "feat", "topic/one", "--force", "--json"],
    );
    let json_text = stdout(&force_json);
    assert!(
        json_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"command\":\"branch rename\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"old_name\":\"feat\""), "{json_text}");
    assert!(
        json_text.contains("\"new_name\":\"topic/one\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"overwrote\":true"), "{json_text}");
    assert!(json_text.contains("\"active\":true"), "{json_text}");
    assert!(
        json_text.contains("\"migrated_upstream\":false"),
        "{json_text}"
    );

    // Tracking commands fail clearly in standalone repos.
    for cmd in [
        &["branch", "track", "origin/main"][..],
        &["branch", "untrack"][..],
        &["branch", "create", "other", "--track", "origin/main"][..],
        &["switch", "-c", "other", "--track", "origin/main"][..],
    ] {
        let out = run_ord(&ord, cmd);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected {cmd:?} to fail in standalone repo"
        );
        assert!(
            stderr(&out).contains("Git colocation"),
            "{cmd:?}: {}",
            stderr(&out)
        );
    }

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn standalone_branch_rename_refuses_branch_checked_out_in_other_workspace() {
    let ord = OrdHarness::shared("branch-rename-workspace");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);
    ok_ord_in_process(&ord, &["branch", "create", "shared-branch"]);

    let ws2_dir = ord.work().parent().unwrap().join("ws2");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws2_dir.to_str().unwrap(),
            "--name",
            "ws2",
        ],
    );
    // Attach ws2 to `shared-branch`.
    let ws2_repo = Repo::open(&ws2_dir, LockMode::Write).unwrap();
    let op_id = {
        let (idx, _) = pqvcs_cli::ops::OpIndex::open_read_only(&ws2_repo).unwrap();
        idx.ops().last().unwrap().op_id.clone()
    };
    head::write_transition(
        &ws2_repo,
        &op_id,
        None,
        &LocalHead::Attached(b"shared-branch".to_vec()),
    )
    .unwrap();
    drop(ws2_repo);

    // Renaming `shared-branch` from primary workspace without `--force` is refused.
    let refused = run_ord(&ord, &["branch", "rename", "shared-branch", "moved-branch"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("checked out in workspace 'ws2'"),
        "{}",
        stderr(&refused)
    );

    // With `--force`, rename succeeds.
    ok_ord_in_process(
        &ord,
        &[
            "branch",
            "rename",
            "shared-branch",
            "moved-branch",
            "--force",
        ],
    );
    let list_text = stdout(&ok_ord_in_process(&ord, &["branch", "list"]));
    assert!(list_text.contains("moved-branch"), "{list_text}");
    assert!(!list_text.contains("shared-branch"), "{list_text}");
}

#[test]
fn colocated_track_untrack_and_rename_preserve_upstream() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("branch-track-colocated");

    // Initially no upstream tracking is configured -> fast path active.
    assert!(!has_configured_branch_upstream(&ord.work().join(".git")));

    // `ord branch track origin/main` configures `.git/config` for the active branch.
    let track_json = ok_ord_in_process(&ord, &["branch", "track", "origin/main", "--json"]);
    let track_text = stdout(&track_json);
    assert!(
        track_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{track_text}"
    );
    assert!(
        track_text.contains("\"command\":\"branch track\""),
        "{track_text}"
    );
    assert!(track_text.contains("\"branch\":\"main\""), "{track_text}");
    assert!(
        track_text.contains("\"upstream\":\"origin/main\""),
        "{track_text}"
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );

    // `ord branch list -v` and `ord status` immediately observe the configured upstream.
    let list_v = stdout(&ok_ord_in_process(&ord, &["branch", "list", "-v"]));
    assert!(list_v.contains("[origin/main]"), "{list_v}");
    let status_out = stdout(&ok_ord_in_process(&ord, &["status", "--no-snapshot"]));
    assert!(status_out.contains("origin/main"), "{status_out}");

    // `ord branch rename main feat/main` moves Git refs, HEAD, and `[branch "feat/main"]` config.
    let ren_json = ok_ord_in_process(&ord, &["branch", "rename", "feat/main", "--json"]);
    let ren_text = stdout(&ren_json);
    assert!(
        ren_text.contains("\"migrated_upstream\":true"),
        "{ren_text}"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat/main".to_vec()))
    );
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "--short", "HEAD"]),
        "feat/main"
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.merge").as_deref(),
        Some("refs/heads/main")
    );
    assert!(git_config_get(&ord.work(), "branch.main.remote").is_none());

    // Colocated path-prefix self-rename (`feat/main` -> `feat` -> `feat/main`) succeeds cleanly.
    ok_ord_in_process(&ord, &["branch", "rename", "feat"]);
    assert_eq!(git_text(&ord, &["symbolic-ref", "--short", "HEAD"]), "feat");
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat.remote").as_deref(),
        Some("origin")
    );
    ok_ord_in_process(&ord, &["branch", "rename", "feat/main"]);
    assert_eq!(
        git_text(&ord, &["symbolic-ref", "--short", "HEAD"]),
        "feat/main"
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.remote").as_deref(),
        Some("origin")
    );

    // `ord branch list -v` shows `[origin/main]` on `feat/main`.
    let list_v2 = stdout(&ok_ord_in_process(&ord, &["branch", "list", "-v"]));
    assert!(list_v2.contains("feat/main"), "{list_v2}");
    assert!(list_v2.contains("[origin/main]"), "{list_v2}");

    // `ord branch untrack` clears tracking and restores the zero-child-process fast path.
    let untrack_json = ok_ord_in_process(&ord, &["branch", "untrack", "--json"]);
    let untrack_text = stdout(&untrack_json);
    assert!(
        untrack_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{untrack_text}"
    );
    assert!(
        untrack_text.contains("\"command\":\"branch untrack\""),
        "{untrack_text}"
    );
    assert!(
        untrack_text.contains("\"branch\":\"feat/main\""),
        "{untrack_text}"
    );
    assert!(untrack_text.contains("\"cleared\":true"), "{untrack_text}");
    assert!(!has_configured_branch_upstream(&ord.work().join(".git")));
    let list_v3 = stdout(&ok_ord_in_process(&ord, &["branch", "list", "-v"]));
    assert!(!list_v3.contains("[origin/main]"), "{list_v3}");

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_create_and_switch_with_track_and_dry_run() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("branch-create-switch-track");

    // `ord branch create feat/api --track origin/main --json`
    let create_out = ok_ord_in_process(
        &ord,
        &[
            "branch",
            "create",
            "feat/api",
            "--track",
            "origin/main",
            "--json",
        ],
    );
    let create_text = stdout(&create_out);
    assert!(
        create_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{create_text}"
    );
    assert!(
        create_text.contains("\"command\":\"branch create\""),
        "{create_text}"
    );
    assert!(
        create_text.contains("\"upstream\":\"origin/main\""),
        "{create_text}"
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/api.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/api.merge").as_deref(),
        Some("refs/heads/main")
    );

    // `ord switch -c feat/fix --track origin/main --dry-run` previews without mutating disk state.
    let dry_human = ok_ord_in_process(
        &ord,
        &[
            "switch",
            "-c",
            "feat/fix",
            "--track",
            "origin/main",
            "--dry-run",
        ],
    );
    assert!(
        stdout(&dry_human).contains("tracking origin/main"),
        "{}",
        stdout(&dry_human)
    );
    let dry_json = ok_ord_in_process(
        &ord,
        &[
            "switch",
            "-c",
            "feat/fix",
            "--track",
            "origin/main",
            "--dry-run",
            "--json",
        ],
    );
    let dry_json_text = stdout(&dry_json);
    assert!(
        dry_json_text.contains("\"dry_run\":true"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"upstream\":\"origin/main\""),
        "{dry_json_text}"
    );
    assert!(
        git_config_get(&ord.work(), "branch.feat/fix.remote").is_none(),
        "dry-run must not mutate .git/config"
    );
    assert!(
        !stdout(&ok_ord_in_process(&ord, &["branch", "list"])).contains("feat/fix"),
        "dry-run must not create branch"
    );

    // Actual `ord switch -c feat/fix --track origin/main` creates, attaches, and writes tracking.
    let sw_out = ok_ord_in_process(
        &ord,
        &[
            "switch",
            "-c",
            "feat/fix",
            "--track",
            "origin/main",
            "--json",
        ],
    );
    let sw_text = stdout(&sw_out);
    assert!(
        sw_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{sw_text}"
    );
    assert!(sw_text.contains("\"command\":\"switch\""), "{sw_text}");
    assert!(sw_text.contains("\"created_branch\":true"), "{sw_text}");
    assert!(
        sw_text.contains("\"upstream\":\"origin/main\""),
        "{sw_text}"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat/fix".to_vec()))
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/fix.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/fix.merge").as_deref(),
        Some("refs/heads/main")
    );

    // `ord pull` immediately observes the tracked upstream (`origin/main`).
    let pull_out = ok_ord_in_process(&ord, &["pull", "--dry-run"]);
    assert!(
        stdout(&pull_out).contains("origin") || stdout(&pull_out).contains("up to date"),
        "{}",
        stdout(&pull_out)
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_branch_list_refreshes_stale_and_missing_config_cache() {
    #[cfg(debug_assertions)]
    use pqvcs_cli_git::git::config as git_config;

    let (ord, _bare) = colocated_with_untracked_bare_origin("branch-list-config-cache-refresh");
    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);

    let config_cache_path = ord.work().join(".ord").join("git").join("config-cache");

    // Prime `.ord/git/config-cache` and capture expected JSON output.
    let warm_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert!(
        warm_json.contains("\"upstream\":\"origin/main\"")
            || warm_json.contains("\"name\":\"origin/main\""),
        "expected upstream origin/main in branch list JSON: {warm_json}"
    );
    assert!(
        config_cache_path.exists(),
        "branch list --json should populate .ord/git/config-cache"
    );
    let cache_before = fs::read(&config_cache_path).unwrap();

    // 1. Warm cache: zero uncached probes and cache unchanged.
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let warm_again = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "warm config-cache should perform 0 uncached Git config reads"
    );
    assert_eq!(warm_again, warm_json);
    assert_eq!(fs::read(&config_cache_path).unwrap(), cache_before);

    // 2. Stale cache: mutate `.git/config`; first call probes once and heals cache.
    git_text(&ord, &["config", "user.name", "Stale Cache Test User"]);
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let stale_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        1,
        "stale config-cache should probe Git config once"
    );
    let cache_after_stale = fs::read(&config_cache_path).unwrap();
    assert_ne!(
        cache_after_stale, cache_before,
        "branch list --json should refresh stale .ord/git/config-cache"
    );
    assert_eq!(stale_json, warm_json);

    // 3. Subsequent call after stale refresh hits warm cache with 0 uncached probes.
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let after_stale_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "refreshed config-cache should perform 0 uncached Git config reads"
    );
    assert_eq!(fs::read(&config_cache_path).unwrap(), cache_after_stale);
    assert_eq!(after_stale_json, warm_json);

    // 4. Missing cache: remove `.ord/git/config-cache`; first call probes once and recreates it.
    fs::remove_file(&config_cache_path).unwrap();
    assert!(!config_cache_path.exists());
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let missing_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        1,
        "missing config-cache should probe Git config once"
    );
    assert!(
        config_cache_path.exists(),
        "branch list --json should recreate missing .ord/git/config-cache"
    );
    assert_eq!(missing_json, warm_json);

    // 5. Subsequent call after recreating cache hits warm cache with 0 uncached probes.
    #[cfg(debug_assertions)]
    git_config::reset_read_uncached_count();
    let after_missing_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    #[cfg(debug_assertions)]
    assert_eq!(
        git_config::read_uncached_count(),
        0,
        "recreated config-cache should perform 0 uncached Git config reads"
    );
    assert_eq!(after_missing_json, warm_json);
}

#[test]
fn colocated_branch_list_succeeds_when_ord_git_is_read_only() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("branch-list-readonly-ord-git");
    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);

    let expected_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert!(
        expected_json.contains("origin/main"),
        "expected upstream origin/main in branch list JSON: {expected_json}"
    );

    let ord_git_dir = ord.work().join(".ord").join("git");
    let config_cache_path = ord_git_dir.join("config-cache");
    if config_cache_path.exists() {
        fs::remove_file(&config_cache_path).unwrap();
    }

    #[cfg(unix)]
    struct RestoreDirMode {
        dir: std::path::PathBuf,
    }

    #[cfg(unix)]
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    let _restore_guard = {
        use std::os::unix::fs::PermissionsExt;
        let guard = RestoreDirMode {
            dir: ord_git_dir.clone(),
        };
        fs::set_permissions(&ord_git_dir, fs::Permissions::from_mode(0o555)).unwrap();
        guard
    };

    // Best-effort cache refresh must ignore write failures and still succeed.
    let readonly_json = stdout(&ok_ord_in_process(&ord, &["branch", "list", "--json"]));
    assert_eq!(readonly_json, expected_json);

    #[cfg(unix)]
    {
        // When directory permissions are enforced (non-root), the cache file could not be written.
        let probe = ord_git_dir.join(".write-probe");
        let write_enforced = fs::write(&probe, b"").is_err();
        let _ = fs::remove_file(&probe);
        if write_enforced {
            assert!(
                !config_cache_path.exists(),
                "config-cache should not exist when .ord/git is read-only"
            );
        }
    }
}
