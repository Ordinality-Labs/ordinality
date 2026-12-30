//! Integration tests verifying that `ord undo` and `ord redo` restore colocated
//! `.git/config` branch tracking for `branch rename`, `branch rename --force`,
//! `branch track`, `branch untrack`, `branch create --track`, and
//! `switch -c --track`.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_git::git::remotes::{has_configured_branch_upstream, tracking_history_path};
use pqvcs_cli_test_support::git::{colocated_repo, git_ok, git_text, ok_ord_in_process};
use pqvcs_cli_test_support::OrdHarness;

fn add_origin_with_branches(ord: &OrdHarness, extra_branches: &[&str]) -> std::path::PathBuf {
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    ok_ord_in_process(ord, &["save", "-m", "initial"]);

    let bare = ord.work().parent().unwrap().join("origin.git");
    fs::create_dir_all(&bare).unwrap();
    let status = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .current_dir(&bare)
        .status()
        .unwrap();
    assert!(status.success());
    git_ok(ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git_ok(ord, &["push", "origin", "main"]);
    for &branch in extra_branches {
        git_ok(
            ord,
            &["push", "origin", &format!("main:refs/heads/{branch}")],
        );
    }
    git_ok(ord, &["fetch", "origin"]);
    bare
}

fn git_config_get(work: &Path, key: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--local", "--get", key])
        .current_dir(work)
        .output()
        .unwrap();
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

#[test]
fn undo_and_redo_restore_tracking_for_track_untrack_and_rename() {
    let ord = colocated_repo("tracking-undo-basic");
    let _bare = add_origin_with_branches(&ord, &[]);

    assert!(!has_configured_branch_upstream(&ord.work().join(".git")));

    // 1. `ord branch track origin/main` -> undo clears it -> redo restores it.
    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );

    ok_ord_in_process(&ord, &["undo"]);
    assert!(git_config_get(&ord.work(), "branch.main.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.main.merge").is_none());
    assert!(!has_configured_branch_upstream(&ord.work().join(".git")));

    ok_ord_in_process(&ord, &["redo"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );

    // 2. `ord branch rename feat/main` -> undo restores `main` tracking -> redo restores `feat/main`.
    ok_ord_in_process(&ord, &["branch", "rename", "feat/main"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat/main".to_vec()))
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.remote").as_deref(),
        Some("origin")
    );
    assert!(git_config_get(&ord.work(), "branch.main.remote").is_none());

    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
    assert_eq!(git_text(&ord, &["symbolic-ref", "--short", "HEAD"]), "main");
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.merge").as_deref(),
        Some("refs/heads/main")
    );
    assert!(git_config_get(&ord.work(), "branch.feat/main.remote").is_none());

    ok_ord_in_process(&ord, &["redo"]);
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

    // 3. `ord branch untrack` -> undo restores tracking -> redo clears tracking.
    ok_ord_in_process(&ord, &["branch", "untrack"]);
    assert!(git_config_get(&ord.work(), "branch.feat/main.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.feat/main.merge").is_none());

    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.feat/main.merge").as_deref(),
        Some("refs/heads/main")
    );

    ok_ord_in_process(&ord, &["redo"]);
    assert!(git_config_get(&ord.work(), "branch.feat/main.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.feat/main.merge").is_none());

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_tracking_for_force_rename_and_create_switch_track() {
    let ord = colocated_repo("tracking-undo-force-and-create");
    let _bare = add_origin_with_branches(&ord, &["alpha", "beta"]);

    // 1. `ord branch create alpha --track origin/alpha` -> undo removes tracking -> redo restores.
    ok_ord_in_process(
        &ord,
        &["branch", "create", "alpha", "--track", "origin/alpha"],
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.alpha.merge").as_deref(),
        Some("refs/heads/alpha")
    );
    ok_ord_in_process(&ord, &["undo"]);
    assert!(git_config_get(&ord.work(), "branch.alpha.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.alpha.merge").is_none());
    ok_ord_in_process(&ord, &["redo"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.alpha.merge").as_deref(),
        Some("refs/heads/alpha")
    );

    // 2. `ord switch -c beta --track origin/beta` -> undo removes tracking -> redo restores.
    ok_ord_in_process(&ord, &["switch", "-c", "beta", "--track", "origin/beta"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.merge").as_deref(),
        Some("refs/heads/beta")
    );
    ok_ord_in_process(&ord, &["undo"]);
    assert!(git_config_get(&ord.work(), "branch.beta.remote").is_none());
    assert!(git_config_get(&ord.work(), "branch.beta.merge").is_none());
    ok_ord_in_process(&ord, &["redo"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.merge").as_deref(),
        Some("refs/heads/beta")
    );

    // 3. `ord branch rename --force alpha beta` overwrites `beta`'s tracking with `alpha`'s.
    //    `ord undo` must restore BOTH `alpha -> origin/alpha` AND `beta -> origin/beta`.
    //    `ord redo` must restore `alpha -> None` AND `beta -> origin/alpha`.
    ok_ord_in_process(&ord, &["branch", "rename", "alpha", "beta", "--force"]);
    assert!(git_config_get(&ord.work(), "branch.alpha.remote").is_none());
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.merge").as_deref(),
        Some("refs/heads/alpha")
    );

    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        git_config_get(&ord.work(), "branch.alpha.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.alpha.merge").as_deref(),
        Some("refs/heads/alpha")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.merge").as_deref(),
        Some("refs/heads/beta")
    );

    ok_ord_in_process(&ord, &["redo"]);
    assert!(git_config_get(&ord.work(), "branch.alpha.remote").is_none());
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.remote").as_deref(),
        Some("origin")
    );
    assert_eq!(
        git_config_get(&ord.work(), "branch.beta.merge").as_deref(),
        Some("refs/heads/alpha")
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_skips_tracking_gracefully_when_history_missing_or_truncated() {
    let ord = colocated_repo("tracking-undo-missing-history");
    let _bare = add_origin_with_branches(&ord, &[]);

    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);
    let hist = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        tracking_history_path(&repo)
    };
    assert!(hist.is_file(), "tracking-history should be created");

    // Truncate `.ord/git/tracking-history` to corrupt bytes and verify `ord undo` still succeeds.
    fs::write(&hist, b"v1\ntransition broken-truncated").unwrap();
    ok_ord_in_process(&ord, &["undo"]);
    // Tracking was gracefully skipped instead of failing the undo.
    assert_eq!(
        git_config_get(&ord.work(), "branch.main.remote").as_deref(),
        Some("origin")
    );

    // Removing `.ord/git/tracking-history` completely also skips gracefully on `ord redo`.
    fs::remove_file(&hist).unwrap();
    ok_ord_in_process(&ord, &["redo"]);
    ok_ord_in_process(&ord, &["verify"]);
}
