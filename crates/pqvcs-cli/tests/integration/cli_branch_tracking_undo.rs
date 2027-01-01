//! Integration tests verifying that `ord undo` and `ord redo` restore colocated
//! `.git/config` branch tracking for `branch rename`, `branch rename --force`,
//! `branch track`, `branch untrack`, `branch create --track`, and
//! `switch -c --track`.

use std::fs;

use crate::in_process_runner::ok_ord_in_process;
use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_git::git::remotes::{has_configured_branch_upstream, tracking_history_path};
use pqvcs_cli_test_support::git::{
    colocated_with_untracked_bare_origin, colocated_with_untracked_bare_origin_alpha_beta,
    git_text, read_git_local_config as git_config_get,
};
use pqvcs_cli_test_support::OrdHarness;

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

#[test]
fn undo_and_redo_restore_tracking_for_track() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("tracking-undo-track");

    assert!(!has_configured_branch_upstream(&ord.work().join(".git")));

    // `ord branch track origin/main` -> undo clears it -> redo restores it.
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

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_tracking_for_rename() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("tracking-undo-rename");
    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);

    // `ord branch rename feat/main` -> undo restores `main` tracking -> redo restores `feat/main`.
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

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_tracking_for_untrack() {
    let (ord, _bare) = colocated_with_untracked_bare_origin("tracking-undo-untrack");
    ok_ord_in_process(&ord, &["branch", "track", "origin/main"]);
    ok_ord_in_process(&ord, &["branch", "rename", "feat/main"]);

    // `ord branch untrack` -> undo restores tracking -> redo clears tracking.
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
fn undo_and_redo_restore_tracking_for_branch_create_track() {
    let (ord, _bare) =
        colocated_with_untracked_bare_origin_alpha_beta("tracking-undo-branch-create");

    // `ord branch create alpha --track origin/alpha` -> undo removes tracking -> redo restores.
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

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_tracking_for_switch_create_track() {
    let (ord, _bare) =
        colocated_with_untracked_bare_origin_alpha_beta("tracking-undo-switch-create");

    // `ord switch -c beta --track origin/beta` -> undo removes tracking -> redo restores.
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

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn undo_and_redo_restore_tracking_for_force_rename() {
    let (ord, _bare) =
        colocated_with_untracked_bare_origin_alpha_beta("tracking-undo-force-rename");

    ok_ord_in_process(
        &ord,
        &["branch", "create", "alpha", "--track", "origin/alpha"],
    );
    ok_ord_in_process(&ord, &["switch", "-c", "beta", "--track", "origin/beta"]);

    // `ord branch rename --force alpha beta` overwrites `beta`'s tracking with `alpha`'s.
    // `ord undo` must restore BOTH `alpha -> origin/alpha` AND `beta -> origin/beta`.
    // `ord redo` must restore `alpha -> None` AND `beta -> origin/alpha`.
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
    let (ord, _bare) = colocated_with_untracked_bare_origin("tracking-undo-missing-history");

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
