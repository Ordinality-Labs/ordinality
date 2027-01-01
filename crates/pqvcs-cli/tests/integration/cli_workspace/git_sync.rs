//! Integration tests for colocated multi-workspace `pqvcs/gitsync/v2` state,
//! per-workspace local Git state (`skip-worktree`, `last-index-state`), and
//! per-worktree `config-cache` isolation.

use std::fs;

use crate::in_process_runner::{ok_ord_in_process, ok_ord_in_process_in};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::git::{colocated_repo, git_ok};
use pqvcs_cli_test_support::{stderr, stdout};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn colocated_multi_workspace_no_drift_git_checkout_undo_redo_and_forget_pruning() {
    let ord = colocated_repo("ws-git-sync-v2");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Single-workspace colocated repo must continue encoding GitSyncRecord as v1.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected initial sync");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v1 for single-workspace repo"
        );
    }

    // Create two additional branches (`feature` and `other`) from base, then
    // return primary (`default`) to `main`.
    ok_ord_in_process(&ord, &["branch", "create", "feature"]);
    ok_ord_in_process(&ord, &["checkout", "feature"]);
    fs::write(ord.work().join("feature.txt"), b"feature\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feature commit"]);

    ok_ord_in_process(&ord, &["checkout", "main"]);
    ok_ord_in_process(&ord, &["branch", "create", "other"]);
    ok_ord_in_process(&ord, &["checkout", "other"]);
    fs::write(ord.work().join("other.txt"), b"other\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other commit"]);

    ok_ord_in_process(&ord, &["checkout", "main"]);
    ok_ord_in_process(&ord, &["git", "sync"]);

    // Add a secondary linked Git worktree workspace and put it on `feature`.
    let wt1 = ord.work().parent().unwrap().join("wt-worker");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    ok_ord_in_process_in(&ord, &wt1, &["checkout", "feature"]);
    ok_ord_in_process_in(&ord, &wt1, &["git", "sync"]);

    // Multi-workspace sync record must encode as pqvcs/gitsync/v2 and record
    // both `default` (main) and `worker` (feature).
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected v2 sync");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v2";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v2 after syncing secondary workspace"
        );
        let sync = pqvcs_kernel::git::GitSyncRecord::decode(&raw).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/feature".to_vec()
            ))
        );
    }

    // Alternating read-only and sync commands across primary and secondary
    // workspaces on distinct branches must report zero pending import and zero
    // drift warnings.
    for _ in 0..2 {
        let primary_status = ok_ord_in_process(&ord, &["status"]);
        assert!(
            !stderr(&primary_status).contains("drift")
                && !stderr(&primary_status).contains("out of sync")
                && !stderr(&primary_status).contains("git sync"),
            "unexpected primary drift warning: {}",
            stderr(&primary_status)
        );
        let worker_status = ok_ord_in_process_in(&ord, &wt1, &["status"]);
        assert!(
            !stderr(&worker_status).contains("drift")
                && !stderr(&worker_status).contains("out of sync")
                && !stderr(&worker_status).contains("git sync"),
            "unexpected worker drift warning: {}",
            stderr(&worker_status)
        );
        {
            let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let (primary_idx, _) = OpIndex::open_read_only(&primary_repo).unwrap();
            assert!(
                !pqvcs_cli_git::git::import::has_pending_import(&primary_repo, &primary_idx)
                    .unwrap(),
                "primary should not have pending import"
            );
            let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();
            let (worker_idx, _) = OpIndex::open_read_only(&worker_repo).unwrap();
            assert!(
                !pqvcs_cli_git::git::import::has_pending_import(&worker_repo, &worker_idx).unwrap(),
                "worker should not have pending import"
            );
        }
    }

    // Run `git checkout other` directly in `wt1` after primary sync. Running
    // `ord git sync` in `wt1` must move `wt1`'s working copy to `other` without
    // creating any `ord/parked/HEAD-*` branches.
    let mut git_checkout = std::process::Command::new("git");
    git_checkout.current_dir(&wt1).args(["checkout", "other"]);
    let checkout_out = git_checkout.output().unwrap();
    assert!(
        checkout_out.status.success(),
        "git checkout other in wt1 failed: {}",
        stderr(&checkout_out)
    );
    let sync_wt1 = ok_ord_in_process_in(&ord, &wt1, &["git", "sync"]);
    assert!(
        !stderr(&sync_wt1).contains("ord/parked/HEAD"),
        "unexpected parked HEAD warning: {}",
        stderr(&sync_wt1)
    );
    assert_eq!(
        fs::read_to_string(wt1.join("other.txt")).unwrap(),
        "other\n"
    );
    let branches = ok_ord_in_process(&ord, &["branch", "list"]);
    assert!(
        !stdout(&branches).contains("ord/parked/HEAD"),
        "unexpected parked HEAD branch in:\n{}",
        stdout(&branches)
    );

    // Primary must still have zero pending import after secondary moved.
    {
        let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (primary_idx, _) = OpIndex::open_read_only(&primary_repo).unwrap();
        assert!(
            !pqvcs_cli_git::git::import::has_pending_import(&primary_repo, &primary_idx).unwrap(),
            "primary should still have no pending import after secondary checkout"
        );
    }

    // `ord verify` must accept mixed v1 and v2 GitSyncRecords.
    ok_ord_in_process(&ord, &["verify"]);

    // `ord undo` and `ord redo` in `wt1` must restore per-workspace sync HEAD
    // from the oplog without corrupting the primary workspace HEAD.
    ok_ord_in_process_in(&ord, &wt1, &["undo"]);
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after undo");
        let sync =
            pqvcs_kernel::git::GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/feature".to_vec()
            ))
        );
    }
    ok_ord_in_process_in(&ord, &wt1, &["redo"]);
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after redo");
        let sync =
            pqvcs_kernel::git::GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/other".to_vec()
            ))
        );
    }

    // Forgetting `worker` and running a subsequent sync in primary must prune
    // `worker` from the sync record and return to pqvcs/gitsync/v1.
    ok_ord_in_process(&ord, &["workspace", "forget", "worker"]);
    fs::write(ord.work().join("after_forget.txt"), b"done\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "after forget"]);
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after forget");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v1 after forgetting last secondary workspace"
        );
        let sync = pqvcs_kernel::git::GitSyncRecord::decode(&raw).unwrap();
        assert!(sync.workspace_heads().is_empty());
        assert_eq!(sync.head_for_workspace(b"worker"), None);
    }

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_multi_workspace_isolates_skip_worktree_and_last_index_state() {
    let ord = colocated_repo("ws-local-git-state");
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "init"]);

    let wt1 = ord.work().parent().unwrap().join("wt-state");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );

    // Save in secondary workspace so its index reset runs and writes
    // `last-index-state` under `wt1/.ord/git/`.
    fs::write(wt1.join("b.txt"), b"b\n").unwrap();
    ok_ord_in_process_in(&ord, &wt1, &["save", "-m", "worker save"]);
    assert!(
        wt1.join(".ord/git/last-index-state").is_file(),
        "expected per-workspace last-index-state under secondary .ord/git/"
    );
    assert!(
        ord.work().join(".ord/git/last-index-state").is_file(),
        "expected primary last-index-state under primary .ord/git/"
    );
    assert_ne!(
        fs::read(wt1.join(".ord/git/last-index-state")).unwrap(),
        fs::read(ord.work().join(".ord/git/last-index-state")).unwrap(),
        "primary and secondary last-index-state should be isolated"
    );

    // Verify skip-worktree marks are stored under each workspace's `.ord/git/`
    // and never bleed across workspaces.
    let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();
    let primary_git = pqvcs_cli_git::git::binary::Git::find(primary_repo.root()).unwrap();
    let worker_git = pqvcs_cli_git::git::binary::Git::find(worker_repo.root()).unwrap();
    pqvcs_cli_git::git::index::mark_skip_worktree(
        &primary_git,
        &primary_repo,
        &[b"a.txt".to_vec()],
        &[],
    )
    .unwrap();
    pqvcs_cli_git::git::index::mark_skip_worktree(
        &worker_git,
        &worker_repo,
        &[b"b.txt".to_vec()],
        &[],
    )
    .unwrap();

    assert!(ord.work().join(".ord/git/skip-worktree").is_file());
    assert!(wt1.join(".ord/git/skip-worktree").is_file());
    let primary_marked = pqvcs_cli_git::git::index::bridge_marked(&primary_repo).unwrap();
    let worker_marked = pqvcs_cli_git::git::index::bridge_marked(&worker_repo).unwrap();
    assert!(
        primary_marked.contains(b"a.txt".as_slice())
            && !primary_marked.contains(b"b.txt".as_slice()),
        "primary skip-worktree should contain only a.txt: {primary_marked:?}"
    );
    assert!(
        worker_marked.contains(b"b.txt".as_slice()) && !worker_marked.contains(b"a.txt".as_slice()),
        "worker skip-worktree should contain only b.txt: {worker_marked:?}"
    );
}

#[test]
fn colocated_multi_workspace_worktree_config_cache_isolation_and_read_only_safety() {
    let ord = colocated_repo("ws-worktree-config-cache");
    fs::write(ord.work().join("file.txt"), b"hello\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "init"]);

    // Enable per-worktree Git configuration.
    git_ok(&ord, &["config", "extensions.worktreeConfig", "true"]);
    git_ok(&ord, &["config", "--worktree", "core.autocrlf", "false"]);

    let wt1 = ord.work().parent().unwrap().join("wt-cfg");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "cfg-worker",
        ],
    );
    let wt_cfg_out = std::process::Command::new("git")
        .current_dir(&wt1)
        .args(["config", "--worktree", "core.autocrlf", "input"])
        .output()
        .unwrap();
    assert!(
        wt_cfg_out.status.success(),
        "git config --worktree failed: {}",
        stderr(&wt_cfg_out)
    );

    // Ensure `wt1/.ord/git` does not exist before read-only checks.
    let wt1_ord_git = wt1.join(".ord/git");
    if wt1_ord_git.exists() {
        fs::remove_dir_all(&wt1_ord_git).unwrap();
    }

    let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();

    // Read-only config discovery must not create `wt1/.ord/git/` and must
    // observe each worktree's own `config.worktree` override.
    let ro_worker = match pqvcs_cli_git::git::config::find_and_read_read_only(&worker_repo).unwrap()
    {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(
        !wt1_ord_git.exists(),
        "read-only config discovery must not create secondary .ord/git/"
    );
    assert!(matches!(
        ro_worker.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::Input
    ));

    // Write-capable config discovery writes isolated caches under each
    // workspace's `.ord/git/config-cache`.
    let primary_cfg = match pqvcs_cli_git::git::config::find_and_read(&primary_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    let worker_cfg = match pqvcs_cli_git::git::config::find_and_read(&worker_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(ord.work().join(".ord/git/config-cache").is_file());
    assert!(wt1.join(".ord/git/config-cache").is_file());
    assert!(matches!(
        primary_cfg.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::False
    ));
    assert!(matches!(
        worker_cfg.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::Input
    ));

    // Updating `config.worktree` in `wt1` must invalidate `wt1`'s cache
    // without affecting primary's cached value.
    let wt_cfg_update = std::process::Command::new("git")
        .current_dir(&wt1)
        .args(["config", "--worktree", "core.autocrlf", "true"])
        .output()
        .unwrap();
    assert!(wt_cfg_update.status.success());

    let primary_cfg_2 = match pqvcs_cli_git::git::config::find_and_read(&primary_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    let worker_cfg_2 = match pqvcs_cli_git::git::config::find_and_read(&worker_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(matches!(
        primary_cfg_2.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::False
    ));
    assert!(matches!(
        worker_cfg_2.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::True
    ));
}
