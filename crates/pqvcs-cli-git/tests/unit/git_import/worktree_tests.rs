#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::ObjectFormat;

use super::{git, start_repo};
use pqvcs_cli_git::git::binary::find_on_path;
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{fake_git, isolate_git_env, EnvGuard, TestDir};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::import::fast_files::{fast_files_state_with_mapping, FastFilesRead};
use pqvcs_cli_git::git::import::{has_pending_import, import, import_with_summary};

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn logging_git_wrapper(bin_dir: &Path, log_path: &Path) -> PathBuf {
    let real_git = find_on_path().unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_path),
        shell_quote(&real_git),
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_path),
        batch_path(&real_git),
    );
    fake_git(bin_dir, "git-wrap", &unix, &windows)
}

#[test]
fn linked_worktree_drift_and_import_if_needed_use_fast_files_without_git_spawns() {
    let (primary, mut env) = start_repo("linked-wt-drift-primary");
    let primary_root = primary.repo.root().to_path_buf();
    git(
        &primary_root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    git(&primary_root, &["branch", "wt-branch"]);

    let wt_parent = TestDir::new_executable("linked-wt-drift-wt");
    let wt_root = wt_parent.path().join("worktree");
    git(
        &primary_root,
        &[
            "worktree",
            "add",
            "-q",
            wt_root.to_str().unwrap(),
            "wt-branch",
        ],
    );

    // Initialize an ord repo inside the linked worktree and colocate it.
    let mut wt_f = fixture();
    let cfg = wt_f.repo.config();
    wt_f.repo = Repo::init(&wt_root, cfg.hash, cfg.profile).unwrap();
    wt_f.idx = OpIndex::open(&wt_f.repo).unwrap().0;
    init(&mut wt_f);
    colocate::colocate(&wt_f.repo).unwrap();
    import(&wt_f.repo, &mut wt_f.idx, &wt_f.device).unwrap();

    let dirs = colocate::resolve_git_dirs(&wt_root).unwrap();
    assert!(dirs.is_linked_worktree);
    assert_ne!(dirs.git_dir, dirs.common_dir);

    // Verify fast_files_state_with_mapping returns FastFilesRead::State directly.
    assert!(
        matches!(
            fast_files_state_with_mapping(
                &wt_f.repo,
                &dirs.git_dir,
                &dirs.common_dir,
                ObjectFormat::Sha1,
                None,
                None,
            ),
            FastFilesRead::State(_)
        ),
        "linked worktree on Files backend must return FastFilesRead::State"
    );

    // Install a logging git wrapper and verify 0 spawns when synced.
    let bin_dir = TestDir::new_executable("import-wt-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    env.set("ORD_GIT", &wrapper);
    fs::write(&log_path, "").unwrap();

    assert!(
        !has_pending_import(&wt_f.repo, &wt_f.idx).unwrap(),
        "synced linked worktree must not report pending import"
    );
    let summary = import_with_summary(&wt_f.repo, &mut wt_f.idx, &wt_f.device).unwrap();
    assert_eq!(summary.commits, 0);
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "synced linked worktree must not spawn git; got:\n{logged}"
    );

    // Advance a shared ref in the primary worktree and verify drift is detected with 0 spawns.
    git(
        &primary_root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "shared ref moved",
        ],
    );
    fs::write(&log_path, "").unwrap();
    assert!(
        has_pending_import(&wt_f.repo, &wt_f.idx).unwrap(),
        "moving a shared ref must be detected as drift in linked worktree"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "detecting shared-ref drift in linked worktree must not spawn git; got:\n{logged}"
    );

    // Re-sync, then move per-worktree HEAD (detach) and verify drift is detected with 0 spawns.
    let imported = import_with_summary(&wt_f.repo, &mut wt_f.idx, &wt_f.device).unwrap();
    assert_eq!(imported.commits, 1);
    git(&wt_root, &["checkout", "-q", "--detach", "HEAD"]);
    fs::write(&log_path, "").unwrap();
    assert!(
        has_pending_import(&wt_f.repo, &wt_f.idx).unwrap(),
        "moving per-worktree HEAD must be detected as drift in linked worktree"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "detecting HEAD drift in linked worktree must not spawn git; got:\n{logged}"
    );
}

#[test]
fn reftable_linked_worktree_skips_fast_files_reader() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, f._dir.path());
    env.remove("ORD_GIT");
    init(&mut f);

    let primary_root = f.repo.root().to_path_buf();
    git(&primary_root, &["init", "-q", "-b", "main"]);
    git(
        &primary_root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    git(&primary_root, &["branch", "wt-reftable"]);

    let wt_parent = TestDir::new_executable("linked-wt-reftable");
    let wt_root = wt_parent.path().join("worktree");
    git(
        &primary_root,
        &[
            "worktree",
            "add",
            "-q",
            wt_root.to_str().unwrap(),
            "wt-reftable",
        ],
    );

    let cfg = f.repo.config();
    let wt_repo = Repo::init(&wt_root, cfg.hash, cfg.profile).unwrap();
    let dirs = colocate::resolve_git_dirs(&wt_root).unwrap();
    assert!(dirs.is_linked_worktree);
    assert_ne!(dirs.git_dir, dirs.common_dir);

    // Enable Reftable in common_dir/config; git_dir has no config file.
    let config_path = dirs.common_dir.join("config");
    let mut cfg_text = fs::read_to_string(&config_path).unwrap();
    cfg_text.push_str("\n[extensions]\n\trefStorage = reftable\n");
    fs::write(&config_path, cfg_text).unwrap();

    let result = fast_files_state_with_mapping(
        &wt_repo,
        &dirs.git_dir,
        &dirs.common_dir,
        ObjectFormat::Sha1,
        None,
        None,
    );
    assert!(
        matches!(result, FastFilesRead::Skipped),
        "linked worktree with Reftable in common_dir/config must return FastFilesRead::Skipped"
    );
}
