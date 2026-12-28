use std::fs;
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::import::ref_state_cache::{
    ref_state_cache_hit_count, ref_state_cache_miss_count, reset_ref_state_cache_counts,
};
use pqvcs_cli_git::git::import::{has_pending_import, import};
use pqvcs_cli_git::git::refs;

use super::{git, init_git, root};

/// Waits past the sub-second racy-timestamp quantum (1 ms on Unix, 50 ms on
/// Windows) and re-runs a write-side no-op `import` so `.ord/git/ref-state-cache`
/// is guaranteed to be settled for deterministic cache-hit assertions.
fn settle_ref_state_cache(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

#[test]
fn warm_100_loose_refs_hits_ref_state_cache_with_zero_scans_and_detects_all_mutations() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    // Create 100 loose branches (including nested directories), tags, and remote refs.
    for i in 0..80 {
        git(&repo_root, &["branch", &format!("b-{i:03}")]);
    }
    for i in 0..10 {
        git(&repo_root, &["branch", &format!("nested/dir/b-{i:02}")]);
    }
    for i in 0..5 {
        git(&repo_root, &["tag", &format!("v0.{i}")]);
    }
    let head_sha = String::from_utf8(git(&repo_root, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    for i in 0..5 {
        git(
            &repo_root,
            &[
                "update-ref",
                &format!("refs/remotes/origin/r-{i}"),
                &head_sha,
            ],
        );
    }

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    assert!(
        cache_path.is_file(),
        "ref-state-cache must be written on sync"
    );
    let cache_before = fs::read(&cache_path).unwrap();

    // Warm read-only check hits ref-state-cache with 0 loose-ref scans and does not mutate cache.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(fs::read(&cache_path).unwrap(), cache_before);

    // 1. Creating a new loose branch invalidates cache and detects drift.
    git(&repo_root, &["branch", "brand-new"]);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);

    // Resync and settle.
    settle_ref_state_cache(&mut f);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 0);

    // 2. Deleting a nested loose branch invalidates cache and detects drift.
    git(&repo_root, &["branch", "-D", "nested/dir/b-00"]);
    reset_ref_state_cache_counts();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);

    settle_ref_state_cache(&mut f);

    // 3. Creating a tag invalidates cache and detects drift.
    git(&repo_root, &["tag", "v9.9"]);
    reset_ref_state_cache_counts();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);

    settle_ref_state_cache(&mut f);

    // 4. Updating a remote ref invalidates cache and detects drift.
    fs::write(repo_root.join("file.txt"), "second\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);
    let second_sha = String::from_utf8(git(&repo_root, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    settle_ref_state_cache(&mut f);

    git(
        &repo_root,
        &["update-ref", "refs/remotes/origin/r-0", &second_sha],
    );
    reset_ref_state_cache_counts();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);

    settle_ref_state_cache(&mut f);

    // 5. Moving HEAD (switching branch) invalidates cache and detects drift.
    git(&repo_root, &["checkout", "-q", "b-000"]);
    reset_ref_state_cache_counts();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);
}

#[test]
fn corrupt_and_racy_ref_state_cache_fall_back_without_mutating_ord() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "hello\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let valid_bytes = fs::read(&cache_path).unwrap();

    // 1. Bad magic falls back cleanly without mutating the file.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xff;
    fs::write(&cache_path, &bad_magic).unwrap();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    assert_eq!(fs::read(&cache_path).unwrap(), bad_magic);

    // 2. Bad version byte falls back cleanly.
    let mut bad_version = valid_bytes.clone();
    bad_version[7] = 99;
    fs::write(&cache_path, &bad_version).unwrap();
    reset_ref_state_cache_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);

    // 3. Truncated cache falls back cleanly.
    fs::write(&cache_path, &valid_bytes[..12]).unwrap();
    reset_ref_state_cache_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_miss_count(), 1);

    // 4. Racy timestamp: rewrite `written_ns` (bytes 8..16) to 0 (or older than
    //    entry mtime) and recompute digest to verify racy guard forces fallback.
    let mut racy = valid_bytes.clone();
    let digest_len = f.repo.config().hash.len();
    let payload_len = racy.len() - digest_len;
    // Set written_ns to 1 (strictly less than every file/dir mtime_ns).
    racy[8..16].copy_from_slice(&1u64.to_le_bytes());
    let new_digest = f.repo.config().hash.digest(&racy[..payload_len]);
    racy[payload_len..].copy_from_slice(&new_digest);
    fs::write(&cache_path, &racy).unwrap();

    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    // Read-only check must not overwrite the racy cache file.
    assert_eq!(fs::read(&cache_path).unwrap(), racy);
}

#[test]
fn export_skips_ref_state_cache_rewrite_on_no_write_and_refreshes_on_written() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let cache_before = fs::read(&cache_path).unwrap();
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&cache_path).unwrap().ino()
    };

    // No-op export (`AttemptOutcome::NoWrite`) must NOT rewrite ref-state-cache.
    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    let no_write =
        pqvcs_cli_git::git::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
    assert!(!no_write.unavailable);
    assert_eq!(fs::read(&cache_path).unwrap(), cache_before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&cache_path).unwrap().ino(),
            ino_before,
            "NoWrite export must not atomically replace ref-state-cache"
        );
    }

    // Create a new branch in ord and export (`AttemptOutcome::Written`): must refresh cache.
    let old_view = super::current_view(&f);
    let head_rev = old_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, rev)| rev.clone())
        .expect("main branch");
    let mut branches = old_view.branches().to_vec();
    branches.push((b"exported-branch".to_vec(), head_rev));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    let new_view = pqvcs_kernel::history::View::new_with_workspaces(
        old_view.working_copy.clone(),
        branches,
        old_view.tags().to_vec(),
        old_view.workspaces().to_vec(),
    )
    .unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::BRANCH,
        &new_view,
        &[],
        None,
    )
    .unwrap();

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    let written =
        pqvcs_cli_git::git::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
    assert!(!written.unavailable);
    assert_ne!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "Written export must refresh ref-state-cache with the new sync point"
    );

    // Derived post-export state does not scan unrelated loose refs on disk, so
    // ref-state-cache remains unsettled until the next full ref scan confirms
    // no concurrent Git mutation occurred during export.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);

    settle_ref_state_cache(&mut f);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 0);
}

#[test]
fn import_with_context_hits_ref_state_cache_and_invalidates_on_mutations() {
    use pqvcs_cli_git::git::import::import_with_context_and_policy;
    use pqvcs_cli_git::git::GitUnavailablePolicy;
    use pqvcs_cli_git::{BridgeContext, BridgeContextGitExt};

    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    for i in 0..40 {
        git(&repo_root, &["branch", &format!("b-{i:02}")]);
    }
    git(&repo_root, &["tag", "v0.1"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let cache_before = fs::read(&cache_path).unwrap();

    // 1. Clean import_with_context_and_policy hits ref-state-cache with 0 loose-ref scans
    //    and populates BridgeContext with git_state and sync_point.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    refs::reset_read_state_count();
    let mut ctx = BridgeContext::default();
    let summary = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(summary.commits, 0);
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(refs::read_state_count(), 0);
    assert!(ctx.sync_point(&f.idx).is_some());
    let state = ctx
        .git_state()
        .expect("cache-hit import must populate BridgeContext.git_state");
    assert_eq!(
        state.head,
        pqvcs_kernel::git::HeadState::Attached(b"refs/heads/main".to_vec())
    );
    assert!(state.refs.contains_key(b"refs/heads/b-00".as_slice()));
    assert!(state.refs.contains_key(b"refs/tags/v0.1".as_slice()));
    assert_eq!(fs::read(&cache_path).unwrap(), cache_before);

    // 2. Modifying a loose ref invalidates the cache and triggers a full import.
    fs::write(repo_root.join("file.txt"), "second\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    let mut ctx = BridgeContext::default();
    let summary = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(summary.commits, 1);
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    settle_ref_state_cache(&mut f);

    // 3. Deleting a loose ref invalidates the cache and triggers a full import.
    git(&repo_root, &["branch", "-D", "b-00"]);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    let mut ctx = BridgeContext::default();
    let _ = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    assert!(!ctx
        .git_state()
        .unwrap()
        .refs
        .contains_key(b"refs/heads/b-00".as_slice()));
    settle_ref_state_cache(&mut f);

    // 4. Packing refs invalidates the cache and triggers a full scan; re-settling hits again.
    git(&repo_root, &["pack-refs", "--all"]);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    let mut ctx = BridgeContext::default();
    let _ = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    settle_ref_state_cache(&mut f);

    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    let mut ctx = BridgeContext::default();
    let _ = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 0);

    // 5. Moving HEAD invalidates the cache and triggers a full import.
    git(&repo_root, &["checkout", "-q", "b-01"]);
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    let mut ctx = BridgeContext::default();
    let _ = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    assert_eq!(
        ctx.git_state().unwrap().head,
        pqvcs_kernel::git::HeadState::Attached(b"refs/heads/b-01".to_vec())
    );
}
