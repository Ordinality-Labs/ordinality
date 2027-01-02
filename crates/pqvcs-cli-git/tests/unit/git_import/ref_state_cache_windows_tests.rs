use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::windows_file_info::EntryInfoPathWatcher;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::import::ref_state_cache::{
    ref_state_cache_hit_count, ref_state_cache_miss_count, reset_ref_state_cache_counts,
};
use pqvcs_cli_git::git::import::{has_pending_import, import};
use pqvcs_cli_git::git::refs;

use super::{git, init_git, root};

/// Waits past the Windows NTFS sub-second racy-timestamp quantum (50 ms) and
/// re-runs a write-side no-op `import` so `.ord/git/ref-state-cache` is
/// guaranteed to be settled for deterministic cache-hit assertions.
fn settle_ref_state_cache(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
    thread::sleep(Duration::from_millis(80));
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

#[test]
fn windows_settled_cache_hit_skips_entry_info_for_path_and_invalidates_on_drift() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    let git_dir = repo_root.join(".git");

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);

    // Create present nested ref dirs and tags while leaving `packed-refs`,
    // `refs/ord/parked`, and `refs/remotes` absent so both present and absent
    // optional entries are exercised on the fast path.
    git(&repo_root, &["branch", "nested/dir/b-01"]);
    git(&repo_root, &["tag", "v0.1"]);
    assert!(
        !git_dir.join("packed-refs").exists(),
        "packed-refs should be absent initially"
    );

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let watcher = EntryInfoPathWatcher::under(&git_dir);

    // 1. Settled cache hit must record zero `entry_info_for_path` calls for
    //    both present entries (`.git/config`, `.git/HEAD`, active loose ref,
    //    `refs/heads`, `refs/heads/nested`, `refs/heads/nested/dir`, `refs/tags`)
    //    and absent entries (`packed-refs`, `refs/ord/parked`, `refs/remotes`).
    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(
        watcher.count(),
        0,
        "settled Windows ref-state-cache hit must not call entry_info_for_path"
    );

    // 2. Modified file (new commit updates active loose ref) invalidates cache.
    fs::write(repo_root.join("file.txt"), "second\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);
    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);

    settle_ref_state_cache(&mut f);

    // 3. Previously absent `packed-refs` appearing on disk invalidates cache;
    //    after resettling, hit again with zero `entry_info_for_path` calls.
    git(&repo_root, &["pack-refs", "--all"]);
    assert!(git_dir.join("packed-refs").is_file());
    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);

    settle_ref_state_cache(&mut f);
    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(
        watcher.count(),
        0,
        "settled cache hit with packed-refs present must not call entry_info_for_path"
    );
}

#[test]
fn windows_fast_path_invalidates_on_changed_attributes_racy_timestamp_and_reparse_point() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);
    let git_dir = repo_root.join(".git");

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);
    git(&repo_root, &["tag", "v0.1"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    let valid_cache_bytes = fs::read(&cache_path).unwrap();
    let watcher = EntryInfoPathWatcher::under(&git_dir);

    // Confirm warm hit uses zero `entry_info_for_path` calls.
    watcher.reset();
    reset_ref_state_cache_counts();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(watcher.count(), 0);

    // 1. Changed file attributes (`FILE_ATTRIBUTE_READONLY` toggled without
    //    modifying content, size, or mtime) must invalidate cache via fallback
    //    to `entry_info_for_path`.
    let config_path = git_dir.join("config");
    let orig_perms = fs::metadata(&config_path).unwrap().permissions();
    let mut perms = orig_perms.clone();
    perms.set_readonly(true);
    fs::set_permissions(&config_path, perms).unwrap();

    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    assert!(
        watcher.count() >= 1,
        "attribute mismatch must fall back to entry_info_for_path"
    );

    fs::set_permissions(&config_path, orig_perms).unwrap();

    // 2. Racy timestamp (`written_ns = 1`, older than entry mtime) must fail
    //    closed in `is_settled` before calling `entry_info_for_path`.
    let mut racy = valid_cache_bytes.clone();
    let digest_len = f.repo.config().hash.len();
    let payload_len = racy.len().saturating_sub(digest_len);
    racy[8..16].copy_from_slice(&1u64.to_le_bytes());
    let new_digest = f.repo.config().hash.digest(&racy[..payload_len]);
    racy[payload_len..].copy_from_slice(&new_digest);
    fs::write(&cache_path, &racy).unwrap();

    watcher.reset();
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 0);
    assert_eq!(ref_state_cache_miss_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 1);
    assert_eq!(
        watcher.count(),
        0,
        "racy timestamp must fail closed before calling entry_info_for_path"
    );

    // Restore valid settled cache before testing reparse point handling.
    fs::write(&cache_path, &valid_cache_bytes).unwrap();

    // 3. Reparse point (replace cached `refs/tags` directory with an NTFS
    //    directory junction) must fall back to `entry_info_for_path` and
    //    invalidate the cache.
    let tags_dir = git_dir.join("refs").join("tags");
    let external_target = repo_root.join("external-tags-target");
    fs::create_dir(&external_target).unwrap();
    fs::remove_dir_all(&tags_dir).unwrap();
    let mklink = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&tags_dir)
        .arg(&external_target)
        .output()
        .unwrap();
    if mklink.status.success() {
        watcher.reset();
        reset_ref_state_cache_counts();
        refs::reset_files_state_scan_count();
        let _ = has_pending_import(&f.repo, &f.idx);
        assert_eq!(ref_state_cache_hit_count(), 0);
        assert_eq!(ref_state_cache_miss_count(), 1);
        assert!(
            watcher.count() >= 1,
            "reparse point must fall back to entry_info_for_path"
        );
        // Remove the junction cleanly before fixture teardown.
        let _ = fs::remove_dir(&tags_dir);
    }
}
