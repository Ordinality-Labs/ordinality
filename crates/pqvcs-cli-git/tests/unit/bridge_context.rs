use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_core::wc::ignore::ExcludeSource;

use pqvcs_cli_git::bridge_context::{
    git_wc_rules, git_wc_rules_read_only, BridgeContext, BridgeContextGitExt,
};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_cli_git::git::{colocate, sync};

fn init_colocated() -> (Fixture, EnvGuard, PathBuf) {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);
    let init_git = real_git(
        f.repo.root(),
        &["init", "--quiet", "--template=", "-b", "main"],
    );
    assert!(init_git.status.success(), "{init_git:?}");
    colocate::colocate(&f.repo).unwrap();
    (f, env, home)
}

#[test]
fn git_wc_rules_populates_git_config_and_excludes_from_warm_cache() {
    let (f, _env, home) = init_colocated();

    let custom_ignore = home.join("my-excludes");
    fs::write(&custom_ignore, b"*.tmp\n").unwrap();

    let set_excludes = real_git(
        f.repo.root(),
        &[
            "config",
            "core.excludesFile",
            custom_ignore.to_str().unwrap(),
        ],
    );
    assert!(set_excludes.status.success(), "{set_excludes:?}");

    // Warm the config-cache first.
    let mut first_ctx = BridgeContext::default();
    let _ = git_wc_rules(&f.repo, Some(&mut first_ctx)).unwrap();
    assert!(f.repo.dir().join("git").join("config-cache").exists());

    // Fresh BridgeContext should hit warm config-cache and populate both
    // `git` and `config`, plus `rules.excludes` and cached probes.
    let mut ctx = BridgeContext::default();
    let rules = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(
        ctx.git().is_some(),
        "warm cache hit must populate BridgeContext.git"
    );
    assert!(
        ctx.config().is_some(),
        "warm cache hit must populate BridgeContext.config"
    );
    let excludes = rules
        .excludes
        .expect("colocated git_wc_rules must populate pre-resolved excludes");
    assert_eq!(
        excludes,
        vec![
            (ExcludeSource::ExcludesFile, custom_ignore),
            (
                ExcludeSource::InfoExclude,
                f.repo.root().join(".git").join("info").join("exclude"),
            ),
        ]
    );
}

#[test]
fn bridge_context_invalidates_export_pending_on_start_resume_and_finish() {
    let (mut f, _env, _home) = init_colocated();
    let marker = f.repo.dir().join("git").join("export-pending");
    let mut ctx = BridgeContext::default();

    // Initially absent and cached as false.
    assert!(!ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(false));

    // 1. Export starts: invalidate_export_pending clears cached state so a
    //    newly written marker is observed.
    fs::write(&marker, b"format = 1\n").unwrap();
    ctx.invalidate_export_pending();
    assert_eq!(ctx.cached_export_pending(), None);
    assert!(ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(true));

    // 2. Export resumes: resume_export_with_context invalidates cached
    //    export-pending even if the marker fails to parse mid-resume.
    let _ = sync::resume_export_with_context(&f.repo, &mut f.idx, &f.device, &mut ctx);
    assert_eq!(
        ctx.cached_export_pending(),
        None,
        "resume_export_with_context must invalidate cached export-pending when marker is present"
    );

    // Re-populate cache as true, then remove marker and finish export.
    assert!(ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(true));
    fs::remove_file(&marker).unwrap();

    // 3. Export finishes: invalidate_after_export clears cached export-pending.
    ctx.invalidate_after_export();
    assert_eq!(ctx.cached_export_pending(), None);
    assert!(!ctx.export_pending(&f.repo));
    assert_eq!(ctx.cached_export_pending(), Some(false));
}

#[test]
fn git_wc_rules_propagates_core_ignorecase_true_and_false() {
    let (f, _env, _home) = init_colocated();

    let set_true = real_git(f.repo.root(), &["config", "core.ignorecase", "true"]);
    assert!(set_true.status.success(), "{set_true:?}");

    // Cold read + cache write.
    let mut ctx = BridgeContext::default();
    let rules = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(
        rules.ignore_case,
        "git_wc_rules must propagate core.ignorecase = true"
    );

    // Warm cache hit via fresh BridgeContext and read-only path.
    let mut warm_ctx = BridgeContext::default();
    let warm_rules = git_wc_rules(&f.repo, Some(&mut warm_ctx)).unwrap();
    assert!(
        warm_rules.ignore_case,
        "warm cache hit must preserve core.ignorecase = true"
    );
    let ro_rules = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_rules.ignore_case,
        "git_wc_rules_read_only must propagate core.ignorecase = true"
    );

    // Explicit `core.ignorecase = false` override.
    let set_false = real_git(f.repo.root(), &["config", "core.ignorecase", "false"]);
    assert!(set_false.status.success(), "{set_false:?}");

    let rules_false = git_wc_rules(&f.repo, None).unwrap();
    assert!(
        !rules_false.ignore_case,
        "git_wc_rules must honor explicit core.ignorecase = false"
    );
    let ro_rules_false = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        !ro_rules_false.ignore_case,
        "git_wc_rules_read_only must honor explicit core.ignorecase = false"
    );
}

#[test]
fn bridge_context_caches_in_progress_until_export_invalidation() {
    let f = fixture();
    let git_dir = f.repo.root().join(".git");
    fs::create_dir_all(&git_dir).unwrap();

    let mut ctx = BridgeContext::default();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), None);

    // Creating MERGE_HEAD while cached returns the cached `None` until invalidated.
    fs::write(
        git_dir.join("MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), None);

    ctx.invalidate_after_export();
    assert_eq!(ctx.in_progress(&git_dir).unwrap(), Some("merge"));
}

#[test]
fn linked_worktree_git_wc_rules_uses_common_dir_exclude_and_per_worktree_sparse_checkout() {
    use pqvcs_cli_core::repo::Repo;
    use pqvcs_cli_git::git::binary::test_support::TestDir;
    use pqvcs_cli_git::git::binary::Git;

    let (f, _env, _home) = init_colocated();

    // Create an initial Git commit so `git worktree add` can check out a branch.
    fs::write(f.repo.root().join("base.txt"), b"base\n").unwrap();
    let add = real_git(f.repo.root(), &["add", "base.txt"]);
    assert!(add.status.success(), "{add:?}");
    let commit = real_git(f.repo.root(), &["commit", "-m", "initial"]);
    assert!(commit.status.success(), "{commit:?}");

    // Add a linked Git worktree inside a dedicated TestDir for clean teardown.
    let wt_dir = TestDir::new("bridge-ctx-wt");
    let wt_root = wt_dir.path().join("linked-wt");
    let wt_add = real_git(
        f.repo.root(),
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_root.to_str().unwrap(),
            "HEAD",
        ],
    );
    assert!(wt_add.status.success(), "{wt_add:?}");

    // Initialize and colocate an ord repository inside the linked worktree.
    let wt_repo = Repo::init(
        &wt_root,
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::keys::Profile::Default,
    )
    .unwrap();
    colocate::colocate(&wt_repo).unwrap();

    // Verify typed semantic accessors on ResolvedGitDirs and Git.
    let mut ctx = BridgeContext::default();
    let resolved = ctx.resolved_git_dirs(&wt_repo).unwrap();
    assert!(resolved.is_linked_worktree);
    assert_ne!(resolved.git_dir, resolved.common_dir);
    assert_eq!(
        resolved.info_exclude_path(),
        resolved.common_dir.join("info").join("exclude")
    );
    assert_eq!(resolved.config_path(), resolved.common_dir.join("config"));
    assert_eq!(resolved.hooks_dir(), resolved.common_dir.join("hooks"));
    assert_eq!(
        resolved.sparse_checkout_path(),
        resolved.git_dir.join("info").join("sparse-checkout")
    );
    assert_eq!(resolved.index_path(), resolved.git_dir.join("index"));
    assert_eq!(resolved.head_path(), resolved.git_dir.join("HEAD"));

    let git = Git::find(&wt_root).unwrap();
    assert_eq!(git.info_exclude_path(), resolved.info_exclude_path());
    assert_eq!(git.config_path(), resolved.config_path());
    assert_eq!(git.hooks_dir(), resolved.hooks_dir());
    assert_eq!(git.sparse_checkout_path(), resolved.sparse_checkout_path());
    assert_eq!(git.index_path(), resolved.index_path());
    assert_eq!(git.head_path(), resolved.head_path());

    // Cold read, warm cache hit, and read-only path must all resolve
    // info/exclude from `common_dir/info/exclude`.
    let cold_rules = git_wc_rules(&wt_repo, Some(&mut ctx)).unwrap();
    let cold_excludes = cold_rules
        .excludes
        .expect("colocated linked worktree must populate excludes");
    assert!(
        cold_excludes.contains(&(ExcludeSource::InfoExclude, resolved.info_exclude_path())),
        "expected common_dir/info/exclude in {cold_excludes:?}"
    );
    assert!(
        !cold_excludes.contains(&(
            ExcludeSource::InfoExclude,
            resolved.git_dir.join("info").join("exclude"),
        )),
        "must not read per-worktree git_dir/info/exclude"
    );

    let mut warm_ctx = BridgeContext::default();
    let warm_rules = git_wc_rules(&wt_repo, Some(&mut warm_ctx)).unwrap();
    let warm_excludes = warm_rules.excludes.expect("warm cache excludes");
    assert!(
        warm_excludes.contains(&(ExcludeSource::InfoExclude, resolved.info_exclude_path())),
        "warm cache hit must resolve common_dir/info/exclude"
    );

    let ro_rules = git_wc_rules_read_only(&wt_repo).unwrap();
    let ro_excludes = ro_rules.excludes.expect("read-only excludes");
    assert!(
        ro_excludes.contains(&(ExcludeSource::InfoExclude, resolved.info_exclude_path())),
        "read-only path must resolve common_dir/info/exclude"
    );

    // Sparse-checkout isolation: creating common_dir/info/sparse-checkout must
    // NOT trigger sparse_checkout_exists for the linked worktree; only
    // per-worktree git_dir/info/sparse-checkout does.
    let common_sparse = resolved.common_dir.join("info").join("sparse-checkout");
    fs::create_dir_all(common_sparse.parent().unwrap()).unwrap();
    fs::write(&common_sparse, b"/*\n").unwrap();

    let mut sparse_ctx_a = BridgeContext::default();
    assert!(
        !sparse_ctx_a.sparse_checkout_exists(&resolved),
        "common_dir/info/sparse-checkout must not affect linked worktree"
    );

    let wt_sparse = resolved.sparse_checkout_path();
    fs::create_dir_all(wt_sparse.parent().unwrap()).unwrap();
    fs::write(&wt_sparse, b"/*\n").unwrap();

    let mut sparse_ctx_b = BridgeContext::default();
    assert!(
        sparse_ctx_b.sparse_checkout_exists(&resolved),
        "per-worktree git_dir/info/sparse-checkout must be detected"
    );
}
