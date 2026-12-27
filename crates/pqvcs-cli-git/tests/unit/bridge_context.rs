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
fn git_wc_rules_read_only_skips_binary_probe_and_invalidates_on_config_or_sparse_change() {
    use pqvcs_cli_git::git::config::{read_cache, write_cache};

    let (f, _env, home) = init_colocated();

    // Warm the config-cache.
    let mut ctx = BridgeContext::default();
    let initial = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(!initial.ignore_case);
    let cache_path = f.repo.dir().join("git").join("config-cache");
    let mut cache = read_cache(&cache_path).expect("config-cache should be written");

    // Mutate only the recorded binary metadata to a non-existent path. Because
    // `git_wc_rules_read_only` skips `stat_key(&cache.binary.path)` when sparse
    // checkout is off, this still hits the warm cache without rewriting it.
    cache.binary.path = home.join("nonexistent-git-binary");
    cache.binary.size = 0;
    cache.binary.mtime_ns = 0;
    cache.config.ignorecase = true;
    write_cache(&cache_path, &cache).unwrap();
    let mutated_cache_bytes = fs::read(&cache_path).unwrap();

    let ro_warm = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_warm.ignore_case,
        "git_wc_rules_read_only should hit warm config cache without statting cached binary path"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        mutated_cache_bytes,
        "git_wc_rules_read_only must not mutate config-cache"
    );

    // Editing `.git/config` invalidates the warm cache immediately and falls back
    // to a fresh read without writing `config-cache`.
    let set_false = real_git(f.repo.root(), &["config", "core.ignorecase", "false"]);
    assert!(set_false.status.success(), "{set_false:?}");
    let ro_after_repo_config = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        !ro_after_repo_config.ignore_case,
        "editing .git/config must invalidate git_wc_rules_read_only immediately"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        mutated_cache_bytes,
        "read-only fallback must not overwrite config-cache"
    );

    // Re-warm cache, then create `~/.gitconfig` with a custom excludes file.
    let _ = git_wc_rules(&f.repo, None).unwrap();
    let global_excludes = home.join("global-ignore");
    fs::write(&global_excludes, b"*.bak\n").unwrap();
    fs::write(
        home.join(".gitconfig"),
        format!("[core]\n\texcludesFile = {}\n", global_excludes.display()),
    )
    .unwrap();
    let ro_after_global_config = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_after_global_config
            .excludes
            .as_ref()
            .is_some_and(|list| {
                list.iter().any(|(src, path)| {
                    *src == ExcludeSource::ExcludesFile && path == &global_excludes
                })
            }),
        "creating ~/.gitconfig must invalidate git_wc_rules_read_only immediately: {:?}",
        ro_after_global_config.excludes
    );

    // Re-warm cache, then enable sparse checkout via `.git/info/sparse-checkout`.
    let _ = git_wc_rules(&f.repo, None).unwrap();
    fs::write(f.repo.root().join("kept.txt"), b"keep\n").unwrap();
    let add_git = real_git(f.repo.root(), &["add", "kept.txt"]);
    assert!(add_git.status.success(), "{add_git:?}");
    let skip_git = real_git(
        f.repo.root(),
        &["update-index", "--skip-worktree", "kept.txt"],
    );
    assert!(skip_git.status.success(), "{skip_git:?}");
    fs::create_dir_all(f.repo.root().join(".git").join("info")).unwrap();
    fs::write(
        f.repo
            .root()
            .join(".git")
            .join("info")
            .join("sparse-checkout"),
        b"/*\n!kept.txt\n",
    )
    .unwrap();

    let ro_sparse = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_sparse.sparse.iter().any(|p| p.as_slice() == b"kept.txt"),
        "creating .git/info/sparse-checkout must trigger sparse path resolution: {:?}",
        ro_sparse.sparse
    );
}
