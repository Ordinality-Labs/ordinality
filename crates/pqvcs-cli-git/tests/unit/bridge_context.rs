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

    // Explicitly set `core.ignorecase = true` so the initial baseline does not
    // depend on the platform default (`git init` sets `true` on Windows/macOS
    // and omits it on Linux).
    let init_ignorecase = real_git(f.repo.root(), &["config", "core.ignorecase", "true"]);
    assert!(init_ignorecase.status.success(), "{init_ignorecase:?}");

    // Warm the config-cache.
    let mut ctx = BridgeContext::default();
    let initial = git_wc_rules(&f.repo, Some(&mut ctx)).unwrap();
    assert!(initial.ignore_case);
    let cache_path = f.repo.dir().join("git").join("config-cache");
    let mut cache = read_cache(&cache_path).expect("config-cache should be written");

    // Mutate only the recorded binary metadata to a non-existent path and flip
    // `ignorecase` in the cached config. Because `git_wc_rules_read_only` skips
    // `stat_key(&cache.binary.path)` when sparse checkout is off, this still
    // hits the warm cache without rewriting it.
    cache.binary.path = home.join("nonexistent-git-binary");
    cache.binary.size = 0;
    cache.binary.mtime_ns = 0;
    cache.config.ignorecase = false;
    write_cache(&cache_path, &cache).unwrap();
    let mutated_cache_bytes = fs::read(&cache_path).unwrap();

    let ro_warm = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        !ro_warm.ignore_case,
        "git_wc_rules_read_only should hit warm config cache without statting cached binary path"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        mutated_cache_bytes,
        "git_wc_rules_read_only must not mutate config-cache"
    );

    // Editing `.git/config` (changing its byte size deterministically even
    // within coarse filesystem timestamp ticks) invalidates the warm cache
    // immediately and best-effort refreshes `config-cache` when `.ord/` is writable.
    let edit_cfg = real_git(f.repo.root(), &["config", "user.name", "invalidated"]);
    assert!(edit_cfg.status.success(), "{edit_cfg:?}");
    let ro_after_repo_config = git_wc_rules_read_only(&f.repo).unwrap();
    assert!(
        ro_after_repo_config.ignore_case,
        "editing .git/config must invalidate git_wc_rules_read_only immediately"
    );
    let refreshed_cache =
        read_cache(&cache_path).expect("best-effort read-only miss should refresh config-cache");
    assert!(
        refreshed_cache.config.ignorecase,
        "refreshed config-cache should reflect updated repo config"
    );
    assert_ne!(
        fs::read(&cache_path).unwrap(),
        mutated_cache_bytes,
        "read-only fallback should atomically refresh stale config-cache when writable"
    );

    // Re-warm cache, then create `~/.gitconfig` with a custom excludes file.
    // Normalize Windows backslashes to forward slashes so Git's config parser
    // does not interpret them as escape sequences.
    let _ = git_wc_rules(&f.repo, None).unwrap();
    let global_excludes = home.join("global-ignore");
    fs::write(&global_excludes, b"*.bak\n").unwrap();
    let cfg_excludes_value = global_excludes.to_string_lossy().replace('\\', "/");
    fs::write(
        home.join(".gitconfig"),
        format!("[core]\n\texcludesFile = {cfg_excludes_value}\n"),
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

#[test]
fn finish_with_context_skips_mapping_cache_after_pure_git_import() {
    use pqvcs_cli_bridge_api::{finish_with_context, import_before_snapshot, GitUnavailablePolicy};
    use pqvcs_cli_core::wc::state::WcState;
    use pqvcs_cli_git::git::mapping;
    use pqvcs_cli_git::register_bridge_provider;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    register_bridge_provider();
    let (mut f, _env, _home) = init_colocated();

    // Create a Git commit and import it so the latest sync op is GIT_IMPORT.
    fs::write(f.repo.root().join("a.txt"), b"hello\n").unwrap();
    assert!(real_git(f.repo.root(), &["add", "a.txt"]).status.success());
    assert!(real_git(f.repo.root(), &["commit", "-q", "-m", "initial"])
        .status
        .success());

    let mut import_ctx = BridgeContext::default();
    let summary = import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut import_ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert!(summary.commits >= 1);
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::GIT_IMPORT);

    // Ensure mapping-cache is written so any fallback reload would register a read.
    let _ = mapping::load(&f.repo, &f.idx).unwrap();
    assert!(f.repo.dir().join("git").join("mapping-cache").exists());

    // Simulate clean status: import_before_snapshot sees no new Git commits
    // (populating sync_point on ctx without loading mapping-cache), then
    // finish_with_context runs with no cached mapping in BridgeContext.
    let mut ctx = BridgeContext::default();
    ctx.set_wc_state(WcState::load(&f.repo).unwrap());
    ctx.set_bridge_marked(std::collections::BTreeSet::new());
    let noop = import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert!(noop.is_empty());
    assert!(ctx.mapping(&f.idx).is_none());
    assert!(ctx.sync_point(&f.idx).is_some());
    mapping::reset_cache_read_counts();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut ctx)).unwrap();
    assert_eq!(
        mapping::full_cache_read_count(),
        0,
        "pure GIT_IMPORT view must skip full mapping-cache reload"
    );
    assert_eq!(
        mapping::header_cache_read_count(),
        0,
        "pure GIT_IMPORT view must skip header mapping-cache reload"
    );

    // Also verify INIT -> GIT_IMPORT -> SNAPSHOT -> GIT_IMPORT skips mapping-cache reload.
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view = View::decode(&f.repo.store().get(&cur_view_id).unwrap()).unwrap();
    let cur_wc = Change::decode(&f.repo.store().get(&cur_view.working_copy).unwrap()).unwrap();
    let snap_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: cur_wc.parents.clone(),
        predecessors: vec![cur_view.working_copy.clone()],
        tree: cur_wc.tree.clone(),
        description: Vec::new(),
        time: 10,
    };
    let snap_wc_id = f.repo.store().put(&snap_wc.encode().unwrap()).unwrap();
    let snap_view = View::new(snap_wc_id.clone(), cur_view.branches().to_vec()).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &snap_view,
        &[snap_wc_id],
        None,
    )
    .unwrap();

    fs::write(f.repo.root().join("b.txt"), b"second\n").unwrap();
    assert!(real_git(f.repo.root(), &["add", "b.txt"]).status.success());
    assert!(real_git(f.repo.root(), &["commit", "-q", "-m", "second"])
        .status
        .success());
    let mut import_ctx2 = BridgeContext::default();
    import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut import_ctx2,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::GIT_IMPORT);
    let _ = mapping::load(&f.repo, &f.idx).unwrap();

    let mut ctx2 = BridgeContext::default();
    ctx2.set_wc_state(WcState::load(&f.repo).unwrap());
    ctx2.set_bridge_marked(std::collections::BTreeSet::new());
    let noop2 = import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut ctx2,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert!(noop2.is_empty());
    assert!(ctx2.mapping(&f.idx).is_none());
    assert!(ctx2.sync_point(&f.idx).is_some());
    mapping::reset_cache_read_counts();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut ctx2)).unwrap();
    assert_eq!(
        mapping::full_cache_read_count(),
        0,
        "GIT_IMPORT preceded only by SNAPSHOT/GIT_IMPORT/INIT must skip mapping-cache reload"
    );
    assert_eq!(mapping::header_cache_read_count(), 0);
}

#[test]
fn finish_with_context_exports_when_unexported_save_precedes_git_import() {
    use pqvcs_cli_bridge_api::{finish_with_context, import_before_snapshot, GitUnavailablePolicy};
    use pqvcs_cli_core::wc::state::WcState;
    use pqvcs_cli_git::register_bridge_provider;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    register_bridge_provider();
    let (mut f, _env, _home) = init_colocated();

    // Initial Git commit + import.
    fs::write(f.repo.root().join("a.txt"), b"hello\n").unwrap();
    assert!(real_git(f.repo.root(), &["add", "a.txt"]).status.success());
    assert!(real_git(f.repo.root(), &["commit", "-q", "-m", "initial"])
        .status
        .success());
    let mut import_ctx = BridgeContext::default();
    import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut import_ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();

    // Record an unexported Ordinality SAVE + branch pointing at it (no GIT_EXPORT).
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view = View::decode(&f.repo.store().get(&cur_view_id).unwrap()).unwrap();
    let cur_wc = Change::decode(&f.repo.store().get(&cur_view.working_copy).unwrap()).unwrap();
    let saved_rev = Change {
        id: ChangeId::random().unwrap(),
        parents: cur_wc.parents.clone(),
        predecessors: Vec::new(),
        tree: cur_wc.tree.clone(),
        description: b"unexported save".to_vec(),
        time: 20,
    };
    let saved_rev_id = f.repo.store().put(&saved_rev.encode().unwrap()).unwrap();
    let next_wc = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![saved_rev_id.clone()],
        predecessors: Vec::new(),
        tree: cur_wc.tree.clone(),
        description: Vec::new(),
        time: 21,
    };
    let next_wc_id = f.repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let mut branches = cur_view.branches().to_vec();
    branches.push((b"unexported-topic".to_vec(), saved_rev_id.clone()));
    let saved_view = View::new(next_wc_id.clone(), branches).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &saved_view,
        &[saved_rev_id.clone(), next_wc_id],
        None,
    )
    .unwrap();

    // Now make a Git commit on main and run GIT_IMPORT so the latest op is GIT_IMPORT
    // while `unexported-topic` still points to the unexported SAVE revision.
    fs::write(f.repo.root().join("b.txt"), b"from git\n").unwrap();
    assert!(real_git(f.repo.root(), &["add", "b.txt"]).status.success());
    assert!(
        real_git(f.repo.root(), &["commit", "-q", "-m", "git commit"])
            .status
            .success()
    );
    let mut import_ctx2 = BridgeContext::default();
    import_before_snapshot(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut import_ctx2,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::GIT_IMPORT);

    // finish_with_context must NOT skip export: it must fall back to mapping verification
    // and export the unmapped `unexported-topic` revision.
    let mut finish_ctx = BridgeContext::default();
    finish_ctx.set_wc_state(WcState::load(&f.repo).unwrap());
    finish_ctx.set_bridge_marked(std::collections::BTreeSet::new());
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut finish_ctx)).unwrap();

    assert_eq!(
        f.idx.ops().last().unwrap().op_type,
        op_type::GIT_EXPORT,
        "unexported SAVE preceding GIT_IMPORT must trigger fallback export"
    );
    let rev_parse = real_git(
        f.repo.root(),
        &["rev-parse", "--verify", "refs/heads/unexported-topic"],
    );
    assert!(
        rev_parse.status.success(),
        "unexported-topic branch must be exported to Git"
    );
}

#[test]
fn linked_worktree_fallback_excludes_preserved_when_git_unavailable_or_ownership_refused() {
    use std::path::PathBuf;

    use pqvcs_cli_core::repo::Repo;
    use pqvcs_cli_git::git::binary::test_support::TestDir;

    let (f, mut env, _home) = init_colocated();

    fs::write(f.repo.root().join("base.txt"), b"base\n").unwrap();
    assert!(real_git(f.repo.root(), &["add", "base.txt"])
        .status
        .success());
    assert!(real_git(f.repo.root(), &["commit", "-q", "-m", "initial"])
        .status
        .success());

    let wt_dir = TestDir::new("bridge-ctx-wt-fallback");
    let wt_root = wt_dir.path().join("linked-wt");
    assert!(real_git(
        f.repo.root(),
        &[
            "worktree",
            "add",
            "-b",
            "wt-fallback",
            wt_root.to_str().unwrap(),
            "HEAD",
        ],
    )
    .status
    .success());

    let wt_repo = Repo::init(
        &wt_root,
        pqvcs_kernel::hash::HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::keys::Profile::Default,
    )
    .unwrap();
    colocate::colocate(&wt_repo).unwrap();

    let resolved = colocate::resolve_git_dirs(&wt_root).unwrap();
    assert!(resolved.is_linked_worktree);

    let custom_excludes = wt_dir.path().join("custom-excludes.txt");
    fs::write(&custom_excludes, b"*.secret\n").unwrap();
    assert!(real_git(
        &wt_root,
        &[
            "config",
            "core.excludesFile",
            &custom_excludes.to_string_lossy().replace('\\', "/"),
        ],
    )
    .status
    .success());

    // Remove config-cache so `Unavailable` has no cached config to reuse.
    let cache_path = wt_repo.workspace_dir().join("git").join("config-cache");
    if cache_path.exists() {
        fs::remove_file(&cache_path).unwrap();
    }

    // 1. Unavailable without cache -> git_wc_rules leaves excludes = None,
    //    routing scans through pqvcs_cli_core::wc::ignore::git_excludes.
    env.set("ORD_GIT", wt_dir.path().join("missing-git-binary"));
    let unavail_rules = git_wc_rules(&wt_repo, None).unwrap();
    assert!(
        unavail_rules.excludes.is_none(),
        "uncached Unavailable path should fall back to ignore::git_excludes"
    );
    let fallback_excludes = pqvcs_cli_core::wc::ignore::git_excludes(wt_repo.root(), wt_repo.dir())
        .expect("linked worktree fallback excludes must resolve");
    assert_eq!(
        fallback_excludes,
        vec![
            (
                ExcludeSource::ExcludesFile,
                PathBuf::from(custom_excludes.to_string_lossy().replace('\\', "/")),
            ),
            (ExcludeSource::InfoExclude, resolved.info_exclude_path()),
        ]
    );

    // 2. GitOwnershipRefused -> git_wc_rules leaves excludes = None,
    //    routing scans through pqvcs_cli_core::wc::ignore::git_excludes.
    #[cfg(windows)]
    let fake_git = {
        let path = wt_dir.path().join("fake-git-ownership.cmd");
        fs::write(
            &path,
            "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  >&2 echo fatal: detected dubious ownership\r\n  exit /b 128\r\n)\r\nshift\r\ngoto scan\r\n",
        )
        .unwrap();
        path
    };
    #[cfg(not(windows))]
    let fake_git = {
        use std::os::unix::fs::PermissionsExt;
        let path = wt_dir.path().join("fake-git-ownership.sh");
        fs::write(
            &path,
            "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: detected dubious ownership' >&2\n        exit 128\n    fi\ndone\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    env.set("ORD_GIT", &fake_git);
    let refused_rules = git_wc_rules(&wt_repo, None).unwrap();
    assert!(
        refused_rules.excludes.is_none(),
        "GitOwnershipRefused path should fall back to ignore::git_excludes"
    );
    let refused_fallback = pqvcs_cli_core::wc::ignore::git_excludes(wt_repo.root(), wt_repo.dir())
        .expect("linked worktree ownership-refused fallback excludes must resolve");
    assert_eq!(refused_fallback, fallback_excludes);
}
