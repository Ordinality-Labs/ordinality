use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::config::{
    find_and_read, parse_cache, read, read_cache, read_cache_valid, render_cache, AutoCrlf, Cache,
    Eol, FileKey, FoundGitConfig, GitConfig, RefStorage,
};
use pqvcs_cli_git::git::refs::MAX_REF_FILE_BYTES;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::HashAlgorithm;

use super::{cached_probe_git, effective_from, init_repos};

pub(super) fn sample_cache() -> Cache {
    Cache {
        version: (2, 40, 0),
        binary: FileKey {
            path: PathBuf::from("git"),
            size: 1,
            mtime_ns: 2,
        },
        git_dir: PathBuf::from("/tmp/example/.git"),
        head_state: None,
        files: Vec::new(),
        candidates: Vec::new(),
        home: None,
        xdg_config_home: None,
        git_config_nosystem: None,
        userprofile: None,
        ord_git: None,
        path: None,
        pathext: None,
        msystem: None,
        config: GitConfig {
            autocrlf: AutoCrlf::False,
            eol: Eol::Native,
            symlinks: true,
            ignorecase: false,
            normalization: pqvcs_cli_core::wc::portable::Normalization::None,
            name: None,
            email: None,
            editor: None,
            commit_template: None,
            excludes_file: None,
            attributes_file: None,
            attributes_file_exists: false,
            info_attributes_exists: false,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            sparse_checkout_cone: None,
            worktree: None,
            bare: false,
            filters: BTreeMap::new(),
            filter_required: BTreeSet::new(),
            non_deterministic_filters: BTreeSet::new(),
            lfs_storage: None,
            hooks_path: None,
            partial_clone_remote: None,
            partial_clone_filter: None,
            branch_remotes: BTreeMap::new(),
            branch_merges: BTreeMap::new(),
            local_tracking_branches: std::collections::BTreeSet::new(),
            remote_fetches: BTreeMap::new(),
            remote_urls: BTreeMap::new(),
            remote_push_urls: BTreeMap::new(),
            has_url_rewrites: false,
        },
    }
}

fn write_onbranch_repo_config(root: &Path, work_cfg: &Path) {
    fs::write(
        work_cfg,
        b"[user]\n\temail = work@example.test\n[core]\n\teol = crlf\n\thooksPath = .work-hooks\n",
    )
    .unwrap();
    let set_email = real_git(
        root,
        &["config", "--local", "user.email", "default@example.test"],
    );
    assert!(set_email.status.success(), "{set_email:?}");
    let set_eol = real_git(root, &["config", "--local", "core.eol", "lf"]);
    assert!(set_eol.status.success(), "{set_eol:?}");
    let set_include = real_git(
        root,
        &[
            "config",
            "--local",
            "includeIf.onbranch:work/**.path",
            work_cfg.to_str().unwrap(),
        ],
    );
    assert!(set_include.status.success(), "{set_include:?}");
}

#[test]
fn cache_codec_round_trips_head_state_and_rejects_format_10_or_missing_head_state() {
    let mut cache = sample_cache();
    cache.head_state = Some(b"ref: refs/heads/work/caf\xc3\xa9\n".to_vec());
    let rendered = render_cache(&cache);
    assert!(rendered.starts_with("format = 14\n"));
    let parsed = parse_cache(rendered.as_bytes()).expect("format 14 with head_state should parse");
    assert_eq!(parsed.head_state, cache.head_state);

    for legacy in ["10", "11", "12", "13"] {
        let legacy_text = rendered.replacen("format = 14\n", &format!("format = {legacy}\n"), 1);
        assert!(
            parse_cache(legacy_text.as_bytes()).is_none(),
            "legacy format {legacy} cache must be rejected"
        );
    }

    let missing_head = rendered
        .lines()
        .filter(|line| !line.starts_with("head_state = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert_ne!(missing_head, rendered);
    assert!(
        parse_cache(missing_head.as_bytes()).is_none(),
        "format 14 cache missing head_state must be rejected"
    );
}

#[test]
fn onbranch_include_invalidates_config_cache_when_entering_and_leaving_branch_match() {
    let dir = TestDir::new("config-cache-onbranch-enter-leave");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let work_cfg = dir.path().join("work.gitconfig");
    write_onbranch_repo_config(&root, &work_cfg);

    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);

    // Start on default branch (not matching work/**).
    let switch_main = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert!(switch_main.status.success(), "{switch_main:?}");

    let FoundGitConfig::Ready(git, initial_cfg) = find_and_read(&repo).unwrap() else {
        panic!("expected Ready git config");
    };
    assert_eq!(
        initial_cfg.email.as_deref(),
        Some(b"default@example.test".as_slice())
    );
    assert_eq!(initial_cfg.eol, Eol::Lf);
    assert_eq!(initial_cfg.hooks_path, None);

    let cache_path = repo.dir().join("git").join("config-cache");
    let cached = read_cache(&cache_path).expect("config-cache written");
    assert_eq!(
        cached.head_state.as_deref(),
        Some(b"ref: refs/heads/main\n".as_slice())
    );

    // Staying on the same branch hits the warm cache without spawning Git.
    fs::write(&marker, b"disabled").unwrap();
    let (_, warm_cfg) = read_cache_valid(&repo)
        .unwrap()
        .expect("warm cache must hit while HEAD is unchanged");
    assert_eq!(
        warm_cfg.email.as_deref(),
        Some(b"default@example.test".as_slice())
    );

    // Enter matching branch work/feature: warm cache must miss and refresh.
    let switch_work = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/work/feature"]);
    assert!(switch_work.status.success(), "{switch_work:?}");
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "entering an onbranch match must invalidate warm config-cache"
    );

    fs::remove_file(&marker).unwrap();
    let work_result = read(&git, &repo).unwrap();
    assert_eq!(
        work_result.email.as_deref(),
        Some(b"work@example.test".as_slice())
    );
    assert_eq!(work_result.eol, Eol::Crlf);
    assert_eq!(work_result.hooks_path, Some(PathBuf::from(".work-hooks")));

    // Leave matching branch back to main: warm cache must miss and restore defaults.
    let switch_back = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert!(switch_back.status.success(), "{switch_back:?}");
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "leaving an onbranch match must invalidate warm config-cache"
    );
    let back_result = read(&git, &repo).unwrap();
    assert_eq!(
        back_result.email.as_deref(),
        Some(b"default@example.test".as_slice())
    );
    assert_eq!(back_result.eol, Eol::Lf);
    assert_eq!(back_result.hooks_path, None);
}

#[test]
fn onbranch_equal_length_branch_switch_within_same_timestamp_tick_invalidates_cache() {
    let dir = TestDir::new("config-cache-onbranch-equal-len");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let alpha_cfg = dir.path().join("alpha.gitconfig");
    let beta_cfg = dir.path().join("beta.gitconfig");
    fs::write(&alpha_cfg, b"[user]\n\temail = alpha@example.test\n").unwrap();
    fs::write(&beta_cfg, b"[user]\n\temail = beta@example.test\n").unwrap();
    for (pattern, path) in [
        ("includeIf.onbranch:work/aa.path", &alpha_cfg),
        ("includeIf.onbranch:work/bb.path", &beta_cfg),
    ] {
        let out = real_git(
            &root,
            &["config", "--local", pattern, path.to_str().unwrap()],
        );
        assert!(out.status.success(), "{out:?}");
    }

    let head_path = root.join(".git").join("HEAD");
    let head_aa = b"ref: refs/heads/work/aa\n";
    let head_bb = b"ref: refs/heads/work/bb\n";
    assert_eq!(head_aa.len(), head_bb.len());

    fs::write(&head_path, head_aa).unwrap();
    let orig_mtime = fs::metadata(&head_path).unwrap().modified().unwrap();

    let git = Git::find(&root).unwrap();
    let cfg_aa = read(&git, &repo).unwrap();
    assert_eq!(
        cfg_aa.email.as_deref(),
        Some(b"alpha@example.test".as_slice())
    );
    assert!(read_cache_valid(&repo).unwrap().is_some());

    // Overwrite HEAD with an equal-length branch name and explicitly preserve the
    // exact same modification timestamp to simulate a same-tick write.
    let head_file = File::create(&head_path).unwrap();
    use std::io::Write;
    let mut head_file = head_file;
    head_file.write_all(head_bb).unwrap();
    head_file.set_modified(orig_mtime).unwrap();
    drop(head_file);

    assert_eq!(
        fs::metadata(&head_path).unwrap().len(),
        u64::try_from(head_aa.len()).unwrap()
    );
    assert_eq!(
        fs::metadata(&head_path).unwrap().modified().unwrap(),
        orig_mtime
    );

    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "equal-length branch switch with identical mtime must invalidate config-cache"
    );
    let cfg_bb = read(&git, &repo).unwrap();
    assert_eq!(
        cfg_bb.email.as_deref(),
        Some(b"beta@example.test".as_slice())
    );
}

#[test]
fn onbranch_missing_or_oversized_head_fails_closed() {
    let dir = TestDir::new("config-cache-onbranch-fail-closed");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let work_cfg = dir.path().join("work.gitconfig");
    write_onbranch_repo_config(&root, &work_cfg);

    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();
    assert!(read_cache_valid(&repo).unwrap().is_some());

    let head_path = root.join(".git").join("HEAD");
    let orig_head = fs::read(&head_path).unwrap();

    // Oversized HEAD fails closed on warm-cache validation.
    File::create(&head_path)
        .unwrap()
        .set_len(MAX_REF_FILE_BYTES + 1)
        .unwrap();
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "oversized HEAD must fail closed"
    );

    // Missing HEAD fails closed on warm-cache validation.
    fs::remove_file(&head_path).unwrap();
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "missing HEAD must fail closed"
    );

    // Restoring original HEAD hits the warm cache again.
    fs::write(&head_path, orig_head).unwrap();
    assert!(read_cache_valid(&repo).unwrap().is_some());
}

#[test]
fn warm_cache_is_retained_across_branch_switches_without_onbranch_includes() {
    let dir = TestDir::new("config-cache-no-onbranch-retention");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let marker = dir.path().join("git-disabled");
    let wrapped = cached_probe_git(&bin_dir, &real, &marker);
    env.set("ORD_GIT", &wrapped);

    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cached = read_cache(&cache_path).expect("config-cache written");
    assert_eq!(
        cached.head_state, None,
        "repositories without onbranch includes must store head_state = None"
    );

    // Disable Git wrapper, switch HEAD to another branch, and verify warm cache still hits.
    fs::write(&marker, b"disabled").unwrap();
    let switch = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/other-branch"]);
    assert!(switch.status.success(), "{switch:?}");

    assert!(
        read_cache_valid(&repo).unwrap().is_some(),
        "warm config-cache must remain valid across branch switches when no onbranch include exists"
    );
    let FoundGitConfig::Ready(_, _) = find_and_read(&repo).unwrap() else {
        panic!("expected warm cache hit without spawning Git");
    };
}

#[test]
fn onbranch_include_invalidates_config_cache_for_reftable_storage() {
    let dir = TestDir::new("config-cache-onbranch-reftable");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    fs::create_dir_all(&root).unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg("--ref-format=reftable")
        .arg(&root)
        .output()
        .unwrap();
    if !init.status.success() {
        // Older Git without reftable support; skip gracefully.
        return;
    }
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let work_cfg = dir.path().join("work.gitconfig");
    write_onbranch_repo_config(&root, &work_cfg);

    let switch_main = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert!(switch_main.status.success(), "{switch_main:?}");

    let git = Git::find(&root).unwrap();
    let initial = read(&git, &repo).unwrap();
    assert!(matches!(initial.ref_storage, RefStorage::Reftable));
    assert_eq!(
        initial.email.as_deref(),
        Some(b"default@example.test".as_slice())
    );

    let cache_path = repo.dir().join("git").join("config-cache");
    let cached = read_cache(&cache_path).expect("config-cache written");
    let expected_tables_list =
        fs::read(root.join(".git").join("reftable").join("tables.list")).unwrap();
    assert_eq!(
        cached.head_state.as_deref(),
        Some(expected_tables_list.as_slice())
    );
    assert!(read_cache_valid(&repo).unwrap().is_some());

    // Switch HEAD under reftable: tables.list updates, invalidating the cache.
    let switch_work = real_git(&root, &["symbolic-ref", "HEAD", "refs/heads/work/feature"]);
    assert!(switch_work.status.success(), "{switch_work:?}");
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "reftable branch switch must invalidate warm config-cache"
    );
    let updated = read(&git, &repo).unwrap();
    assert_eq!(
        updated.email.as_deref(),
        Some(b"work@example.test".as_slice())
    );
    assert_eq!(updated.eol, Eol::Crlf);
    assert_eq!(updated.hooks_path, Some(PathBuf::from(".work-hooks")));
}

#[test]
fn remote_urls_and_url_rewrites_parse_and_round_trip_through_cache() {
    let cfg = effective_from(&[
        (b"remote.origin.url", b"https://example.com/first.git"),
        (b"Remote.origin.URL", b"https://example.com/second.git"),
        (b"remote.origin.pushurl", b"ssh://example.com/push1.git"),
        (b"remote.origin.pushUrl", b"ssh://example.com/push2.git"),
        (b"remote.Upstream.url", b"https://example.com/upstream.git"),
        (b"remote.cleared.url", b"https://example.com/gone.git"),
        (b"remote.cleared.url", b""),
        (b"remote.cleared.pushurl", b"ssh://example.com/gone.git"),
        (b"remote.cleared.pushurl", b""),
        (
            b"remote.fetchonly.fetch",
            b"+refs/heads/*:refs/remotes/fetchonly/*",
        ),
    ])
    .unwrap();
    assert!(!cfg.has_url_rewrites);
    assert_eq!(
        cfg.remote_urls.get(b"origin".as_slice()),
        Some(&b"https://example.com/second.git".to_vec())
    );
    assert_eq!(
        cfg.remote_push_urls.get(b"origin".as_slice()),
        Some(&b"ssh://example.com/push2.git".to_vec())
    );
    assert_eq!(
        cfg.remote_urls.get(b"Upstream".as_slice()),
        Some(&b"https://example.com/upstream.git".to_vec())
    );
    assert!(!cfg.remote_urls.contains_key(b"cleared".as_slice()));
    assert!(!cfg.remote_push_urls.contains_key(b"cleared".as_slice()));
    assert!(cfg.remote_fetches.contains_key(b"fetchonly".as_slice()));

    let with_instead_of = effective_from(&[(
        b"url.https://rewritten.example.com/.insteadOf",
        b"https://alias.example.com/",
    )])
    .unwrap();
    assert!(with_instead_of.has_url_rewrites);

    let with_push_instead_of = effective_from(&[(
        b"url.ssh://git@example.com/.pushInsteadOf",
        b"https://example.com/",
    )])
    .unwrap();
    assert!(with_push_instead_of.has_url_rewrites);

    let mut cache = sample_cache();
    cache.config.remote_urls = cfg.remote_urls.clone();
    cache.config.remote_push_urls = cfg.remote_push_urls.clone();
    cache.config.has_url_rewrites = true;
    let rendered = render_cache(&cache);
    assert!(rendered.starts_with("format = 14\n"));
    let parsed = parse_cache(rendered.as_bytes()).expect("format 14 cache should round-trip");
    assert_eq!(parsed.config.remote_urls, cfg.remote_urls);
    assert_eq!(parsed.config.remote_push_urls, cfg.remote_push_urls);
    assert!(parsed.config.has_url_rewrites);

    let missing_rewrites = rendered
        .lines()
        .filter(|line| !line.starts_with("has_url_rewrites = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert_ne!(missing_rewrites, rendered);
    assert!(
        parse_cache(missing_rewrites.as_bytes()).is_none(),
        "format 14 cache missing has_url_rewrites must be rejected"
    );
}

#[test]
fn effective_config_parses_sparse_checkout_cone_tri_state() {
    assert_eq!(effective_from(&[]).unwrap().sparse_checkout_cone, None);
    assert_eq!(
        effective_from(&[(b"core.sparseCheckoutCone", b"true")])
            .unwrap()
            .sparse_checkout_cone,
        Some(true)
    );
    assert_eq!(
        effective_from(&[(b"core.sparseCheckoutCone", b"false")])
            .unwrap()
            .sparse_checkout_cone,
        Some(false)
    );
    assert_eq!(
        effective_from(&[
            (b"core.sparseCheckoutCone", b"true"),
            (b"core.sparsecheckoutcone", b"0"),
        ])
        .unwrap()
        .sparse_checkout_cone,
        Some(false)
    );
}
