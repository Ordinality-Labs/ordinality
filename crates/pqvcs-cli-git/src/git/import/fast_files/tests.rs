#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use pqvcs_cli_core::ops::test_support::{fixture, init};

use super::{
    config, copy_state, fast_files_state_with_mapping, resolve_fast_state,
    state_is_ignorecase_invariant, FastFilesRead, GitState, HeadState, ObjectFormat, RefStorage,
};
use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use crate::git::colocate;
use crate::git::config::FoundGitConfig;

fn run_git(root: &std::path::Path, args: &[&str]) {
    let out = real_git(root, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

#[test]
fn resolve_fast_state_rejects_mismatched_ignorecase_and_reuses_matching() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);

    let root = f.repo.root().to_path_buf();
    run_git(&root, &["init", "-q", "-b", "main"]);
    run_git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    colocate::colocate(&f.repo).unwrap();

    let FoundGitConfig::Ready(git, cfg) = config::find_and_read(&f.repo).unwrap() else {
        panic!("expected ready GitConfig");
    };
    let bogus_state = GitState {
        head: HeadState::Unborn(b"refs/heads/bogus".to_vec()),
        head_commit: None,
        refs: BTreeMap::new(),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };

    // Mismatched ignorecase must reject fast_state and fall back to authoritative read.
    let resolved = resolve_fast_state(
        &git,
        &cfg,
        None,
        None,
        Some((
            git.git_dir().to_path_buf(),
            git.common_dir().to_path_buf(),
            cfg.object_format,
            Some(!cfg.ignorecase),
            copy_state(&bogus_state),
        )),
        None,
    )
    .unwrap();
    assert_eq!(
        resolved.head,
        HeadState::Attached(b"refs/heads/main".to_vec())
    );
    assert!(resolved.refs.contains_key(b"refs/heads/main".as_slice()));

    // Matching ignorecase reuses fast_state directly.
    let reused = resolve_fast_state(
        &git,
        &cfg,
        None,
        None,
        Some((
            git.git_dir().to_path_buf(),
            git.common_dir().to_path_buf(),
            cfg.object_format,
            Some(cfg.ignorecase),
            copy_state(&bogus_state),
        )),
        None,
    )
    .unwrap();
    assert_eq!(reused.head, HeadState::Unborn(b"refs/heads/bogus".to_vec()));
    assert!(reused.refs.is_empty());

    // Proven ignorecase-invariant fast_state (None) is also reused directly.
    let reused_invariant = resolve_fast_state(
        &git,
        &cfg,
        None,
        None,
        Some((
            git.git_dir().to_path_buf(),
            git.common_dir().to_path_buf(),
            cfg.object_format,
            None,
            bogus_state,
        )),
        None,
    )
    .unwrap();
    assert_eq!(
        reused_invariant.head,
        HeadState::Unborn(b"refs/heads/bogus".to_vec())
    );
    assert!(reused_invariant.refs.is_empty());
}

#[test]
fn state_is_ignorecase_invariant_detects_collisions_and_folded_head() {
    let oid = pqvcs_kernel::git::GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap();

    let empty = GitState {
        head: HeadState::Unborn(b"refs/heads/main".to_vec()),
        head_commit: None,
        refs: BTreeMap::new(),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    assert!(state_is_ignorecase_invariant(&empty));

    let distinct = GitState {
        head: HeadState::Attached(b"refs/heads/main".to_vec()),
        head_commit: None,
        refs: BTreeMap::from([
            (b"refs/heads/main".to_vec(), oid.clone()),
            (b"refs/heads/other".to_vec(), oid.clone()),
        ]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    assert!(state_is_ignorecase_invariant(&distinct));

    let colliding_refs = GitState {
        head: HeadState::Attached(b"refs/heads/main".to_vec()),
        head_commit: None,
        refs: BTreeMap::from([
            (b"refs/heads/main".to_vec(), oid.clone()),
            (b"refs/heads/Main".to_vec(), oid.clone()),
        ]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    assert!(!state_is_ignorecase_invariant(&colliding_refs));

    let folded_unborn_head = GitState {
        head: HeadState::Unborn(b"refs/heads/Main".to_vec()),
        head_commit: None,
        refs: BTreeMap::from([(b"refs/heads/main".to_vec(), oid)]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    assert!(!state_is_ignorecase_invariant(&folded_unborn_head));
}

#[test]
fn fast_files_state_skips_when_cached_config_uses_reftable() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &f._dir.0);
    env.remove("ORD_GIT");
    init(&mut f);

    let root = f.repo.root().to_path_buf();
    run_git(&root, &["init", "-q", "-b", "main"]);
    run_git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    colocate::colocate(&f.repo).unwrap();

    let FoundGitConfig::Ready(_git, mut cfg) = config::find_and_read(&f.repo).unwrap() else {
        panic!("expected ready GitConfig");
    };
    cfg.ref_storage = RefStorage::Reftable;
    let dirs = colocate::resolve_git_dirs(&root).unwrap();

    assert!(matches!(
        fast_files_state_with_mapping(&f.repo, &dirs, cfg.object_format, Some(&cfg), None, None,),
        FastFilesRead::Skipped
    ));
}

#[test]
fn try_fast_import_returns_synced_with_annotated_tags_on_ref_state_cache_miss() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    let home = f.repo.dir().join("test-home");
    std::fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);

    let root = f.repo.root().to_path_buf();
    run_git(&root, &["init", "--template=", "-q", "-b", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    run_git(
        &root,
        &[
            "-c",
            "maintenance.auto=false",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    );
    run_git(&root, &["tag", "-a", "v1", "-m", "annotated v1"]);
    run_git(&root, &["tag", "-a", "v2", "-m", "annotated v2"]);
    colocate::colocate(&f.repo).unwrap();

    crate::git::import::import(&f.repo, &mut f.idx, &f.device).unwrap();

    // Remove ref-state-cache to force try_fast_import through fast_files_state_with_mapping.
    let ref_cache = f.repo.dir().join("git").join("ref-state-cache");
    let _ = std::fs::remove_file(&ref_cache);

    let dirs = colocate::resolve_git_dirs(&root).unwrap();
    let map = crate::git::mapping::load(&f.repo, &f.idx).unwrap();
    let effective_sync = map.sync_point();

    // Point ORD_GIT at a nonexistent binary so any fallback to `git` would fail.
    env.set("ORD_GIT", "/nonexistent/git-binary-for-test");

    let attempt = super::try_fast_import(
        &f.repo,
        &f.idx,
        dirs,
        ObjectFormat::Sha1,
        false,
        None,
        Some(&map),
        effective_sync,
    );
    match attempt {
        super::FastImportAttempt::Synced(state) => {
            assert_eq!(state.raw_tag_oids.len(), 2);
            assert!(state.raw_tag_oids.contains_key(b"refs/tags/v1".as_slice()));
            assert!(state.raw_tag_oids.contains_key(b"refs/tags/v2".as_slice()));
        }
        super::FastImportAttempt::Continue { .. } => {
            panic!(
                "try_fast_import must return Synced when annotated tags match view.tag_objects()"
            )
        }
    }
    assert!(
        ref_cache.exists(),
        "try_fast_import should refresh ref-state-cache after Synced"
    );
}
