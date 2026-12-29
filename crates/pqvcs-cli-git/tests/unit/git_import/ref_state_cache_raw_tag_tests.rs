use std::fs;
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::import::fast_files::observe_git_state;
use pqvcs_cli_git::git::import::ref_state_cache::{
    ref_state_cache_hit_count, ref_state_cache_miss_count, reset_ref_state_cache_counts,
};
use pqvcs_cli_git::git::import::{has_pending_import, import, import_with_context_and_policy};
use pqvcs_cli_git::git::{refs, GitUnavailablePolicy};
use pqvcs_cli_git::{BridgeContext, BridgeContextGitExt};

use super::{git, init_git, root};

fn settle_ref_state_cache(f: &mut pqvcs_cli_core::ops::test_support::Fixture) {
    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    import(&f.repo, &mut f.idx, &f.device).unwrap();
}

#[test]
fn warm_cache_hit_preserves_raw_tag_oids_for_annotated_tag_update_and_delete() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "one\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "first"]);
    let first_sha = String::from_utf8(git(&repo_root, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    git(&repo_root, &["tag", "-a", "v1.0", "-m", "annotated v1"]);
    git(&repo_root, &["tag", "-a", "v2.0", "-m", "annotated v2"]);
    let v1_raw_hex = String::from_utf8(git(&repo_root, &["rev-parse", "refs/tags/v1.0"]))
        .unwrap()
        .trim()
        .to_owned();
    let v2_raw_hex = String::from_utf8(git(&repo_root, &["rev-parse", "refs/tags/v2.0"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(v1_raw_hex, first_sha);
    assert_ne!(v2_raw_hex, first_sha);

    fs::write(repo_root.join("file.txt"), "two\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "second"]);
    let second_sha = String::from_utf8(git(&repo_root, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let v1_raw_id =
        refs::parse_git_id(pqvcs_kernel::git::ObjectFormat::Sha1, v1_raw_hex.as_bytes()).unwrap();
    let v2_raw_id =
        refs::parse_git_id(pqvcs_kernel::git::ObjectFormat::Sha1, v2_raw_hex.as_bytes()).unwrap();

    // 1. Read-only observe_git_state cache hit must preserve raw_tag_oids.
    let git_dirs = colocate::resolve_git_dirs(f.repo.root()).unwrap();
    let (git_bin, cfg) = match pqvcs_cli_git::git::config::find_and_read(&f.repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(g, c) => (g, *c),
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(u) => {
            panic!("git unavailable: {u:?}")
        }
    };
    reset_ref_state_cache_counts();
    refs::reset_read_state_count();
    let mut obs_ctx = BridgeContext::default();
    let observed =
        observe_git_state(&f.repo, &f.idx, &git_bin, &cfg, &mut obs_ctx, &git_dirs).unwrap();
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(refs::read_state_count(), 0);
    assert_eq!(
        observed.raw_tag_oids.get(b"refs/tags/v1.0".as_slice()),
        Some(&v1_raw_id)
    );
    assert_eq!(
        observed.raw_tag_oids.get(b"refs/tags/v2.0".as_slice()),
        Some(&v2_raw_id)
    );

    // 2. Warm import cache hit followed by same-command annotated tag update
    //    must succeed on the first attempt with zero reimport retries.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    refs::reset_read_state_count();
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
    assert_eq!(refs::read_state_count(), 0);
    assert_eq!(
        ctx.git_state()
            .unwrap()
            .raw_tag_oids
            .get(b"refs/tags/v1.0".as_slice()),
        Some(&v1_raw_id)
    );

    let old_view = super::current_view(&f);
    let main_rev = old_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, rev)| rev.clone())
        .unwrap();
    let updated_tags: Vec<_> = old_view
        .tags()
        .iter()
        .map(|(name, rev)| {
            if name == b"v1.0" {
                (name.clone(), main_rev.clone())
            } else {
                (name.clone(), rev.clone())
            }
        })
        .collect();
    let updated_tag_objects: Vec<_> = old_view
        .tag_objects()
        .iter()
        .filter(|(name, _)| name != b"v1.0")
        .cloned()
        .collect();
    let new_view = pqvcs_kernel::history::View::new_with_tag_objects(
        old_view.working_copy.clone(),
        old_view.branches().to_vec(),
        updated_tags,
        old_view.workspaces().to_vec(),
        updated_tag_objects,
    )
    .unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::TAG,
        &new_view,
        &[],
        None,
    )
    .unwrap();

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    refs::reset_read_state_count();
    let export_summary = pqvcs_cli_git::git::sync::export_with_context(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mapping,
        Some(&mut ctx),
    )
    .unwrap();
    assert!(!export_summary.unavailable);
    assert_eq!(
        refs::read_state_count(),
        0,
        "annotated tag update from warm cache hit must not trigger RefError::Moved retry"
    );
    let updated_v1 = String::from_utf8(git(&repo_root, &["rev-parse", "refs/tags/v1.0"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(updated_v1, second_sha);

    // 3. Subsequent warm cache hit followed by same-command annotated tag
    //    deletion must also succeed with zero retries.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    refs::reset_read_state_count();
    let mut del_ctx = BridgeContext::default();
    let _ = import_with_context_and_policy(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mut del_ctx,
        GitUnavailablePolicy::Fail,
    )
    .unwrap();
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(refs::read_state_count(), 0);
    let del_state = del_ctx.git_state().unwrap();
    assert!(!del_state
        .raw_tag_oids
        .contains_key(b"refs/tags/v1.0".as_slice()));
    assert_eq!(
        del_state.raw_tag_oids.get(b"refs/tags/v2.0".as_slice()),
        Some(&v2_raw_id)
    );

    let old_view = super::current_view(&f);
    let remaining_tags: Vec<_> = old_view
        .tags()
        .iter()
        .filter(|(name, _)| name != b"v2.0")
        .cloned()
        .collect();
    let del_view = pqvcs_kernel::history::View::new_with_workspaces(
        old_view.working_copy.clone(),
        old_view.branches().to_vec(),
        remaining_tags,
        old_view.workspaces().to_vec(),
    )
    .unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::TAG,
        &del_view,
        &[],
        None,
    )
    .unwrap();

    let mapping = pqvcs_cli_git::git::mapping::load(&f.repo, &f.idx).unwrap();
    refs::reset_read_state_count();
    let del_summary = pqvcs_cli_git::git::sync::export_with_context(
        &f.repo,
        &mut f.idx,
        &f.device,
        &mapping,
        Some(&mut del_ctx),
    )
    .unwrap();
    assert!(!del_summary.unavailable);
    assert_eq!(
        refs::read_state_count(),
        0,
        "annotated tag delete from warm cache hit must not trigger RefError::Moved retry"
    );
    assert!(
        !repo_root.join(".git/refs/tags/v2.0").exists(),
        "deleted annotated tag must be removed from Git"
    );
}

#[test]
fn fallback_noop_scan_rewrites_stale_cache_after_pack_refs_and_upgrades_v1_magic() {
    let mut f = fixture();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &root(&f));
    init_git(&f);
    let repo_root = root(&f);

    fs::write(repo_root.join("file.txt"), "initial\n").unwrap();
    git(&repo_root, &["add", "file.txt"]);
    git(&repo_root, &["commit", "-qm", "initial"]);
    git(&repo_root, &["branch", "topic"]);
    git(&repo_root, &["tag", "-a", "v1.0", "-m", "annotated commit"]);

    // An annotated tag targeting a blob forces `fast_files_state_with_mapping`
    // to return `Fallback`, exercising `stage_import_impl`'s fallback no-op
    // scan (`refresh_if_needed`).
    let blob_sha = String::from_utf8(git(&repo_root, &["rev-parse", "HEAD:file.txt"]))
        .unwrap()
        .trim()
        .to_owned();
    git(
        &repo_root,
        &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_sha],
    );

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();
    settle_ref_state_cache(&mut f);

    let cache_path = f.repo.dir().join("git").join("ref-state-cache");
    assert_eq!(&fs::read(&cache_path).unwrap()[..8], b"ORDREF\x00\x02");

    // 1. Packing refs mutates `packed-refs` and loose ref dirs without changing
    //    the logical sync point. The fallback no-op scan must detect the stale
    //    on-disk stat fingerprints and rewrite the cache so the next command
    //    hits the O(D) stat fast path.
    git(&repo_root, &["pack-refs", "--all"]);
    let stale_bytes = fs::read(&cache_path).unwrap();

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
    assert_ne!(
        fs::read(&cache_path).unwrap(),
        stale_bytes,
        "fallback no-op scan must rewrite stale stat fingerprints after pack-refs"
    );

    // Immediately subsequent command must hit the rewritten settled cache.
    reset_ref_state_cache_counts();
    refs::reset_files_state_scan_count();
    refs::reset_read_state_count();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(refs::files_state_scan_count(), 0);
    assert_eq!(refs::read_state_count(), 0);

    // 2. An older v1 cache file (`ORDREF\x00\x01`) misses cleanly and is
    //    rewritten to `ORDREF\x00\x02` on write-side import.
    let mut v1_bytes = fs::read(&cache_path).unwrap();
    let digest_len = f.repo.config().hash.len();
    let payload_len = v1_bytes.len() - digest_len;
    v1_bytes[7] = 1;
    let v1_digest = f.repo.config().hash.digest(&v1_bytes[..payload_len]);
    v1_bytes[payload_len..].copy_from_slice(&v1_digest);
    fs::write(&cache_path, &v1_bytes).unwrap();

    reset_ref_state_cache_counts();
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
    assert_eq!(&fs::read(&cache_path).unwrap()[..8], b"ORDREF\x00\x02");
}
