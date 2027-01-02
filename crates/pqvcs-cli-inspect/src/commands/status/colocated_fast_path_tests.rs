use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use pqvcs_cli_core::wc::state::FlatEntries;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config as git_config;
use pqvcs_cli_git::git::import::import;
use pqvcs_cli_git::git::import::ref_state_cache::{
    ref_state_cache_hit_count, ref_state_cache_miss_count, reset_ref_state_cache_counts,
};
use pqvcs_cli_git::git::refs;
use pqvcs_kernel::record::op_type;

use super::{status_to_writer, Repo, StatusArgs};
use crate::commands::RunContext;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::repo::LockMode;
use crate::term::Presentation;

fn run_git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn setup_synced_colocated_repo() -> (TestDir, std::path::PathBuf, TestDir, EnvGuard) {
    pqvcs_cli_git::register_bridge_provider();

    let mut f = fixture();
    let root = f.repo.root().to_path_buf();
    let home = TestDir::new();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home.0);
    env.remove("ORD_GIT");

    run_git(&root, &["init", "-q", "-b", "main"]);
    run_git(&root, &["config", "user.name", "Test User"]);
    run_git(&root, &["config", "user.email", "test@example.com"]);
    std::fs::write(root.join("hello.txt"), b"hello\n").unwrap();
    run_git(&root, &["add", "hello.txt"]);
    run_git(&root, &["commit", "-qm", "initial"]);

    init(&mut f);
    colocate::colocate(&f.repo).unwrap();
    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    let (_, mut bridge) =
        crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    crate::commands::finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut bridge))
        .unwrap();
    drop(f.idx);
    drop(f.repo);

    // Settle wc-state and ref-state-cache past filesystem clock granularity, then
    // run one warmup status to ensure both caches are fresh.
    let settle_ms = if cfg!(windows) { 80 } else { 20 };
    thread::sleep(Duration::from_millis(settle_ms));
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut warmup = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup).unwrap();
    thread::sleep(Duration::from_millis(settle_ms));
    let mut warmup2 = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup2).unwrap();

    (f._dir, key_store_path, home, env)
}

#[test]
fn colocated_clean_status_uses_read_lock_zero_flat_entries_and_zero_cache_writes() {
    let (repo_dir, key_store_path, _home, _env) = setup_synced_colocated_repo();
    let root = &repo_dir.0;

    let lock_info = root.join(".ord").join("lock.info");
    let ref_cache_path = root.join(".ord").join("git").join("ref-state-cache");
    let cfg_cache_path = root.join(".ord").join("git").join("config-cache");
    let wc_state_path = root.join(".ord").join("wc-state");
    assert!(ref_cache_path.exists(), "ref-state-cache must be warm");
    assert!(cfg_cache_path.exists(), "config-cache must be warm");

    let ref_cache_before = std::fs::read(&ref_cache_path).unwrap();
    let cfg_cache_before = std::fs::read(&cfg_cache_path).unwrap();
    let wc_state_before = std::fs::read(&wc_state_path).unwrap();

    // Hold a shared read lock on `.ord/lock` and remove `.ord/lock.info`.
    let _ = std::fs::remove_file(&lock_info);
    let _reader = Repo::open(root, LockMode::Read).unwrap();

    let ctx = RunContext::resolve_from(root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);

    FlatEntries::reset_from_wc_records_count();
    reset_ref_state_cache_counts();
    git_config::reset_read_uncached_count();
    refs::reset_read_state_count();

    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(
        rendered.contains("main"),
        "expected main branch: {rendered}"
    );
    assert!(
        !lock_info.exists(),
        "clean colocated status must not acquire LockMode::Write or create .ord/lock.info"
    );
    assert_eq!(
        FlatEntries::from_wc_records_count(),
        0,
        "clean colocated status without .gitattributes or external attributes must make 0 FlatEntries::from_wc_records calls"
    );
    assert_eq!(ref_state_cache_hit_count(), 1);
    assert_eq!(ref_state_cache_miss_count(), 0);
    assert_eq!(git_config::read_uncached_count(), 0);
    assert_eq!(refs::read_state_count(), 0);
    assert_eq!(std::fs::read(&ref_cache_path).unwrap(), ref_cache_before);
    assert_eq!(std::fs::read(&cfg_cache_path).unwrap(), cfg_cache_before);
    assert_eq!(std::fs::read(&wc_state_path).unwrap(), wc_state_before);

    // JSON output must also stay on the read-only fast path with 0 FlatEntries clones.
    let json_ctx = ctx.with_json(true);
    FlatEntries::reset_from_wc_records_count();
    reset_ref_state_cache_counts();
    let mut json_out = Vec::new();
    status_to_writer(&StatusArgs::default(), &json_ctx, &mut json_out).unwrap();
    let rendered_json = String::from_utf8(json_out).unwrap();
    assert!(rendered_json.contains("main"), "{rendered_json}");
    assert!(!lock_info.exists());
    assert_eq!(FlatEntries::from_wc_records_count(), 0);
    assert_eq!(ref_state_cache_hit_count(), 1);
}

#[test]
fn colocated_status_escalates_on_git_drift_stale_cache_export_pending_marks_and_wc_edits() {
    let (repo_dir, key_store_path, _home, _env) = setup_synced_colocated_repo();
    let root = &repo_dir.0;
    let lock_info = root.join(".ord").join("lock.info");
    let ref_cache_path = root.join(".ord").join("git").join("ref-state-cache");
    let ctx = RunContext::resolve_from(root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);

    // 1. Missing `.ord/git/ref-state-cache` escalates to LockMode::Write and rebuilds it.
    std::fs::remove_file(&ref_cache_path).unwrap();
    let _ = std::fs::remove_file(&lock_info);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert!(
        lock_info.exists(),
        "missing ref-state-cache must escalate to LockMode::Write"
    );
    assert!(
        ref_cache_path.exists(),
        "write-mode fallback must rebuild ref-state-cache"
    );

    // 1b. Missing `.ord/git/mapping-cache` escalates to LockMode::Write and rebuilds it.
    let mapping_cache_path = root.join(".ord").join("git").join("mapping-cache");
    std::fs::remove_file(&mapping_cache_path).unwrap();
    let _ = std::fs::remove_file(&lock_info);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert!(
        lock_info.exists(),
        "missing mapping-cache must escalate to LockMode::Write"
    );
    assert!(
        mapping_cache_path.exists(),
        "write-mode fallback must rebuild mapping-cache"
    );

    // 2. External Git ref drift escalates to LockMode::Write and imports the new commit.
    std::fs::write(root.join("hello.txt"), b"from-git\n").unwrap();
    run_git(root, &["add", "hello.txt"]);
    run_git(root, &["commit", "-qm", "external git commit"]);
    let _ = std::fs::remove_file(&lock_info);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert!(
        lock_info.exists(),
        "Git ref drift must escalate to LockMode::Write"
    );
    let reader = Repo::open(root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert!(
        idx.ops()
            .iter()
            .rev()
            .take(3)
            .any(|op| op.op_type == op_type::GIT_IMPORT),
        "Git ref drift must record a GIT_IMPORT op"
    );
    drop(idx);
    drop(reader);

    // 3. Stale skip-worktree marks in `.ord/git/skip-worktree` escalate to LockMode::Write.
    let settle_ms = if cfg!(windows) { 80 } else { 20 };
    thread::sleep(Duration::from_millis(settle_ms));
    let mut warmup = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup).unwrap();

    let skip_worktree_path = root.join(".ord").join("git").join("skip-worktree");
    std::fs::write(&skip_worktree_path, b"stale-marked-path\0").unwrap();
    let _ = std::fs::remove_file(&lock_info);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    assert!(
        lock_info.exists(),
        "differing skip-worktree marks must escalate to LockMode::Write"
    );

    // 4. `.ord/git/export-pending` causes verify_colocated_read_only_sync to fail closed
    //    and select_status_lock_mode to choose LockMode::Write up front.
    let export_pending = root.join(".ord").join("git").join("export-pending");
    std::fs::write(&export_pending, b"index = pending\n").unwrap();
    {
        let mut checked_non_colocated = false;
        let mode = super::snapshot::select_status_lock_mode(
            &root.join(".ord"),
            &root.join(".ord"),
            &mut checked_non_colocated,
        );
        assert_eq!(mode, LockMode::Write);

        let reader = Repo::open(root, LockMode::Read).unwrap();
        let idx = crate::commands::open_index_read_only(&reader).unwrap();
        let mut bridge = super::BridgeContext::default();
        assert!(
            !pqvcs_cli_engine::commands::verify_colocated_read_only_sync(
                &reader,
                &idx,
                &mut bridge
            )
            .unwrap(),
            "verify_colocated_read_only_sync must return false when export-pending exists"
        );
    }
    std::fs::remove_file(&export_pending).unwrap();

    // 5. Working-copy file edit escalates to LockMode::Write and records a SNAPSHOT op.
    let reader = Repo::open(root, LockMode::Read).unwrap();
    let ops_before = crate::commands::open_index_read_only(&reader)
        .unwrap()
        .ops()
        .len();
    drop(reader);

    std::fs::write(root.join("hello.txt"), b"edited-in-wc\n").unwrap();
    let _ = std::fs::remove_file(&lock_info);
    let mut out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(
        lock_info.exists(),
        "dirty working copy must escalate to LockMode::Write"
    );
    assert!(rendered.contains("hello.txt"), "{rendered}");

    let reader = Repo::open(root, LockMode::Read).unwrap();
    let idx = crate::commands::open_index_read_only(&reader).unwrap();
    assert!(
        idx.ops().len() > ops_before,
        "dirty working copy in colocated repo must record a SNAPSHOT op"
    );
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
}
