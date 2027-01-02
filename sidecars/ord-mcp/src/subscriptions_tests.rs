use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::client::{OrdSuccess, ProcessHandle, ENVELOPE_SCHEMA};
use crate::subscriptions::{
    hash_success, SubscriptionRegistry, WorkspaceDirCache, WORKSPACE_CACHE_TTL,
};

fn sample_success(val: &str) -> OrdSuccess {
    OrdSuccess {
        schema: ENVELOPE_SCHEMA,
        command: "status".to_owned(),
        ok: true,
        data: json!({ "state": val }),
    }
}

#[test]
fn compare_and_update_seeds_then_detects_changes() {
    let reg = SubscriptionRegistry::new();
    reg.subscribe("ord://status".to_owned());

    let h1 = hash_success(&sample_success("clean"));
    let h2 = hash_success(&sample_success("dirty"));
    assert_ne!(h1, h2);

    // First observation seeds without notifying.
    assert!(!reg.compare_and_update("ord://status", h1));
    // Same hash does not notify.
    assert!(!reg.compare_and_update("ord://status", h1));
    // Different hash notifies.
    assert!(reg.compare_and_update("ord://status", h2));
    // Subsequent same hash does not notify again.
    assert!(!reg.compare_and_update("ord://status", h2));

    // Mutation invalidation returns subscribed URIs and resets hash so next poll re-seeds.
    let uris = reg.invalidate_all_and_list();
    assert_eq!(uris, vec!["ord://status"]);
    assert!(!reg.compare_and_update("ord://status", h2));

    reg.unsubscribe("ord://status");
    assert!(reg.invalidate_all_and_list().is_empty());
}

#[test]
fn workspace_cache_respects_ttl_and_target_repo_key() {
    let mut cache = WorkspaceDirCache::new(WORKSPACE_CACHE_TTL);
    let repo_a = PathBuf::from("/tmp/repo-a");
    let repo_b = PathBuf::from("/tmp/repo-b");
    let ws_dir = PathBuf::from("/tmp/repo-a-ws-alpha");
    let t0 = Instant::now();

    cache.insert_at(repo_a.clone(), "ws-alpha".to_owned(), ws_dir.clone(), t0);

    // Hit before TTL expires.
    assert_eq!(
        cache.get_at(&repo_a, "ws-alpha", t0 + Duration::from_secs(4)),
        Some(ws_dir)
    );
    // Different target_repo must not reuse cached entry.
    assert_eq!(
        cache.get_at(&repo_b, "ws-alpha", t0 + Duration::from_secs(1)),
        None
    );
    // Expired at TTL boundary and pruned from cache.
    assert_eq!(
        cache.get_at(&repo_a, "ws-alpha", t0 + WORKSPACE_CACHE_TTL),
        None
    );
    assert_eq!(cache.len(), 0);
}

#[test]
fn workspace_cache_clears_on_invalidate_all_epoch_bump() {
    let reg = SubscriptionRegistry::new();
    reg.subscribe("ord://workspace/ws-alpha/status".to_owned());

    let mut cache = WorkspaceDirCache::new(WORKSPACE_CACHE_TTL);
    let repo = PathBuf::from("/tmp/repo-epoch");
    let ws_dir = PathBuf::from("/tmp/repo-epoch-ws-alpha");
    let now = Instant::now();

    let epoch0 = reg.workspace_cache_epoch();
    cache.sync_epoch(epoch0);
    cache.insert_at(repo.clone(), "ws-alpha".to_owned(), ws_dir.clone(), now);
    assert_eq!(cache.get_at(&repo, "ws-alpha", now), Some(ws_dir.clone()));

    let notified = reg.invalidate_all_and_list();
    assert_eq!(notified, vec!["ord://workspace/ws-alpha/status"]);
    let epoch1 = reg.workspace_cache_epoch();
    assert_eq!(epoch1, epoch0.wrapping_add(1));

    cache.sync_epoch(epoch1);
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.get_at(&repo, "ws-alpha", now), None);

    // Syncing again with the same epoch preserves newly inserted entries.
    cache.insert_at(repo.clone(), "ws-alpha".to_owned(), ws_dir.clone(), now);
    cache.sync_epoch(epoch1);
    assert_eq!(cache.get_at(&repo, "ws-alpha", now), Some(ws_dir));
}

#[test]
fn workspace_cache_evicts_failed_workspace_immediately() {
    let mut cache = WorkspaceDirCache::new(WORKSPACE_CACHE_TTL);
    let repo = PathBuf::from("/tmp/repo-evict");
    let ws_a = PathBuf::from("/tmp/ws-a");
    let ws_b = PathBuf::from("/tmp/ws-b");
    let now = Instant::now();

    cache.insert_at(repo.clone(), "ws-a".to_owned(), ws_a, now);
    cache.insert_at(repo.clone(), "ws-b".to_owned(), ws_b.clone(), now);

    cache.evict(&repo, "ws-a");
    assert_eq!(cache.get_at(&repo, "ws-a", now), None);
    assert_eq!(cache.get_at(&repo, "ws-b", now), Some(ws_b));
}

#[test]
fn process_handle_propagates_cancel_to_children() {
    let parent = ProcessHandle::new();
    let child_a = parent.child_handle();
    let child_b = parent.child_handle();

    assert!(!parent.is_cancelled());
    assert!(!child_a.is_cancelled());
    assert!(!child_b.is_cancelled());

    parent.cancel();
    assert!(parent.is_cancelled());
    assert!(child_a.is_cancelled());
    assert!(child_b.is_cancelled());

    // Any child created after parent cancellation starts cancelled immediately.
    let late_child = parent.child_handle();
    assert!(late_child.is_cancelled());
}

#[cfg(unix)]
#[test]
fn process_handle_terminate_and_reap_reaps_all_child_subprocesses() {
    use std::process::{Command, Stdio};

    let parent = ProcessHandle::new();
    let child_a = parent.child_handle();
    let child_b = parent.child_handle();

    let proc_a = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep a");
    let proc_b = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep b");

    assert!(child_a.attach(proc_a));
    assert!(child_b.attach(proc_b));

    let started = Instant::now();
    parent.terminate_and_reap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "terminate_and_reap should kill and reap child processes immediately"
    );
    assert!(child_a.is_cancelled());
    assert!(child_b.is_cancelled());
    // Both OS children were already reaped by terminate_and_reap.
    assert!(child_a.reap().is_none());
    assert!(child_b.reap().is_none());
}
