//! MCP 2025-06-18 Resource subscription registry and bounded background poller.
//!
//! Never reads `.ord/` directly; all resource state checks invoke `ord --json`
//! through [`OrdClient`] and compare deterministic payload hashes.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::client::{ClientError, OrdClient, OrdSuccess, ProcessHandle};
use crate::protocol::JsonRpcNotification;
use crate::resources;
use crate::roots::RootsManager;
use crate::workspace;

/// Default interval between background subscription polls.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Minimum allowed poll interval to prevent busy-looping.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Maximum allowed poll interval.
pub const MAX_POLL_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum number of concurrent `ord` subprocesses per background poll tick.
pub(crate) const MAX_POLL_CONCURRENCY: usize = 4;
/// Time-to-live for poller-local resolved workspace directory entries.
pub(crate) const WORKSPACE_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
struct RegistryState {
    /// Subscribed URI -> last observed payload hash (`None` means not yet seeded).
    entries: HashMap<String, Option<u64>>,
    /// Monotonic epoch incremented on `invalidate_all_and_list` to flush poller workspace caches.
    workspace_cache_epoch: u64,
    shutdown: bool,
}

/// Thread-safe registry of active MCP resource subscriptions.
#[derive(Debug, Default)]
pub struct SubscriptionRegistry {
    state: Mutex<RegistryState>,
    wakeup: Condvar,
}

impl SubscriptionRegistry {
    /// Creates an empty subscription registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a resource URI for live update notifications and wakes the poller.
    pub fn subscribe(&self, uri: String) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.entry(uri).or_insert(None);
        self.wakeup.notify_all();
    }

    /// Removes a resource URI from the subscription registry.
    pub fn unsubscribe(&self, uri: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.remove(uri);
        self.wakeup.notify_all();
    }

    /// Seeds the baseline hash for `uri` if it is currently subscribed and unseeded.
    pub fn seed_hash_if_missing(&self, uri: &str, success: &OrdSuccess) {
        let hash = hash_success(success);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.entries.get_mut(uri)
            && slot.is_none()
        {
            *slot = Some(hash);
        }
    }

    /// Marks all subscribed URIs for immediate notification after a mutating tool succeeds,
    /// returning the list of subscribed URIs to notify. Resets cached hashes to `None`
    /// so the next background poll re-seeds without emitting a duplicate notification,
    /// and bumps the workspace cache epoch so poller-local workspace paths are refreshed.
    pub fn invalidate_all_and_list(&self) -> Vec<String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.workspace_cache_epoch = guard.workspace_cache_epoch.wrapping_add(1);
        let mut uris = Vec::with_capacity(guard.entries.len());
        for (uri, slot) in &mut guard.entries {
            *slot = None;
            uris.push(uri.clone());
        }
        uris.sort();
        if !uris.is_empty() {
            self.wakeup.notify_all();
        }
        uris
    }

    /// Returns the current workspace cache invalidation epoch.
    #[cfg(test)]
    pub(crate) fn workspace_cache_epoch(&self) -> u64 {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.workspace_cache_epoch
    }

    /// Signals clean shutdown and wakes the background poller immediately.
    pub fn shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown = true;
        self.wakeup.notify_all();
    }

    fn snapshot_uris_and_epoch(&self) -> Option<(Vec<String>, u64)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.shutdown {
            return None;
        }
        let mut uris: Vec<String> = guard.entries.keys().cloned().collect();
        uris.sort();
        Some((uris, guard.workspace_cache_epoch))
    }

    /// Updates the stored hash for `uri`. Returns `true` if a previous hash existed and
    /// differs from `new_hash` (meaning `notifications/resources/updated` should be emitted).
    pub(crate) fn compare_and_update(&self, uri: &str, new_hash: u64) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = guard.entries.get_mut(uri) else {
            return false;
        };
        match *slot {
            None => {
                *slot = Some(new_hash);
                false
            }
            Some(prev) if prev == new_hash => false,
            Some(_) => {
                *slot = Some(new_hash);
                true
            }
        }
    }

    fn has_unseeded(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.values().any(Option::is_none)
    }

    /// Waits until either `interval` elapses, a new unseeded subscription arrives,
    /// or shutdown is signaled. Returns `false` if shutdown was signaled.
    fn wait_for_next_tick(&self, interval: Duration) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if guard.shutdown {
                return false;
            }
            if guard.entries.is_empty() {
                guard = self.wakeup.wait(guard).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            if guard.entries.values().any(Option::is_none) {
                return true;
            }
            let (new_guard, result) = self
                .wakeup
                .wait_timeout(guard, interval)
                .unwrap_or_else(|e| e.into_inner());
            guard = new_guard;
            if guard.shutdown {
                return false;
            }
            if result.timed_out() || guard.entries.values().any(Option::is_none) {
                return !guard.entries.is_empty();
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CachedWorkspaceDir {
    path: PathBuf,
    expires_at: Instant,
}

/// Poller-local short-TTL cache of resolved workspace directories keyed by `(target_repo, workspace_name)`.
#[derive(Debug)]
pub(crate) struct WorkspaceDirCache {
    ttl: Duration,
    epoch: u64,
    entries: HashMap<(PathBuf, String), CachedWorkspaceDir>,
}

impl WorkspaceDirCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            epoch: 0,
            entries: HashMap::new(),
        }
    }

    /// Clears all cached entries when `epoch` differs from the last observed epoch.
    pub(crate) fn sync_epoch(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.entries.clear();
            self.epoch = epoch;
        }
    }

    /// Returns a cached workspace directory if present and unexpired at `now`, removing expired entries.
    pub(crate) fn get_at(
        &mut self,
        target_repo: &Path,
        workspace_name: &str,
        now: Instant,
    ) -> Option<PathBuf> {
        let key = (target_repo.to_path_buf(), workspace_name.to_owned());
        if let Some(entry) = self.entries.get(&key) {
            if now < entry.expires_at {
                return Some(entry.path.clone());
            }
            self.entries.remove(&key);
        }
        None
    }

    /// Inserts a successfully resolved workspace directory with TTL relative to `now`.
    pub(crate) fn insert_at(
        &mut self,
        target_repo: PathBuf,
        workspace_name: String,
        path: PathBuf,
        now: Instant,
    ) {
        let expires_at = now.checked_add(self.ttl).unwrap_or(now);
        self.entries.insert(
            (target_repo, workspace_name),
            CachedWorkspaceDir { path, expires_at },
        );
    }

    /// Evicts a cached workspace directory immediately (e.g. after a failed resource poll).
    pub(crate) fn evict(&mut self, target_repo: &Path, workspace_name: &str) {
        self.entries
            .remove(&(target_repo.to_path_buf(), workspace_name.to_owned()));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

struct PollTask {
    uri: String,
    workspace: Option<String>,
    ord_args: Vec<String>,
    target_dir: Option<PathBuf>,
}

/// Resolves all unique uncached workspaces for the current tick with bounded concurrency.
/// Only successful resolutions are inserted into `workspace_cache`; failures are never cached across ticks.
fn resolve_tick_workspaces(
    scoped_base: &OrdClient,
    target_repo: &Path,
    tasks: &[PollTask],
    workspace_cache: &mut WorkspaceDirCache,
    poll_handle: &Arc<ProcessHandle>,
) -> HashMap<String, Option<PathBuf>> {
    let now = Instant::now();
    let mut tick_workspaces: HashMap<String, Option<PathBuf>> = HashMap::new();
    let mut uncached: Vec<String> = Vec::new();

    for task in tasks {
        let Some(ws_name) = task.workspace.as_deref() else {
            continue;
        };
        if tick_workspaces.contains_key(ws_name) {
            continue;
        }
        if let Some(cached) = workspace_cache.get_at(target_repo, ws_name, now) {
            tick_workspaces.insert(ws_name.to_owned(), Some(cached));
        } else {
            tick_workspaces.insert(ws_name.to_owned(), None);
            uncached.push(ws_name.to_owned());
        }
    }

    if uncached.is_empty() || poll_handle.is_cancelled() {
        return tick_workspaces;
    }

    let worker_count = uncached.len().min(MAX_POLL_CONCURRENCY);
    let next_idx = AtomicUsize::new(0);
    let resolved_slots: Mutex<Vec<Option<Result<PathBuf, ClientError>>>> =
        Mutex::new(vec![None; uncached.len()]);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                if poll_handle.is_cancelled() {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some(ws_name) = uncached.get(idx) else {
                    break;
                };
                let child_handle = poll_handle.child_handle();
                let res = workspace::resolve_workspace_dir_with_options(
                    scoped_base,
                    ws_name,
                    &child_handle,
                    "resources/poll",
                    false,
                );
                let mut guard = resolved_slots.lock().unwrap_or_else(|e| e.into_inner());
                guard[idx] = Some(res);
            });
        }
    });

    if poll_handle.is_cancelled() {
        return tick_workspaces;
    }

    let finished_at = Instant::now();
    let slots = resolved_slots
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());
    for (ws_name, slot) in uncached.into_iter().zip(slots) {
        if let Some(Ok(ws_dir)) = slot {
            workspace_cache.insert_at(
                target_repo.to_path_buf(),
                ws_name.clone(),
                ws_dir.clone(),
                finished_at,
            );
            tick_workspaces.insert(ws_name, Some(ws_dir));
        }
    }

    tick_workspaces
}

/// Polls all runnable tasks in parallel (up to `MAX_POLL_CONCURRENCY`), storing each
/// outcome in the slot matching the task's sorted URI index.
fn poll_tasks_bounded(
    scoped_base: &OrdClient,
    tasks: &[PollTask],
    poll_handle: &Arc<ProcessHandle>,
) -> Vec<Option<Result<OrdSuccess, ClientError>>> {
    let runnable_indices: Vec<usize> = tasks
        .iter()
        .enumerate()
        .filter_map(|(idx, task)| task.target_dir.as_ref().map(|_| idx))
        .collect();
    if runnable_indices.is_empty() || poll_handle.is_cancelled() {
        return vec![None; tasks.len()];
    }

    let worker_count = runnable_indices.len().min(MAX_POLL_CONCURRENCY);
    let next_pos = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Result<OrdSuccess, ClientError>>>> =
        Mutex::new(vec![None; tasks.len()]);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                if poll_handle.is_cancelled() {
                    break;
                }
                let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                let Some(&task_idx) = runnable_indices.get(pos) else {
                    break;
                };
                let task = &tasks[task_idx];
                let Some(target_dir) = task.target_dir.as_ref() else {
                    continue;
                };
                let child_handle = poll_handle.child_handle();
                let outcome = scoped_base
                    .clone()
                    .with_repo_dir(target_dir.clone())
                    .call_json_cancellable(&task.ord_args, &child_handle);
                let mut guard = results.lock().unwrap_or_else(|e| e.into_inner());
                guard[task_idx] = Some(outcome);
            });
        }
    });

    results.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// Deterministic 64-bit FNV-1a hash of a serialized `OrdSuccess` envelope.
pub fn hash_success(success: &OrdSuccess) -> u64 {
    let serialized = serde_json::to_string(success).unwrap_or_default();
    fnv1a_64(serialized.as_bytes())
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Spawns the bounded background poller thread for subscribed MCP resources.
pub(crate) fn spawn_poller<W>(
    registry: Arc<SubscriptionRegistry>,
    roots: Arc<RootsManager>,
    client: OrdClient,
    explicit_repo: Option<PathBuf>,
    poll_handle: Arc<ProcessHandle>,
    writer: Arc<Mutex<W>>,
    interval: Duration,
) -> JoinHandle<()>
where
    W: Write + Send + 'static,
{
    let bounded_interval = interval.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
    thread::spawn(move || {
        let mut workspace_cache = WorkspaceDirCache::new(WORKSPACE_CACHE_TTL);

        loop {
            if !registry.wait_for_next_tick(bounded_interval) {
                break;
            }
            if poll_handle.is_cancelled() {
                break;
            }

            let Some((uris, epoch)) = registry.snapshot_uris_and_epoch() else {
                break;
            };
            workspace_cache.sync_epoch(epoch);
            if uris.is_empty() {
                continue;
            }

            let target_repo = match roots.resolve_target_repo(
                explicit_repo.as_deref(),
                None,
                client.repo_dir(),
                "resources/poll",
            ) {
                Ok(dir) => dir,
                Err(_) => {
                    // Multi-root without explicit default; skip background poll until unambiguous.
                    continue;
                }
            };
            let scoped_base = client.clone().with_repo_dir(target_repo.clone());

            let mut tasks: Vec<PollTask> = uris
                .into_iter()
                .filter_map(|uri| {
                    let resolved = resources::resolve_uri(&uri)?;
                    let target_dir = if resolved.workspace.is_none() {
                        Some(target_repo.clone())
                    } else {
                        None
                    };
                    Some(PollTask {
                        uri,
                        workspace: resolved.workspace,
                        ord_args: resolved.ord_args,
                        target_dir,
                    })
                })
                .collect();

            if tasks.is_empty() {
                continue;
            }

            let tick_workspaces = resolve_tick_workspaces(
                &scoped_base,
                &target_repo,
                &tasks,
                &mut workspace_cache,
                &poll_handle,
            );
            if poll_handle.is_cancelled() {
                return;
            }

            for task in &mut tasks {
                if let Some(ws_name) = task.workspace.as_deref() {
                    task.target_dir = tick_workspaces.get(ws_name).cloned().flatten();
                }
            }

            let outcomes = poll_tasks_bounded(&scoped_base, &tasks, &poll_handle);
            if poll_handle.is_cancelled() {
                return;
            }

            for (task, slot) in tasks.into_iter().zip(outcomes) {
                if poll_handle.is_cancelled() {
                    return;
                }
                let Some(outcome) = slot else {
                    continue;
                };
                match outcome {
                    Ok(success) => {
                        let new_hash = hash_success(&success);
                        if registry.compare_and_update(&task.uri, new_hash) {
                            let notif = JsonRpcNotification::new(
                                "notifications/resources/updated",
                                Some(json!({ "uri": task.uri })),
                            );
                            if let Ok(encoded) = serde_json::to_string(&notif) {
                                let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.write_all(encoded.as_bytes()).is_err()
                                    || guard.write_all(b"\n").is_err()
                                    || guard.flush().is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        if let Some(ws_name) = task.workspace.as_deref() {
                            workspace_cache.evict(&target_repo, ws_name);
                        }
                    }
                }
            }

            // If any subscription became unseeded mid-loop, loop immediately; otherwise wait.
            if registry.has_unseeded() {
                continue;
            }
        }
    })
}
