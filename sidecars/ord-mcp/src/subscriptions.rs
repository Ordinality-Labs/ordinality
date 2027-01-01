//! MCP 2025-06-18 Resource subscription registry and bounded background poller.
//!
//! Never reads `.ord/` directly; all resource state checks invoke `ord --json`
//! through [`OrdClient`] and compare deterministic payload hashes.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::json;

use crate::client::{OrdClient, OrdSuccess, ProcessHandle};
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

#[derive(Debug, Default)]
struct RegistryState {
    /// Subscribed URI -> last observed payload hash (`None` means not yet seeded).
    entries: HashMap<String, Option<u64>>,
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
    /// so the next background poll re-seeds without emitting a duplicate notification.
    pub fn invalidate_all_and_list(&self) -> Vec<String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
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

    /// Signals clean shutdown and wakes the background poller immediately.
    pub fn shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutdown = true;
        self.wakeup.notify_all();
    }

    fn snapshot_uris(&self) -> Option<Vec<String>> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.shutdown {
            return None;
        }
        let mut uris: Vec<String> = guard.entries.keys().cloned().collect();
        uris.sort();
        Some(uris)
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
        loop {
            if !registry.wait_for_next_tick(bounded_interval) {
                break;
            }
            if poll_handle.is_cancelled() {
                break;
            }

            let Some(uris) = registry.snapshot_uris() else {
                break;
            };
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
            let scoped_base = client.clone().with_repo_dir(target_repo);

            for uri in uris {
                if poll_handle.is_cancelled() {
                    return;
                }
                let Some(resolved) = resources::resolve_uri(&uri) else {
                    continue;
                };
                let outcome = if let Some(ws_name) = resolved.workspace.as_deref() {
                    let target_cmd = resolved
                        .ord_args
                        .first()
                        .map(String::as_str)
                        .unwrap_or("ord");
                    match workspace::resolve_workspace_dir_with_options(
                        &scoped_base,
                        ws_name,
                        &poll_handle,
                        target_cmd,
                        false,
                    ) {
                        Ok(ws_dir) => scoped_base
                            .clone()
                            .with_repo_dir(ws_dir)
                            .call_json_cancellable(&resolved.ord_args, &poll_handle),
                        Err(err) => Err(err),
                    }
                } else {
                    scoped_base.call_json_cancellable(&resolved.ord_args, &poll_handle)
                };

                if poll_handle.is_cancelled() {
                    return;
                }

                if let Ok(success) = outcome {
                    let new_hash = hash_success(&success);
                    if registry.compare_and_update(&uri, new_hash) {
                        let notif = JsonRpcNotification::new(
                            "notifications/resources/updated",
                            Some(json!({ "uri": uri })),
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
            }

            // If any subscription became unseeded mid-loop, loop immediately; otherwise wait.
            if registry.has_unseeded() {
                continue;
            }
        }
    })
}
