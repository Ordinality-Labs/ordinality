//! Serde data models for multi-workspace status (`ord workspace list --status --json`)
//! and live agent supervision (`ord agent watch --all --json`).

use serde::Deserialize;

/// Payload of `ord workspace list --status --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceListData {
    #[serde(default)]
    pub workspaces: Vec<WorkspaceStatusEntry>,
}

/// One workspace row from `ord workspace list --status --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceStatusEntry {
    pub name: String,
    #[serde(default)]
    pub current: bool,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_true")]
    pub available: bool,
    #[serde(default)]
    pub availability: String,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    #[serde(default)]
    pub active_run: Option<String>,
    #[serde(default)]
    pub active_runs: Vec<String>,
    #[serde(default)]
    pub dirty_count: u64,
    #[serde(default)]
    pub out_of_scope_count: u64,
    #[serde(default)]
    pub has_conflict: bool,
    #[serde(default)]
    pub stale: bool,
}

fn default_true() -> bool {
    true
}

/// One NDJSON event emitted by `ord agent watch --all --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WatchEvent {
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub status: String,
    #[serde(default = "default_true")]
    pub available: bool,
    #[serde(default)]
    pub availability: String,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    #[serde(default)]
    pub out_of_scope_count: u64,
    #[serde(default)]
    pub files: Vec<WatchEventFile>,
    #[serde(default)]
    pub reverted: Vec<String>,
}

/// One changed file entry inside a [`WatchEvent`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WatchEventFile {
    pub path: String,
    pub action: String,
    #[serde(default = "default_true")]
    pub in_scope: bool,
    #[serde(default)]
    pub out_of_scope: bool,
    #[serde(default)]
    pub insertions: Option<u64>,
    #[serde(default)]
    pub deletions: Option<u64>,
    #[serde(default)]
    pub binary: bool,
}
