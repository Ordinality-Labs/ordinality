//! Data models for `ord resolve --show --json` structured hunks.

use serde::Deserialize;

use crate::model::ResolveSideSummary;

/// Payload of `ord resolve --show -- <path> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResolveShowData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub is_working_copy: bool,
    #[serde(default)]
    pub conflicts: Vec<ResolveShowEntry>,
}

/// Structured metadata for a single conflict hunk returned by `ord resolve --show --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResolveHunkInfo {
    pub index: usize,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub start_line: usize,
    #[serde(default)]
    pub end_line: usize,
    #[serde(default)]
    pub available_sides: Vec<String>,
}

/// Detailed conflict preview entry returned by `ord resolve --show --json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveShowEntry {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub multi_sided: bool,
    #[serde(default)]
    pub modified_on_disk: bool,
    #[serde(default)]
    pub hunk_count: Option<usize>,
    #[serde(default)]
    pub sides: Vec<ResolveSideSummary>,
    #[serde(default)]
    pub hunks: Vec<ResolveHunkInfo>,
    #[serde(default)]
    pub preview: String,
}
