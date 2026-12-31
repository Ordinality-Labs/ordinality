//! Static-catalog dynamic shell completers that work even outside a repository.

use std::ffi::OsStr;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::prefs::PrefKey;
use pqvcs_cli_engine::commands::log_helpers::{type_name as op_type_name, KNOWN_OP_TYPES};
use pqvcs_cli_inspect::commands::config::storage_key_catalog;

/// Completes known repository configuration keys and layered preference keys.
///
/// Works even outside a repository (for example, `ord config get --global`).
pub(crate) fn complete_config_keys(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(key, desc) in PrefKey::KNOWN_KEYS {
        if key.starts_with(prefix) {
            out.push(CompletionCandidate::new(key).help(Some(desc.into())));
        }
    }
    for (key, mutable) in storage_key_catalog() {
        if key.starts_with(prefix) {
            let help = if mutable {
                "repo config (local)"
            } else {
                "repo config (local, read-only)"
            };
            out.push(CompletionCandidate::new(key).help(Some(help.into())));
        }
    }
    out
}

/// Completes canonical operation type names (matching `type_name`).
///
/// Works even outside a repository because operation types are a fixed catalog.
pub(crate) fn complete_op_types(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(raw) = current.to_str() else {
        return Vec::new();
    };
    let prefix = raw
        .trim_start()
        .to_ascii_lowercase()
        .replace(['_', '-'], " ");
    let mut out = Vec::new();
    for &code in KNOWN_OP_TYPES {
        let name = op_type_name(code);
        if name.starts_with(&prefix) {
            out.push(CompletionCandidate::new(name).help(Some("operation type".into())));
        }
    }
    out
}
