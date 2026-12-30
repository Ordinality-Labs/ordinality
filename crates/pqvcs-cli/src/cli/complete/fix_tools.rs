use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::prefs::{FixToolConfig, LayeredPreferences};
use pqvcs_cli_core::repo::{LockProbeStatus, Repo};

use super::in_process::completion_cwd;

/// Completes configured formatter tool names (`fix.tool.<name>.*`) in sorted order.
///
/// Works even outside a repository or when `.ord/lock` is contended/missing by
/// falling back to global preferences without blocking or mutating disk state.
pub(super) fn complete_fix_tools(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_fix_tools_in_dir(&cwd, current)
}

pub(in crate::cli) fn complete_fix_tools_in_dir(
    cwd: &Path,
    current: &OsStr,
) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let repo_dir = Repo::open_read_only_nonblocking(cwd)
        .ok()
        .and_then(|(repo, lock_status)| {
            (lock_status == LockProbeStatus::Available).then(|| repo.dir().to_path_buf())
        });
    let Ok(prefs) = LayeredPreferences::load(repo_dir.as_deref()) else {
        return Vec::new();
    };

    let names = prefs.fix_tool_names();
    if names.is_empty() {
        return Vec::new();
    }

    let resolved: HashMap<String, FixToolConfig> = prefs
        .resolve_fix_tools()
        .unwrap_or_default()
        .into_iter()
        .map(|cfg| (cfg.name.clone(), cfg))
        .collect();

    let mut out = Vec::new();
    for name in names {
        if !name.starts_with(prefix) {
            continue;
        }
        let help = format_fix_tool_help(resolved.get(&name));
        out.push(CompletionCandidate::new(name).help(Some(help.into())));
    }
    out
}

fn format_fix_tool_help(cfg: Option<&FixToolConfig>) -> String {
    let Some(cfg) = cfg else {
        return "formatter".to_owned();
    };
    let cmd = cfg
        .command
        .first()
        .map(|s| crate::display::escape(s.as_bytes()))
        .unwrap_or_default();
    match (cfg.enabled, cmd.is_empty()) {
        (true, false) => format!("formatter: {cmd}"),
        (true, true) => "formatter".to_owned(),
        (false, false) => format!("formatter (disabled): {cmd}"),
        (false, true) => "formatter (disabled)".to_owned(),
    }
}
