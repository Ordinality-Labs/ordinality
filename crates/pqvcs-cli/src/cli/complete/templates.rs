use std::ffi::OsStr;
use std::path::Path;

use clap_complete::engine::CompletionCandidate;
use pqvcs_cli_core::prefs::{BuiltinLogTemplate, LayeredPreferences, BUILTIN_LOG_TEMPLATES};
use pqvcs_cli_core::repo::Repo;

use super::in_process::completion_cwd;

/// Completes built-in log template presets and configured `template-alias.<name>` entries.
///
/// Always offers built-in presets and global aliases even outside a repository,
/// and merges repository-local aliases (local overriding global) without blocking
/// on `.ord/lock` or mutating the filesystem.
pub(super) fn complete_templates(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(cwd) = completion_cwd() else {
        return Vec::new();
    };
    complete_templates_in_dir(&cwd, current)
}

pub(in crate::cli) fn complete_templates_in_dir(
    cwd: &Path,
    current: &OsStr,
) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let repo_dir = Repo::open_read_only_nonblocking(cwd)
        .ok()
        .map(|(repo, _)| repo.dir().to_path_buf());
    let aliases = LayeredPreferences::load(repo_dir.as_deref())
        .map(|prefs| prefs.template_aliases())
        .unwrap_or_default();

    let mut out = Vec::new();
    for preset in BUILTIN_LOG_TEMPLATES {
        let preset: &BuiltinLogTemplate = preset;
        if preset.name.starts_with(prefix) {
            out.push(
                CompletionCandidate::new(preset.name)
                    .help(Some(format!("preset: {}", preset.description).into())),
            );
        }
    }
    for (name, target) in aliases {
        if name.starts_with(prefix) {
            let escaped = crate::display::escape(target.as_bytes());
            out.push(
                CompletionCandidate::new(name)
                    .help(Some(format!("template alias: {escaped}").into())),
            );
        }
    }
    out
}
