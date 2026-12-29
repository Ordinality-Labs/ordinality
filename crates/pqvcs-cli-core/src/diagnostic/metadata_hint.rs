//! Recovery hint helpers for corrupt local metadata diagnostics.

use std::path::Path;

use crate::display::escape;

pub(super) fn corrupt_local_metadata_hint(path: &Path) -> String {
    let file_name = path.file_name().and_then(|n| n.to_str());
    if file_name == Some("bisect-state.json") {
        return "run 'ord doctor' to inspect repository health, 'ord verify --repair' to back up .ord and remove the damaged file, or 'ord bisect reset --force' to clear it directly".to_owned();
    }
    if file_name == Some("rebase-state") {
        return "run 'ord doctor' to inspect repository health, 'ord verify --repair' to back up .ord and remove the damaged file, or 'ord rebase --abort --force' to clear it directly".to_owned();
    }
    if file_name == Some("root")
        && let Some(ws_dir) = path.parent()
        && let Some(ws_name) = ws_dir.file_name().and_then(|n| n.to_str())
        && !ws_name.is_empty()
        && let Some(ws_parent) = ws_dir.parent()
        && ws_parent.file_name().and_then(|n| n.to_str()) == Some("workspaces")
        && ws_parent
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            == Some(".ord")
    {
        let escaped = escape(ws_name.as_bytes());
        return format!(
            "run 'ord doctor' to inspect repository health, 'ord verify --repair' to back up .ord and remove the damaged file, 'ord workspace forget {escaped}' to unlink the workspace, or 'ord workspace remove --force {escaped}' to force-remove it"
        );
    }
    "run 'ord doctor' to inspect repository health, or 'ord verify --repair --dry-run' and 'ord verify --repair' to rebuild damaged local metadata".to_owned()
}

#[cfg(test)]
mod tests;
