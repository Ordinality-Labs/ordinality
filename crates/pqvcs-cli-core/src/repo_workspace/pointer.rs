use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::error::CliError;
use crate::repo::{Repo, FORMAT};

/// Attempts to open `<dir>/workspace` without following symlinks.
pub(super) fn open_workspace_pointer_file(dir: &Path) -> Option<(PathBuf, File, fs::Metadata)> {
    #[cfg(test)]
    crate::repo::discovered::tests::test_hooks::record_workspace_pointer_probe();
    let ws_path = dir.join(super::WORKSPACE_POINTER_FILE);
    let (ws_file, ws_meta) =
        crate::repo::open_file_nofollow(&ws_path, super::FileAccess::Read).ok()?;
    Some((ws_path, ws_file, ws_meta))
}

/// Parsed `.ord/workspace` pointer file in a secondary workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspacePointer {
    /// The workspace's unique name (never `"default"`).
    pub(crate) name: String,
    /// Absolute path to the primary repository's `.ord` directory.
    pub(crate) primary: PathBuf,
}

impl WorkspacePointer {
    /// Renders the pointer file in strict key-value format.
    pub(crate) fn render(&self) -> String {
        format!(
            "format = {FORMAT}\nname = {}\nprimary = {}\n",
            self.name,
            self.primary.to_string_lossy()
        )
    }

    /// Parses a `.ord/workspace` pointer file.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| CliError::Workspace("invalid UTF-8 in .ord/workspace".to_owned()))?;
        let mut format = None;
        let mut name = None;
        let mut primary = None;
        for line in text.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(CliError::Workspace(
                    "malformed line in .ord/workspace".to_owned(),
                ));
            };
            match key {
                "format" => {
                    if format.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'format' in .ord/workspace".to_owned(),
                        ));
                    }
                    let parsed: u64 = value.parse().map_err(|_| {
                        CliError::Workspace("invalid format version in .ord/workspace".to_owned())
                    })?;
                    if parsed != FORMAT {
                        return Err(CliError::Workspace(format!(
                            "unsupported workspace pointer format {parsed}"
                        )));
                    }
                    format = Some(parsed);
                }
                "name" => {
                    if name.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'name' in .ord/workspace".to_owned(),
                        ));
                    }
                    Repo::validate_workspace_name(value)?;
                    name = Some(value.to_owned());
                }
                "primary" => {
                    if primary.is_some() {
                        return Err(CliError::Workspace(
                            "duplicate 'primary' in .ord/workspace".to_owned(),
                        ));
                    }
                    if value.is_empty() || value.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
                    {
                        return Err(CliError::Workspace(
                            "invalid 'primary' path in .ord/workspace".to_owned(),
                        ));
                    }
                    primary = Some(PathBuf::from(value));
                }
                other => {
                    return Err(CliError::Workspace(format!(
                        "unknown key '{other}' in .ord/workspace"
                    )));
                }
            }
        }
        if format.is_none() {
            return Err(CliError::Workspace(
                "missing 'format' in .ord/workspace".to_owned(),
            ));
        }
        let name =
            name.ok_or_else(|| CliError::Workspace("missing 'name' in .ord/workspace".to_owned()))?;
        let primary = primary
            .ok_or_else(|| CliError::Workspace("missing 'primary' in .ord/workspace".to_owned()))?;
        Ok(Self { name, primary })
    }
}
