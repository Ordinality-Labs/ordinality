//! Linked workspace name validation and pointer file parsing/rendering.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use pqvcs_kernel::history::View;

use super::io_err;
use crate::error::CliError;

/// Maximum length of a workspace pointer file.
const MAX_WORKSPACE_POINTER_LEN: u64 = 4096;

/// Validates a workspace name for CLI creation and pointer files.
///
/// Names must be 1..=64 ASCII bytes starting with an ASCII alphanumeric
/// character and containing only `[A-Za-z0-9._-]`, must not end with `.`,
/// and must not be a Windows reserved device name.
pub fn validate_workspace_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() || name.len() > 64 {
        return Err(CliError::Workspace(
            "workspace name must be 1 to 64 ASCII characters".to_owned(),
        ));
    }
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(CliError::Workspace(
            "workspace name cannot be empty".to_owned(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': must start with an ASCII letter or digit",
            crate::display::escape(bytes)
        )));
    }
    if bytes.last() == Some(&b'.') {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': cannot end with '.'",
            crate::display::escape(bytes)
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': allowed characters are ASCII letters, digits, '.', '-', and '_'",
            crate::display::escape(bytes)
        )));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(CliError::Workspace(format!(
            "invalid workspace name '{}': reserved device name",
            crate::display::escape(bytes)
        )));
    }
    Ok(())
}

/// Parsed pointer file (`<wt>/.ord/workspace`) linking a secondary workspace
/// to the primary repository's shared metadata directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePointer {
    /// Name of the linked secondary workspace.
    pub name: String,
    /// Absolute path to the primary repository's shared `.ord` directory.
    pub repo: PathBuf,
}

impl WorkspacePointer {
    /// Renders the pointer file text in canonical key-value format.
    pub fn render(&self) -> Result<String, CliError> {
        validate_workspace_name(&self.name)?;
        if self.name == View::DEFAULT_WORKSPACE {
            return Err(CliError::Workspace(
                "secondary workspace pointer cannot use the reserved name 'default'".to_owned(),
            ));
        }
        let repo_str = self.repo.to_str().ok_or_else(|| {
            CliError::Workspace(
                "repository path must be valid UTF-8 for linked workspaces".to_owned(),
            )
        })?;
        if repo_str.is_empty() || repo_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(CliError::Workspace(
                "repository path contains unsupported control characters".to_owned(),
            ));
        }
        Ok(format!(
            "format = 1\nname = {}\nrepo = {}\n",
            self.name, repo_str
        ))
    }

    /// Parses a workspace pointer file from raw bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(CliError::Workspace(
                "invalid workspace pointer: not UTF-8".to_owned(),
            ));
        };
        let Some(body) = text.strip_suffix('\n') else {
            return Err(CliError::Workspace(
                "invalid workspace pointer: missing final newline".to_owned(),
            ));
        };
        let mut format = None;
        let mut name = None;
        let mut repo = None;
        for line in body.split('\n') {
            let Some((key, value)) = line.split_once(" = ") else {
                return Err(CliError::Workspace(
                    "invalid workspace pointer entry".to_owned(),
                ));
            };
            let repeated = match key {
                "format" => {
                    if value != "1" {
                        return Err(CliError::Workspace(format!(
                            "unsupported workspace pointer format '{}'",
                            crate::display::escape(value.as_bytes())
                        )));
                    }
                    format.replace(1u64).is_some()
                }
                "name" => {
                    validate_workspace_name(value)?;
                    if value == View::DEFAULT_WORKSPACE {
                        return Err(CliError::Workspace(
                            "secondary workspace pointer cannot use the reserved name 'default'"
                                .to_owned(),
                        ));
                    }
                    name.replace(value.to_owned()).is_some()
                }
                "repo" => {
                    if value.is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(CliError::Workspace(
                            "invalid workspace pointer repository path".to_owned(),
                        ));
                    }
                    repo.replace(PathBuf::from(value)).is_some()
                }
                _ => {
                    return Err(CliError::Workspace(format!(
                        "unknown workspace pointer key '{}'",
                        crate::display::escape(key.as_bytes())
                    )));
                }
            };
            if repeated {
                return Err(CliError::Workspace(format!(
                    "duplicate workspace pointer key '{key}'"
                )));
            }
        }
        let _ = format.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing format".to_owned())
        })?;
        let name = name.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing name".to_owned())
        })?;
        let repo = repo.ok_or_else(|| {
            CliError::Workspace("invalid workspace pointer: missing repo".to_owned())
        })?;
        if !repo.is_absolute() {
            return Err(CliError::Workspace(
                "invalid workspace pointer: repo path must be absolute".to_owned(),
            ));
        }
        Ok(Self { name, repo })
    }
}

pub(super) fn read_workspace_pointer_from_file(
    path: &Path,
    mut file: File,
) -> Result<WorkspacePointer, CliError> {
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_WORKSPACE_POINTER_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(path, e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_WORKSPACE_POINTER_LEN {
        return Err(CliError::Workspace(
            "workspace pointer file exceeds maximum allowed length".to_owned(),
        ));
    }
    WorkspacePointer::parse(&bytes)
}
