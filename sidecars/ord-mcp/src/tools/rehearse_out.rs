//! Rehearsal `out` argument validation and `--read-only` schema projection.

use std::fs;
use std::io;
use std::path::{Component, Path};

use serde_json::Value;

use crate::client::{ClientError, EnvelopeError};
use crate::protocol::ToolDefinition;

use super::ToolArgsError;

/// Removes file-writing `out` schema metadata from read-only rehearsal tools when `--read-only` is active.
pub(super) fn project_read_only_tool(tool: &mut ToolDefinition) {
    match tool.name.as_str() {
        "ord_rehearse_pairs" => {
            tool.description = "Rehearse pairwise merges of local candidates onto a base in an in-memory overlay (`ord rehearse pairs --json`).".to_owned();
        }
        "ord_rehearse_plan" => {
            tool.description =
                "Compute a read-only merge rehearsal wave plan (`ord rehearse plan --json`)."
                    .to_owned();
        }
        _ => return,
    }
    if let Some(props) = tool
        .input_schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        props.remove("out");
    }
}

fn is_ord_component(seg: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        seg.to_string_lossy().eq_ignore_ascii_case(".ord")
    } else {
        seg == ".ord"
    }
}

fn path_contains_ord_component(path: &Path) -> bool {
    path.components()
        .any(|comp| matches!(comp, Component::Normal(seg) if is_ord_component(seg)))
}

fn collect_relative_components(raw: &str) -> Result<Vec<&std::ffi::OsStr>, String> {
    if raw.is_empty() {
        return Err("`out` must be a non-empty string".to_owned());
    }
    if raw.contains('\0') {
        return Err("`out` must not contain NUL bytes".to_owned());
    }
    let path = Path::new(raw);
    if path.is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(
            "`out` must be a repository-relative path (absolute paths are not allowed)".to_owned(),
        );
    }
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(
                    "`out` must be a repository-relative path (absolute paths are not allowed)"
                        .to_owned(),
                );
            }
            Component::ParentDir => {
                return Err(
                    "`out` must stay within the active repository root (`..` traversal is not allowed)"
                        .to_owned(),
                );
            }
            Component::CurDir => {}
            Component::Normal(seg) => normals.push(seg),
        }
    }
    if normals.is_empty() {
        return Err("`out` must name a file path inside the active repository root".to_owned());
    }
    Ok(normals)
}

pub(super) fn validate_rehearse_out_arg(raw: &str) -> Result<(), ToolArgsError> {
    collect_relative_components(raw)
        .map(|_| ())
        .map_err(ToolArgsError::InvalidParams)
}

/// Validates that a rehearsal `out` path stays inside `repo_dir` (rejecting absolute paths,
/// `..` traversal, escaping or dangling symlinks, existing directories, and `.ord/` targets).
pub(super) fn validate_rehearse_out_in_repo(
    repo_dir: &Path,
    raw: &str,
    command: &str,
) -> Result<(), ClientError> {
    let invalid = |message: String| {
        ClientError::Envelope {
        command: command.to_owned(),
        error: EnvelopeError {
            kind: "invalid_path".to_owned(),
            message,
            hint: Some(
                "pass a repository-relative `out` path inside the active repository root and outside `.ord/`"
                    .to_owned(),
            ),
        },
    }
    };

    let normals = collect_relative_components(raw).map_err(&invalid)?;
    if normals.iter().any(|seg| is_ord_component(seg)) {
        return Err(invalid(format!(
            "refusing to write rehearsal output inside `.ord/` metadata directory: `{raw}`"
        )));
    }

    let canon_repo = fs::canonicalize(repo_dir).map_err(|err| {
        invalid(format!(
            "failed to resolve active repository root `{}`: {err}",
            repo_dir.display()
        ))
    })?;
    let canon_ord_dir = canon_repo.join(".ord");

    let mut current = canon_repo.clone();
    for (idx, seg) in normals.iter().enumerate() {
        let is_last = idx + 1 == normals.len();
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = fs::canonicalize(&current).map_err(|err| {
                        invalid(format!(
                            "`out` path `{raw}` traverses an unresolvable symlink: {err}"
                        ))
                    })?;
                    if !target.starts_with(&canon_repo) {
                        return Err(invalid(format!(
                            "`out` path `{raw}` resolves outside the active repository root via symlink"
                        )));
                    }
                    if target.starts_with(&canon_ord_dir)
                        || target
                            .strip_prefix(&canon_repo)
                            .is_ok_and(path_contains_ord_component)
                    {
                        return Err(invalid(format!(
                            "refusing to write rehearsal output inside `.ord/` metadata directory: `{raw}`"
                        )));
                    }
                    if is_last && fs::metadata(&target).is_ok_and(|m| m.is_dir()) {
                        return Err(invalid(format!("`out` path `{raw}` is a directory")));
                    }
                    current = target;
                } else if is_last && meta.is_dir() {
                    return Err(invalid(format!("`out` path `{raw}` is a directory")));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(invalid(format!(
                    "failed to inspect `out` path `{raw}`: {err}"
                )));
            }
        }
    }

    Ok(())
}
