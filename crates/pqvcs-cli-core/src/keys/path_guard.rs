use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::CliError;

/// Resolves `path` (relative to `base` if not absolute) by canonicalizing its
/// deepest existing ancestor and replaying any non-existent trailing components.
pub(super) fn resolve_path(path: &Path, base: &Path) -> Result<PathBuf, CliError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut comps = abs.components();
    let mut tail = Vec::new();
    let mut resolved = loop {
        let cur = comps.as_path();
        match fs::canonicalize(cur) {
            Ok(canon) => break canon,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(comp) = comps.next_back() else {
                    return Ok(normalize_lexical(&abs));
                };
                tail.push(comp);
            }
            Err(source) => return Err(CliError::io(cur, source)),
        }
    };
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => resolved.push(part),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(super) fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut c_iter = candidate.components();
        for r_comp in root.components() {
            let Some(c_comp) = c_iter.next() else {
                return false;
            };
            if c_comp.as_os_str().to_string_lossy().to_lowercase()
                != r_comp.as_os_str().to_string_lossy().to_lowercase()
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(root)
    }
}
