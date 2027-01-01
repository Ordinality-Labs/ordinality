//! Git repository discovery path comparison, including the Windows AppContainer
//! fallback when `fs::canonicalize` fails with `PermissionDenied`.

use std::fs;
#[cfg(windows)]
use std::io;
use std::path::Path;

use pqvcs_cli_core::error::CliError;

#[cfg(windows)]
use super::strip_windows_verbatim_prefix;

pub(super) fn check_discovered_git_dir(expected: &Path, discovered: &Path) -> Result<(), CliError> {
    let matches = match (fs::canonicalize(expected), fs::canonicalize(discovered)) {
        (Ok(expected), Ok(actual)) => actual == expected,
        #[cfg(windows)]
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
            windows_paths_match_fallback(expected, discovered)
        }
        (Err(_), _) => {
            return Err(CliError::NotColocatable(
                "expected local .git directory could not be resolved",
            ));
        }
        (Ok(_), Err(_)) => {
            return Err(CliError::GitData(
                "discovered Git directory could not be resolved",
            ));
        }
    };
    if !matches {
        return Err(CliError::NotColocatable(
            "Git discovered a repository outside the local .git directory",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn windows_paths_match_fallback(expected: &Path, actual: &Path) -> bool {
    use std::os::windows::fs::MetadataExt as _;

    let normalize = |p: &Path| -> Option<String> {
        let abs = std::path::absolute(p).ok()?;
        let stripped = strip_windows_verbatim_prefix(&abs);
        let mut s = stripped
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        Some(s)
    };
    if let (Some(a), Some(b)) = (normalize(expected), normalize(actual))
        && a == b
    {
        return true;
    }
    // Fall back to comparing normalized file names and timestamps when 8.3
    // short names (e.g. `RUNNER~1` vs `runneradmin`) differ inside AppContainer.
    if let (Ok(m1), Ok(m2)) = (fs::metadata(expected), fs::metadata(actual))
        && m1.is_dir()
        && m2.is_dir()
        && m1.creation_time() == m2.creation_time()
        && m1.last_write_time() == m2.last_write_time()
        && expected
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            == actual
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
    {
        return true;
    }
    false
}
