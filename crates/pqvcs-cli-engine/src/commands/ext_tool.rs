//! Shared external tool launcher primitives for `ord resolve --tool` and
//! `ord diff --tool`.
//!
//! Provides private temporary directory creation (`0o700` dir, `0o600` files on
//! Unix), filename sanitization, PATH preset detection, and shell-free command
//! template tokenization and placeholder substitution.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::wc::portable::is_windows_reserved_device;

use crate::error::CliError;
pub use crate::repo::MERGETOOL_PRESET_NAMES as PRESET_NAMES;

/// Resolved command and arguments to spawn for an external tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// Executable program name or path.
    pub program: OsString,
    /// Arguments passed to the external tool.
    pub args: Vec<OsString>,
}

/// Private temporary directory that cleans itself up on drop.
#[derive(Debug)]
pub struct TempToolDir {
    path: PathBuf,
}

impl TempToolDir {
    /// Creates a unique private temporary directory (`0o700` on Unix) prefixed
    /// with `prefix` (for example `"ord-merge"` or `"ord-diff"`).
    pub fn create(prefix: &str) -> Result<Self, CliError> {
        let base_tmp = std::env::temp_dir();
        for _ in 0..16u8 {
            let mut nonce_bytes = [0u8; 16];
            getrandom::fill(&mut nonce_bytes).map_err(|err| {
                CliError::Resolve(format!(
                    "could not generate random bytes for temporary tool directory: {err}"
                ))
            })?;
            let nonce = hex::encode(nonce_bytes);
            let dir_name = format!("{prefix}-{}-{nonce}", std::process::id());
            let candidate = base_tmp.join(dir_name);
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(CliError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }
        Err(CliError::Resolve(
            "could not create a unique temporary directory for external tool".to_owned(),
        ))
    }

    /// Path to the temporary tool directory on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempToolDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

/// Creates a new private file (`0o600` on Unix) and writes `bytes`.
#[cfg(unix)]
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Creates a new file and writes `bytes`.
#[cfg(not(unix))]
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Extracts a safe ASCII alphanumeric file extension (up to 16 bytes) from a
/// repository-relative path so editors can apply syntax highlighting.
pub fn safe_extension(repo_path: &[u8]) -> Option<&str> {
    let leaf = repo_path.rsplit(|&b| b == b'/').next()?;
    let dot = leaf.iter().rposition(|&b| b == b'.')?;
    let ext = leaf.get(dot.checked_add(1)?..)?;
    if ext.is_empty()
        || ext.len() > 16
        || !ext.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    std::str::from_utf8(ext).ok()
}

/// Extracts a sanitized ASCII filename stem (up to 48 bytes) from a
/// repository-relative path so temporary files preserve file context in editor
/// tab titles without introducing unsafe path characters.
pub fn safe_stem(repo_path: &[u8]) -> Option<String> {
    let leaf = repo_path.rsplit(|&b| b == b'/').next()?;
    let raw_stem = match safe_extension(repo_path) {
        Some(_) => {
            let dot = leaf.iter().rposition(|&b| b == b'.')?;
            leaf.get(..dot)?
        }
        None => leaf,
    };

    let mut out = String::new();
    let mut prev_underscore = false;
    for &b in raw_stem {
        if out.len() >= 48 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            let is_underscore = b == b'_';
            if is_underscore && (out.is_empty() || prev_underscore) {
                continue;
            }
            out.push(char::from(b));
            prev_underscore = is_underscore;
        } else if !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty()
        || is_windows_reserved_device(raw_stem)
        || is_windows_reserved_device(out.as_bytes())
    {
        return None;
    }
    Some(out)
}

/// Formats a sanitized temporary filename such as `main.left.rs`.
pub fn temp_file_name(stem: Option<&str>, role: &str, ext: Option<&str>) -> String {
    match (stem, ext) {
        (Some(stem), Some(ext)) => format!("{stem}.{role}.{ext}"),
        (Some(stem), None) => format!("{stem}.{role}"),
        (None, Some(ext)) => format!("{role}.{ext}"),
        (None, None) => role.to_owned(),
    }
}

/// Searches `PATH` in order for the first installed preset from [`PRESET_NAMES`].
pub(crate) fn detect_installed_preset() -> Option<&'static str> {
    PRESET_NAMES
        .iter()
        .copied()
        .find(|&preset| crate::executable::find_on_path(OsStr::new(preset)).is_some())
}

/// Splits a command template into tokens without invoking a shell.
/// Supports single quotes, double quotes, and backslash escapes before quotes,
/// spaces, or backslashes (preserving Windows path separators like `C:\foo`).
pub(crate) fn tokenize_template(input: &str, env_var: &str) -> Result<Vec<String>, CliError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => match chars.peek().copied() {
                    Some('"' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                in_token = true;
                match chars.peek().copied() {
                    Some(next) if next.is_whitespace() || matches!(next, '"' | '\'' | '\\') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    _ => current.push('\\'),
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }

    if in_single || in_double {
        return Err(CliError::Resolve(format!(
            "unterminated quote in ${env_var}"
        )));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Replaces all matching placeholders in `token` using `replacements`.
pub fn substitute_placeholders(token: &str, replacements: &[(&str, &OsStr)]) -> (OsString, bool) {
    let mut out = OsString::new();
    let mut rest = token;
    let mut substituted = false;

    while !rest.is_empty() {
        let mut matched = false;
        for &(placeholder, value) in replacements {
            if let Some(after) = rest.strip_prefix(placeholder) {
                out.push(value);
                rest = after;
                substituted = true;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(ch) = rest.chars().next() {
                let mut buf = [0u8; 4];
                out.push(ch.encode_utf8(&mut buf));
                rest = rest.get(ch.len_utf8()..).unwrap_or("");
            } else {
                break;
            }
        }
    }

    (out, substituted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_installed_preset_finds_executable_preset_on_path() {
        let mut env = crate::test_env::EnvGuard::new();
        let empty = TempToolDir::create("ord-preset-empty").unwrap();
        env.set("PATH", empty.path());
        assert_eq!(detect_installed_preset(), None);

        let bin = TempToolDir::create("ord-preset-bin").unwrap();
        #[cfg(windows)]
        let fake_code = bin.path().join("code.cmd");
        #[cfg(not(windows))]
        let fake_code = bin.path().join("code");
        write_private_file(&fake_code, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_code, fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        env.set("PATHEXT", ".CMD;.EXE;.BAT");
        env.set("PATH", bin.path());

        assert_eq!(detect_installed_preset(), Some("code"));
    }

    #[cfg(windows)]
    #[test]
    fn detect_installed_preset_skips_extensionless_posix_shim_and_finds_cmd_on_windows() {
        let mut env = crate::test_env::EnvGuard::new();
        let bin = TempToolDir::create("ord-preset-win").unwrap();
        // Extensionless POSIX shim (like VS Code's `bin/code`) must be ignored on Windows.
        write_private_file(&bin.path().join("code"), b"#!/bin/sh\nexit 0\n").unwrap();

        env.set("PATH", bin.path());
        env.set("PATHEXT", ".CMD;.EXE;.BAT");
        assert_eq!(detect_installed_preset(), None);

        // Once `code.cmd` is present, preset detection finds `"code"`.
        write_private_file(&bin.path().join("code.cmd"), b"@echo off\r\n").unwrap();
        assert_eq!(detect_installed_preset(), Some("code"));
    }
}
