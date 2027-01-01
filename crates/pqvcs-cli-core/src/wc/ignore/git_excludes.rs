//! Parsing of Git's `core.excludesFile` configuration across system, XDG,
//! user, and repository-local config files.

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};

use crate::git_config_parse::{
    logical_lines, split_key_value, strip_comment, unquote, worktree_config_enabled,
};
use crate::wc::MAX_GIT_CONFIG_BYTES;

/// What Git's configuration says about `core.excludesFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExcludesSetting {
    /// An empty value: Git reads no exclude file.
    Off,
    /// The file the value names.
    File(PathBuf),
}

/// The file `core.excludesFile` names: the value Git's configuration files
/// set, or Git's default when none does.
#[cfg(test)]
pub(super) fn user_excludes_file(root: &Path) -> Option<PathBuf> {
    let git_dirs = crate::git_dirs::resolve_git_dirs(root).ok();
    user_excludes_file_with_dirs(git_dirs.as_ref())
}

/// The file `core.excludesFile` names, using pre-resolved Git directories when
/// available.
pub(super) fn user_excludes_file_with_dirs(
    git_dirs: Option<&crate::git_dirs::ResolvedGitDirs>,
) -> Option<PathBuf> {
    match configured_excludes_file_with_dirs(git_dirs) {
        Some(ExcludesSetting::File(path)) => Some(path),
        Some(ExcludesSetting::Off) => None,
        None => default_excludes_file(),
    }
}

/// `shortcut: core.excludesFile is parsed from the Git configuration files
/// here rather than through git/config.rs, which needs a Git and so may start
/// a process, and a Snapshot that changes nothing must start none. The cost is
/// that only this key is read and that include.path and includeIf are not
/// followed, so a value set in an included file is missed; and a value that
/// `git -c` or GIT_CONFIG_* options would override is not seen.`
///
/// The last `core.excludesFile` set, later files winning as Git orders them.
#[cfg(test)]
pub(super) fn configured_excludes_file(root: &Path) -> Option<ExcludesSetting> {
    let git_dirs = crate::git_dirs::resolve_git_dirs(root).ok();
    configured_excludes_file_with_dirs(git_dirs.as_ref())
}

fn configured_excludes_file_with_dirs(
    git_dirs: Option<&crate::git_dirs::ResolvedGitDirs>,
) -> Option<ExcludesSetting> {
    let mut value = None;
    let files = config_files(git_dirs);
    let repo_config_path = git_dirs.map(crate::git_dirs::ResolvedGitDirs::config_path);
    let mut load_worktree_config = false;
    for (file, follow_symlinks) in &files {
        let read = if *follow_symlinks {
            read_bounded_following_symlinks(file, MAX_GIT_CONFIG_BYTES)
        } else {
            read_bounded(file, MAX_GIT_CONFIG_BYTES)
        };
        let Ok(BoundedFile::Bytes(contents)) = read else {
            continue;
        };
        if let Some(setting) = excludes_value(&contents) {
            value = Some(setting);
        }
        if repo_config_path.as_deref() == Some(file.as_path()) && worktree_config_enabled(&contents)
        {
            load_worktree_config = true;
        }
    }
    if load_worktree_config
        && let Some(git_dirs) = git_dirs
        && let Ok(BoundedFile::Bytes(contents)) =
            read_bounded(&git_dirs.worktree_config_path(), MAX_GIT_CONFIG_BYTES)
        && let Some(setting) = excludes_value(&contents)
    {
        value = Some(setting);
    }
    value
}

/// Git's configuration files in the order it reads them, so that a value in a
/// later file overrides an earlier one. A file that is missing, as most of
/// them are, contributes nothing.
///
/// The boolean indicates whether symlinks are followed: system and user-level
/// global config files may be symlinks (for example, managed dotfiles), while
/// the repository-local `.git/config` is untrusted and must not follow symlinks.
fn config_files(git_dirs: Option<&crate::git_dirs::ResolvedGitDirs>) -> Vec<(PathBuf, bool)> {
    let mut files = Vec::new();
    // Ignore `GIT_CONFIG_SYSTEM` and `GIT_CONFIG_GLOBAL` to match
    // `REMOVED_ENVIRONMENT` in `git/binary.rs`.
    if crate::env::var_os("GIT_CONFIG_NOSYSTEM").is_none() {
        files.extend(system_config_file().map(|path| (path, true)));
    }
    if let Some(dir) = xdg_config_dir() {
        files.push((dir.join("git").join("config"), true));
    }
    if let Some(home) = home_dir() {
        files.push((home.join(".gitconfig"), true));
    }
    if let Some(git_dirs) = git_dirs {
        files.push((git_dirs.config_path(), false));
    }
    files
}

/// Git's system-wide configuration file.
#[cfg(windows)]
pub(super) fn system_config_file() -> Option<PathBuf> {
    crate::env::var_os("PROGRAMDATA")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("Git").join("config"))
}

/// Git's system-wide configuration file.
#[cfg(not(windows))]
pub(super) fn system_config_file() -> Option<PathBuf> {
    Some(PathBuf::from("/etc/gitconfig"))
}

/// `$XDG_CONFIG_HOME`, when set to a non-empty value.
fn xdg_config_home() -> Option<PathBuf> {
    crate::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// `$XDG_CONFIG_HOME`, or `~/.config` when it is not set, as Git falls back.
fn xdg_config_dir() -> Option<PathBuf> {
    xdg_config_home().or_else(|| home_dir().map(|home| home.join(".config")))
}

/// The user's home directory as Git finds it: `HOME`, else `USERPROFILE`.
fn home_dir() -> Option<PathBuf> {
    crate::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| crate::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

/// Git's default exclude file: `$XDG_CONFIG_HOME/git/ignore`, else
/// `~/.config/git/ignore`.
pub(super) fn default_excludes_file() -> Option<PathBuf> {
    xdg_config_dir().map(|dir| dir.join("git").join("ignore"))
}

/// The `core.excludesFile` value in one Git configuration file, if it sets it.
fn excludes_value(contents: &[u8]) -> Option<ExcludesSetting> {
    let text = String::from_utf8_lossy(contents);
    let mut section = String::new();
    let mut found = None;
    for line in logical_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            // Only a plain `[core]` holds this key: `[core "sub"]` holds
            // `core.sub.*` ones instead.
            let name = rest.split(']').next().unwrap_or_default().trim();
            section = if name.is_empty() || name.contains(char::is_whitespace) {
                String::new()
            } else {
                name.to_ascii_lowercase()
            };
            continue;
        }
        if section != "core" {
            continue;
        }
        let (key, value) = split_key_value(line);
        if !key.eq_ignore_ascii_case("excludesFile") {
            continue;
        }
        let value = unquote(strip_comment(value.unwrap_or_default()).trim());
        found = Some(if value.is_empty() {
            ExcludesSetting::Off
        } else {
            ExcludesSetting::File(expand_tilde(&value))
        });
    }
    found
}

/// An absolute path for a configured one, with a leading `~` made the user's
/// home directory.
fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    match rest {
        Some(rest) => home_dir().map_or_else(|| PathBuf::from(value), |home| home.join(rest)),
        None => PathBuf::from(value),
    }
}

#[cfg(test)]
mod tests;
