//! Git branch upstream-tracking config helpers: validation, setting, clearing,
//! and renaming `[branch "<name>"]` sections in `.git/config`.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::git::binary::Git;
use crate::git::refs::valid_ref_name;

/// Stored `branch.<name>.remote` and `branch.<name>.merge` values from `.git/config`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BranchTrackingConfig {
    /// Configured `branch.<name>.remote` value, if present.
    pub remote: Option<String>,
    /// Configured `branch.<name>.merge` value, if present.
    pub merge: Option<String>,
}

impl BranchTrackingConfig {
    /// Returns `true` when neither `remote` nor `merge` is configured.
    pub fn is_empty(&self) -> bool {
        self.remote.is_none() && self.merge.is_none()
    }
}

/// A validated remote-tracking upstream target for a local Git branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpstream {
    /// Configured Git remote name (e.g. `origin`).
    pub remote: String,
    /// Value to store in `branch.<name>.merge` (e.g. `refs/heads/main`).
    pub merge: String,
    /// Short display form `<remote>/<branch>` (e.g. `origin/main`).
    pub display: String,
    /// Full local remote-tracking ref (e.g. `refs/remotes/origin/main`).
    pub full_ref: String,
}

/// Returns `true` when `<git_dir>/config` may contain any `[branch ...]` section.
///
/// Mirrors [`super::has_configured_branch_upstream`] so callers that clear or
/// rename branch config sections avoid spawning `git` when no `[branch ...]`
/// section exists.
fn has_any_branch_section(git_dir: &Path) -> bool {
    if let Ok(BoundedFile::Bytes(cfg)) =
        read_bounded(&git_dir.join("config"), crate::git::MAX_GIT_CONFIG_BYTES)
    {
        let lower = cfg.to_ascii_lowercase();
        if !lower.windows(b"[branch ".len()).any(|w| w == b"[branch ") {
            return false;
        }
    }
    true
}

/// Validates an upstream specification such as `origin/main` or
/// `refs/remotes/origin/main` against the repository's configured Git remotes
/// and locally fetched remote-tracking refs.
pub fn validate_upstream(git: &Git, upstream: &str) -> Result<ResolvedUpstream, CliError> {
    let trimmed = upstream.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(CliError::Branch(format!(
            "invalid upstream '{upstream}': expected '<remote>/<branch>' (for example 'origin/main')"
        )));
    }
    let stripped = trimmed.strip_prefix("refs/remotes/").unwrap_or(trimmed);

    let out = git.run(&[OsStr::new("remote")], b"")?;
    let remotes: Vec<&str> = std::str::from_utf8(&out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    // Match the longest configured remote prefix `<remote>/<branch>` so remote
    // names containing `/` are handled unambiguously.
    let mut best_match: Option<(&str, &str)> = None;
    for remote in &remotes {
        if let Some(rest) = stripped.strip_prefix(remote)
            && let Some(branch) = rest.strip_prefix('/')
            && !branch.is_empty()
            && best_match.is_none_or(|(prev, _)| remote.len() > prev.len())
        {
            best_match = Some((*remote, branch));
        }
    }

    let Some((remote, remote_branch)) = best_match else {
        if let Some((candidate_remote, _)) = stripped.split_once('/') {
            if candidate_remote.is_empty() {
                return Err(CliError::Branch(format!(
                    "invalid upstream '{upstream}': expected '<remote>/<branch>' (for example 'origin/main')"
                )));
            }
            return Err(CliError::Branch(format!(
                "remote '{candidate_remote}' is not configured in this Git repository; add it with 'git remote add {candidate_remote} <url>' or pass a configured '<remote>/<branch>'"
            )));
        }
        return Err(CliError::Branch(format!(
            "invalid upstream '{upstream}': expected '<remote>/<branch>' (for example 'origin/main')"
        )));
    };

    if remote_branch == "HEAD"
        || remote_branch == "@"
        || remote_branch.starts_with('-')
        || !valid_ref_name(format!("refs/heads/{remote_branch}").as_bytes())
    {
        return Err(CliError::Branch(format!(
            "invalid upstream branch name '{remote_branch}' in '{upstream}'"
        )));
    }

    let display = format!("{remote}/{remote_branch}");
    let full_ref = format!("refs/remotes/{remote}/{remote_branch}");
    if git
        .run(
            &[
                OsStr::new("show-ref"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(full_ref.as_str()),
            ],
            b"",
        )
        .is_err()
    {
        return Err(CliError::Branch(format!(
            "upstream ref '{display}' does not exist locally; run 'ord git fetch {remote}' first or check the branch name"
        )));
    }

    Ok(ResolvedUpstream {
        remote: remote.to_owned(),
        merge: format!("refs/heads/{remote_branch}"),
        display,
        full_ref,
    })
}

/// Writes `branch.<branch>.remote` and `branch.<branch>.merge` in the local
/// repository's `.git/config`.
pub fn set_branch_upstream(
    git: &Git,
    branch: &str,
    upstream: &ResolvedUpstream,
) -> Result<(), CliError> {
    let remote_key = format!("branch.{branch}.remote");
    let merge_key = format!("branch.{branch}.merge");
    git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new(remote_key.as_str()),
            OsStr::new(upstream.remote.as_str()),
        ],
        b"",
    )?;
    git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new(merge_key.as_str()),
            OsStr::new(upstream.merge.as_str()),
        ],
        b"",
    )?;
    Ok(())
}

/// Clears `branch.<branch>.remote` and `branch.<branch>.merge` from `.git/config`
/// and removes the `[branch "<branch>"]` section if no keys remain in it.
///
/// Returns `Ok(true)` if at least one tracking key was removed, or `Ok(false)`
/// if no tracking config was present.
pub fn clear_branch_upstream(git: &Git, branch: &str) -> Result<bool, CliError> {
    if !has_any_branch_section(git.common_dir()) {
        return Ok(false);
    }
    let remote_key = format!("branch.{branch}.remote");
    let merge_key = format!("branch.{branch}.merge");
    let removed_remote = unset_local_config_key(git, &remote_key)?;
    let removed_merge = unset_local_config_key(git, &merge_key)?;

    if (removed_remote || removed_merge) && !branch_section_has_keys(git, branch) {
        let section = format!("branch.{branch}");
        let _ = remove_local_section(git, &section)?;
    }

    Ok(removed_remote || removed_merge)
}

/// Migrates `[branch "<old_branch>"]` to `[branch "<new_branch>"]` in
/// `.git/config`.
///
/// When `remove_existing_new` is `true` (for example when `--force` overwrote
/// an existing `<new_branch>`), any existing `[branch "<new_branch>"]` section
/// is removed before renaming so stale tracking config is not left behind.
///
/// Returns `Ok(true)` when a `[branch "<old_branch>"]` section was renamed, or
/// `Ok(false)` when no `[branch "<old_branch>"]` section existed.
pub fn rename_branch_tracking_config(
    git: &Git,
    old_branch: &str,
    new_branch: &str,
    remove_existing_new: bool,
) -> Result<bool, CliError> {
    if !has_any_branch_section(git.common_dir()) {
        return Ok(false);
    }
    let old_section = format!("branch.{old_branch}");
    let new_section = format!("branch.{new_branch}");
    let has_old = branch_section_has_keys(git, old_branch);

    if remove_existing_new || has_old {
        let _ = remove_local_section(git, &new_section)?;
    }
    if !has_old {
        return Ok(false);
    }

    git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--rename-section"),
            OsStr::new(old_section.as_str()),
            OsStr::new(new_section.as_str()),
        ],
        b"",
    )?;
    Ok(true)
}

/// Reads `branch.<branch>.remote` and `branch.<branch>.merge` from local `.git/config`.
///
/// Preserves the zero-child-process fast path when `.git/config` has no `[branch ...]`
/// sections.
pub fn read_branch_tracking_config(
    git: &Git,
    branch: &str,
) -> Result<BranchTrackingConfig, CliError> {
    if !has_any_branch_section(git.common_dir()) {
        return Ok(BranchTrackingConfig::default());
    }
    let out = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--list"),
            OsStr::new("-z"),
        ],
        b"",
    )?;
    let mut cfg = BranchTrackingConfig::default();
    for entry in out.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(nl) = entry.iter().position(|&b| b == b'\n') else {
            continue;
        };
        let Some(name_bytes) = entry.get(..nl) else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("branch.") else {
            continue;
        };
        let Some((subsection, key)) = rest.rsplit_once('.') else {
            continue;
        };
        if subsection != branch {
            continue;
        }
        let Some(val_bytes) = entry.get(nl.saturating_add(1)..) else {
            continue;
        };
        let Ok(val) = std::str::from_utf8(val_bytes) else {
            continue;
        };
        if key == "remote" {
            cfg.remote = Some(val.to_owned());
        } else if key == "merge" {
            cfg.merge = Some(val.to_owned());
        }
    }
    Ok(cfg)
}

/// Restores `branch.<branch>.remote` and `branch.<branch>.merge` in local `.git/config`
/// to `config`. When `config.is_empty()`, clears both keys and removes the `[branch "<branch>"]`
/// section if no other keys remain.
pub fn restore_branch_tracking_config(
    git: &Git,
    branch: &str,
    config: &BranchTrackingConfig,
) -> Result<(), CliError> {
    if config.is_empty() {
        let _ = clear_branch_upstream(git, branch)?;
        return Ok(());
    }
    let remote_key = format!("branch.{branch}.remote");
    let merge_key = format!("branch.{branch}.merge");
    match config.remote.as_deref() {
        Some(remote) => {
            git.run(
                &[
                    OsStr::new("config"),
                    OsStr::new("--local"),
                    OsStr::new(remote_key.as_str()),
                    OsStr::new(remote),
                ],
                b"",
            )?;
        }
        None => {
            let _ = unset_local_config_key(git, &remote_key)?;
        }
    }
    match config.merge.as_deref() {
        Some(merge) => {
            git.run(
                &[
                    OsStr::new("config"),
                    OsStr::new("--local"),
                    OsStr::new(merge_key.as_str()),
                    OsStr::new(merge),
                ],
                b"",
            )?;
        }
        None => {
            let _ = unset_local_config_key(git, &merge_key)?;
        }
    }
    Ok(())
}

/// Lists sorted unique branch names that have `branch.<name>.remote` or
/// `branch.<name>.merge` configured in local `.git/config`.
///
/// Preserves the zero-child-process fast path when `.git/config` has no `[branch ...]`
/// sections.
pub fn list_configured_branch_tracking_sections(git: &Git) -> Result<Vec<String>, CliError> {
    if !has_any_branch_section(git.common_dir()) {
        return Ok(Vec::new());
    }
    let out = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--name-only"),
            OsStr::new("--list"),
            OsStr::new("-z"),
        ],
        b"",
    )?;
    let mut branches = BTreeSet::new();
    for entry in out.split(|&b| b == 0) {
        let Ok(name) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some(rest) = name.strip_prefix("branch.") else {
            continue;
        };
        let Some((subsection, key)) = rest.rsplit_once('.') else {
            continue;
        };
        if (key == "remote" || key == "merge") && !subsection.is_empty() {
            branches.insert(subsection.to_owned());
        }
    }
    Ok(branches.into_iter().collect())
}

fn unset_local_config_key(git: &Git, key: &str) -> Result<bool, CliError> {
    match git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--unset-all"),
            OsStr::new(key),
        ],
        b"",
    ) {
        Ok(_) => Ok(true),
        // Git exits with code 5 when trying to unset a key that does not exist.
        Err(CliError::Git {
            status: Some(5), ..
        }) => Ok(false),
        Err(err) => Err(err),
    }
}

fn remove_local_section(git: &Git, section: &str) -> Result<bool, CliError> {
    match git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--remove-section"),
            OsStr::new(section),
        ],
        b"",
    ) {
        Ok(_) => Ok(true),
        // Git exits with code 128 ("no such section") when the section is absent.
        Err(CliError::Git {
            status: Some(128),
            ref stderr,
            ..
        }) if stderr.to_ascii_lowercase().contains("no such section") => Ok(false),
        Err(err) => Err(err),
    }
}

fn branch_section_has_keys(git: &Git, branch: &str) -> bool {
    let Ok(out) = git.run(
        &[
            OsStr::new("config"),
            OsStr::new("--local"),
            OsStr::new("--name-only"),
            OsStr::new("--list"),
            OsStr::new("-z"),
        ],
        b"",
    ) else {
        return false;
    };
    out.split(|&b| b == 0).any(|entry| {
        let Ok(name) = std::str::from_utf8(entry) else {
            return false;
        };
        let Some(rest) = name.strip_prefix("branch.") else {
            return false;
        };
        let Some((subsection, _key)) = rest.rsplit_once('.') else {
            return false;
        };
        subsection == branch
    })
}
