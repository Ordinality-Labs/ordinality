//! Resolution of `--ignore-rev`, `--ignore-revs-file`, and `blame.ignoreRevsFile`
//! for `ord blame` / `ord file annotate`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{LayeredPreferences, PrefKey};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::log::Listing;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;

/// Parses a Git-compatible ignore-revs file (e.g. `.git-blame-ignore-revs`),
/// stripping `#` comments and blank lines.
pub(super) fn parse_ignore_revs_content(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|raw| {
            let without_comment = raw.split('#').next().unwrap_or("");
            let trimmed = without_comment.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        })
        .collect()
}

/// Resolves all revisions to ignore from CLI `--ignore-rev` flags, CLI
/// `--ignore-revs-file`, and the `blame.ignoreRevsFile` repository preference.
///
/// Passing `--ignore-revs-file ""` disables any configured `blame.ignoreRevsFile`
/// for this invocation.
pub(super) fn resolve_ignore_revs<S: ObjectStore>(
    repo: &Repo,
    idx: &OpIndex,
    listing: &mut Listing<'_, S>,
    prefs: &LayeredPreferences,
    work_dir: &Path,
    cli_ignore_revs: &[String],
    cli_ignore_revs_file: Option<&Path>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut specs: Vec<String> = Vec::with_capacity(cli_ignore_revs.len());
    for raw in cli_ignore_revs {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            specs.push(trimmed.to_owned());
        }
    }

    let effective_file: Option<PathBuf> = match cli_ignore_revs_file {
        Some(path) if path.as_os_str().is_empty() => None,
        Some(path) => Some(if path.is_absolute() {
            path.to_path_buf()
        } else {
            work_dir.join(path)
        }),
        None => prefs
            .configured_get(&PrefKey::BlameIgnoreRevsFile)
            .and_then(|(val, _)| {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let p = Path::new(trimmed);
                    Some(if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        repo.root().join(p)
                    })
                }
            }),
    };

    if let Some(file_path) = effective_file {
        let content = fs::read_to_string(&file_path)
            .map_err(|source| CliError::io(file_path.clone(), source))?;
        specs.extend(parse_ignore_revs_content(&content));
    }

    if specs.is_empty() {
        return Ok(HashSet::new());
    }

    let mut ignored = HashSet::with_capacity(specs.len());
    for spec in specs {
        match revset::resolve(repo, idx, &spec) {
            Ok(id) => {
                ignored.insert(id);
            }
            Err(revset_err) => {
                if let Some(git_rev) = resolve_git_commit_sha(listing, &spec)? {
                    ignored.insert(git_rev);
                } else {
                    return Err(revset_err);
                }
            }
        }
    }

    Ok(ignored)
}

/// Resolves a full or unique-prefix hexadecimal Git commit SHA using the
/// repository's read-only Git correspondence mapping.
fn resolve_git_commit_sha<S: ObjectStore>(
    listing: &mut Listing<'_, S>,
    spec: &str,
) -> Result<Option<ObjectId>, CliError> {
    if spec.len() < 4 || spec.len() > 64 || !spec.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let needle = spec.to_ascii_lowercase();
    let mapping = listing.ensure_git_mapping()?;
    let mut matched: Option<ObjectId> = None;
    for (git_id, rev_id) in mapping.commits() {
        let git_hex = hex::encode(git_id.bytes());
        if git_hex == needle {
            return Ok(Some(rev_id.clone()));
        }
        if git_hex.starts_with(&needle) {
            if let Some(prev) = &matched
                && prev != rev_id
            {
                return Err(CliError::InvalidUsage(format!(
                    "ambiguous Git commit SHA prefix '{spec}' in ignore-revs"
                )));
            }
            matched = Some(rev_id.clone());
        }
    }
    Ok(matched)
}
