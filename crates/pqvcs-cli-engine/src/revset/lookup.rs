//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, HashMap};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;

use super::alias_source;
use super::{MAX_CANDIDATES, MIN_CHANGE_PREFIX, MIN_REVISION_PREFIX};

/// One parent-selection suffix step parsed from a single-revision expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParentStep {
    /// Walk `Change.parents.first()` this many times (`-` or `~N`).
    First(usize),
    /// Select the 1-indexed parent `Change.parents[n - 1]` (`^` or `^N`).
    Nth(usize),
}

/// Resolves `@`, `tag:<name>`, `remote:<name>`, `refs/remotes/<name>`, or an
/// exact local branch, tag, or remote-tracking branch name.
/// When a local branch collides with a tag or remote-tracking ref, the local
/// branch takes precedence; `tag:<name>`, `remote:<name>`, and
/// `refs/remotes/<name>` disambiguate explicitly.
pub(super) fn resolve_exact_base(
    workspace_name: &[u8],
    view: Option<&View>,
    remotes: &mut alias_source::RemoteBranchSource<'_>,
    name: &str,
) -> Result<Option<ObjectId>, CliError> {
    if let Some(remote_name) = name
        .strip_prefix("remote:")
        .or_else(|| name.strip_prefix("refs/remotes/"))
    {
        return Ok(remotes.get_or_load()?.get(remote_name.as_bytes()).cloned());
    }
    if let Some(view) = view {
        if name == "@" {
            return Ok(view.workspace(workspace_name).cloned());
        }
        if let Some(tag_name) = name.strip_prefix("tag:") {
            return Ok(view.tag(tag_name.as_bytes()).cloned());
        }
        if let Some(rev) = view
            .branch(name.as_bytes())
            .or_else(|| view.tag(name.as_bytes()))
        {
            return Ok(Some(rev.clone()));
        }
        if let Some(ws_name) = name.strip_suffix('@')
            && !ws_name.is_empty()
        {
            return Ok(view.workspace(ws_name.as_bytes()).cloned());
        }
    }
    Ok(remotes.get_or_load()?.get(name.as_bytes()).cloned())
}

/// Strips a trailing `~N` offset with `N >= 1` (ASCII digits only).
pub(super) fn strip_tilde_offset(expr: &str) -> Option<(&str, usize)> {
    let (prefix, digits) = expr.rsplit_once('~')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count: usize = digits.parse().ok()?;
    (count > 0).then_some((prefix, count))
}

/// Strips a trailing `^` (parent 1) or `^N` offset with `N >= 1` (ASCII digits only).
pub(super) fn strip_caret_offset(expr: &str) -> Option<(&str, usize)> {
    if let Some(prefix) = expr.strip_suffix('^') {
        return Some((prefix, 1));
    }
    let (prefix, digits) = expr.rsplit_once('^')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let parent_idx: usize = digits.parse().ok()?;
    (parent_idx > 0).then_some((prefix, parent_idx))
}

/// Resolves a `run:<prefix>`, Change_ID, or Revision prefix base.
pub(super) fn resolve_prefix_base(
    store: &dyn ObjectStore,
    hash: HashAlgorithm,
    idx: &OpIndex,
    view: Option<&View>,
    base: &str,
    full_expr: &str,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    if let Some(run_spec) = base.strip_prefix("run:") {
        return by_run_prefix(store, idx, run_spec, full_expr);
    }
    if let Some(nibbles) = ChangeId::parse_prefix(base) {
        if nibbles.len() >= MIN_CHANGE_PREFIX {
            return by_change_prefix(store, idx, view, base, full_expr, &nibbles, cache);
        }
    } else if let Some(digits) = revision_digits(hash, base) {
        return by_revision_prefix(idx, view, base, full_expr, digits);
    }
    Err(CliError::UnknownRevision(full_expr.to_owned()))
}

/// Resolves `run:<prefix>` to the run's after-run working-copy Revision, or
/// `run:<prefix>:before` to its pre-run working-copy Revision.
pub(super) fn by_run_prefix(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    run_spec: &str,
    full_expr: &str,
) -> Result<ObjectId, CliError> {
    let (prefix, before) = match run_spec.strip_suffix(":before") {
        Some(prefix) => (prefix, true),
        None => (run_spec, false),
    };
    let start = crate::ops::resolve_run(idx, prefix)?;
    let view_id = if before {
        start
            .input_view
            .as_ref()
            .ok_or_else(|| CliError::UnknownRevision(full_expr.to_owned()))?
    } else {
        let end = crate::ops::run_end(idx, start);
        &end.output_view
    };
    let bytes = store.get(view_id)?;
    let view = View::decode(&bytes).map_err(KernelError::from)?;
    Ok(view.default_working_copy().clone())
}

/// Applies parent steps (stored in reverse right-to-left strip order) starting
/// from `start`.
pub(super) fn walk_parents(
    store: &dyn ObjectStore,
    mut current: ObjectId,
    reversed_steps: &[ParentStep],
    expr: &str,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    for &step in reversed_steps.iter().rev() {
        match step {
            ParentStep::First(count) => {
                for _ in 0..count {
                    current = load_change_cached(store, &current, cache)?
                        .parents
                        .first()
                        .cloned()
                        .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                }
            }
            ParentStep::Nth(parent_idx) => {
                let zero_idx = parent_idx
                    .checked_sub(1)
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
                current = load_change_cached(store, &current, cache)?
                    .parents
                    .get(zero_idx)
                    .cloned()
                    .ok_or_else(|| CliError::UnknownRevision(expr.to_owned()))?;
            }
        }
    }
    Ok(current)
}

/// The hex digits of a Revision prefix, or `None` if `expr` isn't one.
pub(super) fn revision_digits(hash: HashAlgorithm, expr: &str) -> Option<&str> {
    let name = hash.name();
    let digits = match expr.split_once(':') {
        Some((n, d)) if n == name => d,
        Some(_) => return None,
        None => expr,
    };
    let is_hex = digits
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (is_hex && digits.len() >= MIN_REVISION_PREFIX).then_some(digits)
}

pub(super) fn by_revision_prefix(
    idx: &OpIndex,
    view: Option<&View>,
    prefix: &str,
    full_expr: &str,
    digits: &str,
) -> Result<ObjectId, CliError> {
    // Include any unindexed workspace working copies.
    let extra = view.into_iter().flat_map(View::all_working_copies);
    let extra_wcs = extra.filter_map(|(_, w)| (!idx.revisions().contains(w)).then_some(w));
    let matches: Vec<&ObjectId> = idx
        .revisions()
        .iter()
        .chain(extra_wcs)
        .filter(|r| hex::encode(r.digest()).starts_with(digits))
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|r| r.render())
                .collect(),
        }),
    }
}

pub(super) fn by_change_prefix(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: Option<&View>,
    prefix: &str,
    full_expr: &str,
    nibbles: &[u8],
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<ObjectId, CliError> {
    // Each matching Change_ID with its latest Revision, in first-seen order.
    // Include any unindexed workspace working copies.
    let extra = view.into_iter().flat_map(View::all_working_copies);
    let extra_wcs = extra.filter_map(|(_, w)| (!idx.revisions().contains(w)).then_some(w));
    let mut found: Vec<(ChangeId, ObjectId)> = Vec::new();
    for rev in idx.revisions().iter().chain(extra_wcs) {
        let id = load_change_cached(store, rev, cache)?.id;
        let digits = id.0.iter().flat_map(|b| [b >> 4, b & 0x0f]);
        if !digits.zip(nibbles).all(|(a, b)| a == *b) {
            continue;
        }
        match found.iter_mut().find(|(c, _)| *c == id) {
            Some(entry) => entry.1 = rev.clone(),
            None => found.push((id, rev.clone())),
        }
    }
    match found.as_slice() {
        [(_, latest)] => Ok(latest.clone()),
        [] => Err(CliError::UnknownRevision(full_expr.to_owned())),
        many => Err(CliError::AmbiguousRevision {
            prefix: prefix.to_owned(),
            candidates: many
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(c, _)| c.render())
                .collect(),
        }),
    }
}

/// The current View, from the store, or `None` for an empty Operation_Log.
pub(super) fn current_view_from(
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<Option<View>, CliError> {
    let Some(id) = idx.current_view() else {
        return Ok(None);
    };
    let bytes = store.get(id)?;
    Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
}

pub(super) fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &'a mut HashMap<ObjectId, Change>,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let bytes = store.get(id)?;
        let change = Change::decode(&bytes).map_err(KernelError::from)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| KernelError::NotFound(id.clone()).into())
}

/// Remote-tracking refs from the latest `GitSyncRecord`, mapped to Revisions.
pub fn current_remote_branches(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<BTreeMap<Vec<u8>, ObjectId>, CliError> {
    pqvcs_cli_bridge_api::current_remote_branches(repo, store, idx)
}

/// Parses a repository-relative path string for `files(path)` and
/// `diff_contains(..., path)` into path components.
///
/// Both `/` and `\` are treated as path separators across platforms so
/// Windows-style relative paths work consistently in revset queries.
/// Literal backslashes in filenames are not supported (matching prior
/// rejection of `\`). Absolute paths (leading `/` or `\`), Windows
/// drive-letter prefixes (such as `C:\...` or `C:...`), empty paths, and
/// `..` traversal components are rejected.
pub(super) fn parse_revset_path(raw: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let trimmed = raw.trim();
    let invalid = || {
        CliError::InvalidRevset(format!(
            "invalid path '{}' in files(...)",
            escape(trimmed.as_bytes())
        ))
    };
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || has_windows_drive_prefix(trimmed)
    {
        return Err(invalid());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for comp in trimmed.split(['/', '\\']) {
        match comp {
            "" | "." => continue,
            ".." => return Err(invalid()),
            other => parts.push(other.as_bytes().to_vec()),
        }
    }
    if parts.is_empty() {
        return Err(invalid());
    }
    Ok(parts)
}

pub(super) fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(drive), Some(b':')) if drive.is_ascii_alphabetic()
    )
}
