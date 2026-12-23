//! Delegation path-scope validation, enforcement, and formatting helpers for
//! `ord agent`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::identity::{
    delegation_covers, scope_covers_path, split_scope_patterns, DENY_PATTERN_PREFIX,
};
use pqvcs_kernel::record::{ActionRecord, ActionScope, ActionType, DelegationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DelegationError, KernelError};

use crate::display::escape;
use crate::error::CliError;
use crate::json::Json;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::tree::TreeCache;

/// Validates and normalizes a repository-relative path glob passed to `--scope`
/// or `--deny-path`. Rejects empty patterns, NUL bytes, leading `!`, absolute
/// paths, backslashes, empty segments, and `..` segments.
pub(crate) fn normalize_scope_pattern(raw: &str) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not contain NUL bytes",
        ));
    }
    if raw.starts_with('!') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not start with '!' (use --deny-path instead)",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must be repository-relative, not absolute",
        ));
    }
    if raw.contains('\\') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must use '/' separators",
        ));
    }
    let mut normalized = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain empty segments or trailing '/'",
            ));
        }
        if segment == ".." {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain '..'",
            ));
        }
        if segment == "." {
            continue;
        }
        normalized.push(segment);
    }
    if normalized.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    Ok(normalized.join("/").into_bytes())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

/// Builds the signed `DelegationScope.patterns` list from validated `--scope`
/// and `--deny-path` arguments. Defaults to `**` only when `--scope` is omitted.
pub(super) fn build_delegation_patterns(
    scopes: &[String],
    deny_paths: &[String],
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut patterns = Vec::new();
    if scopes.is_empty() {
        patterns.push(b"**".to_vec());
    } else {
        for raw in scopes {
            let pat = normalize_scope_pattern(raw)?;
            if !patterns.contains(&pat) {
                patterns.push(pat);
            }
        }
    }
    for raw in deny_paths {
        let pat = normalize_scope_pattern(raw)?;
        let mut deny = Vec::with_capacity(pat.len().saturating_add(1));
        deny.push(DENY_PATTERN_PREFIX);
        deny.extend_from_slice(&pat);
        if !patterns.contains(&deny) {
            patterns.push(deny);
        }
    }
    Ok(patterns)
}

/// Allow and deny pattern lists extracted from a delegation scope.
pub(super) type ScopePatterns = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Collects `(allow_patterns, deny_patterns)` for `repository` from a
/// [`DelegationRecord`], preserving order without duplicates.
pub(crate) fn delegation_scope_patterns(
    delegation: &DelegationRecord,
    repository: &[u8],
) -> ScopePatterns {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for scope in delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository)
    {
        let (a, d) = split_scope_patterns(&scope.patterns);
        for pat in a {
            let owned = pat.to_vec();
            if !allow.contains(&owned) {
                allow.push(owned);
            }
        }
        for pat in d {
            let owned = pat.to_vec();
            if !deny.contains(&owned) {
                deny.push(owned);
            }
        }
    }
    (allow, deny)
}

/// Returns the paths in `paths` that are not covered by any scope in
/// `delegation` for `repository` permitting `action_type`.
pub(crate) fn uncovered_paths(
    delegation: &DelegationRecord,
    repository: &[u8],
    action_type: ActionType,
    paths: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let matching_scopes: Vec<_> = delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository && s.actions.contains(&action_type))
        .collect();
    paths
        .iter()
        .filter(|path| !matching_scopes.iter().any(|s| scope_covers_path(s, path)))
        .cloned()
        .collect()
}

/// Enforces `pqvcs_kernel::identity::delegation_covers` for an agent signer
/// before minting a warrant or recording a snapshot. Fails closed with
/// [`CliError::AgentScopeViolation`] when any path is outside scope.
pub(crate) fn enforce_agent_scope(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
) -> Result<(), CliError> {
    let Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Ok(());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: key.key_id(),
        device: delegation_record.workload.clone(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: paths.to_vec(),
        },
        base: None,
        inputs: Vec::new(),
        outputs: Vec::new(),
        intent: None,
        client_time: now,
    };
    match delegation_covers(&delegation_record, &action, now) {
        Ok(()) => Ok(()),
        Err(DelegationError::OutsideWindow) => Err(CliError::AgentWindow),
        Err(DelegationError::NotCovered { reason: "paths" }) => {
            let rejected = uncovered_paths(
                &delegation_record,
                &repo.config().repository,
                ActionType::Land,
                paths,
            );
            let (allow, deny) =
                delegation_scope_patterns(&delegation_record, &repo.config().repository);
            Err(CliError::AgentScopeViolation {
                paths: rejected.iter().map(|p| escape(p)).collect(),
                allow_patterns: allow.iter().map(|p| escape(p)).collect(),
                deny_patterns: deny.iter().map(|p| escape(p)).collect(),
            })
        }
        Err(err) => Err(KernelError::Delegation(err).into()),
    }
}

/// Enforces the active agent delegation's path scope against the working-copy
/// diff between the current indexed view and `new_view`.
pub(super) fn enforce_view_diff_scope(
    repo: &Repo,
    idx: &OpIndex,
    agent: &Signer,
    new_view: &View,
) -> Result<(), CliError> {
    let mut changed_paths = BTreeSet::new();
    if let Some(before_view_id) = idx.current_view() {
        let before_view =
            View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
        let before_change = Change::decode(
            &repo
                .store()
                .get(before_view.working_copy(repo.workspace())?)?,
        )
        .map_err(KernelError::from)?;
        let after_change =
            Change::decode(&repo.store().get(new_view.working_copy(repo.workspace())?)?)
                .map_err(KernelError::from)?;
        let mut tree_cache = TreeCache::new(repo.store());
        tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    }
    let paths: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    enforce_agent_scope(repo, agent, &paths, SystemClock.now())
}

/// Appends `"scope"` and `"deny_paths"` JSON fields for `ord agent show --json`.
pub(super) fn append_scope_json(
    members: &mut Vec<(&'static str, Json)>,
    scope_patterns: Option<&ScopePatterns>,
) {
    let (allow_json, deny_json) = match scope_patterns {
        Some((allow, deny)) => (
            allow.iter().map(|p| Json::text(escape(p))).collect(),
            deny.iter().map(|p| Json::text(escape(p))).collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    members.push(("scope", Json::Array(allow_json)));
    members.push(("deny_paths", Json::Array(deny_json)));
}

/// Writes formatted `scope:` and `deny:` lines for `ord agent show`.
pub(super) fn write_scope_lines(
    out: &mut String,
    scope_patterns: Option<&ScopePatterns>,
    style: Style,
) {
    match scope_patterns {
        Some((allow, deny)) => {
            let allow_text = if allow.is_empty() {
                style.dim("(none)")
            } else {
                allow
                    .iter()
                    .map(|p| escape(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let deny_text = if deny.is_empty() {
                style.dim("(none)")
            } else {
                deny.iter()
                    .map(|p| escape(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(out, "{}      {allow_text}", style.header("scope:"));
            let _ = writeln!(out, "{}       {deny_text}", style.header("deny:"));
        }
        None => {
            let _ = writeln!(
                out,
                "{}      {}",
                style.header("scope:"),
                style.dim("(scope unknown)")
            );
        }
    }
}
