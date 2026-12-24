//! Delegation path-scope validation, enforcement, and formatting helpers for
//! `ord agent`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::identity::DENY_PATTERN_PREFIX;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::Style;
use crate::wc::tree::TreeCache;

pub(crate) use crate::ops::{delegation_scope_patterns, enforce_agent_scope, uncovered_paths};
pub(crate) use crate::prefs::normalize_scope_pattern;
pub(super) use pqvcs_cli_core::ops::take_reported_scope_violation;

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
        let before_wc = repo.workspace_working_copy(&before_view)?;
        let after_wc = repo.workspace_working_copy(new_view)?;
        let before_change =
            Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
        let after_change =
            Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;
        let mut tree_cache = TreeCache::new(repo.store());
        tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    }
    let paths: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    pqvcs_cli_core::ops::enforce_agent_scope_unrecorded(repo, agent, &paths, SystemClock.now())
}

/// Streams `"scope"` and `"deny_paths"` JSON fields for `ord agent show --json`.
pub(super) fn write_scope_json<S: crate::json::JsonSink>(
    obj: &mut crate::json::JsonObject<'_, S>,
    scope_patterns: Option<&ScopePatterns>,
) {
    obj.field_array("scope", |arr| {
        if let Some((allow, _)) = scope_patterns {
            for p in allow {
                let p_esc = pqvcs_cli_core::display::escape_cow(p);
                arr.str(&p_esc);
            }
        }
    });
    obj.field_array("deny_paths", |arr| {
        if let Some((_, deny)) = scope_patterns {
            for p in deny {
                let p_esc = crate::display::escape_cow(p);
                arr.str(&p_esc);
            }
        }
    });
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
