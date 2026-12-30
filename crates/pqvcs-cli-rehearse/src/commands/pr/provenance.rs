//! Idempotent PR/MR provenance marker helpers, renderer callback type, and
//! orchestrator dispatch entrypoints.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_kernel::hash::ObjectId;

use super::proof::{
    check_proof_for_branch, has_proof_block, upsert_proof_summary, ProofCheckOutcome,
};
use super::stack::{git_rev_parse_head, sync_stack_section, StackLink};
use super::{create, sync, PrCreateArgs, PrSyncArgs};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::git::binary::Git;

/// Callback invoked by `ord pr create` and `ord pr sync` to render an
/// offline-verified Markdown provenance summary for a `(base_ref, head_ref)`
/// branch range.
pub type ProvenanceRenderer<'a> = &'a mut dyn FnMut(&str, &str) -> Result<String, CliError>;

pub(super) const PROVENANCE_BEGIN_MARKER: &str = "<!-- ord-provenance:begin -->";
pub(super) const PROVENANCE_END_MARKER: &str = "<!-- ord-provenance:end -->";

/// Dispatches `ord pr create` with an optional provenance renderer hook.
pub fn create_with_provenance(
    args: &PrCreateArgs,
    ctx: &RunContext,
    provenance_renderer: Option<ProvenanceRenderer<'_>>,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    create::create(args, ctx, provenance_renderer)
}

/// Dispatches `ord pr sync` with an optional provenance renderer hook.
pub fn sync_with_provenance(
    args: &PrSyncArgs,
    ctx: &RunContext,
    provenance_renderer: Option<ProvenanceRenderer<'_>>,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    sync::sync(args, ctx, provenance_renderer)
}

/// Returns `true` when `body` already contains a provenance marker block.
pub(super) fn has_provenance_block(body: &str) -> bool {
    body.contains(PROVENANCE_BEGIN_MARKER)
}

/// Wraps rendered provenance Markdown inside deterministic HTML comment markers.
pub(super) fn format_provenance_block(markdown: &str) -> String {
    let trimmed = markdown.trim();
    let mut block = String::with_capacity(
        PROVENANCE_BEGIN_MARKER
            .len()
            .saturating_add(PROVENANCE_END_MARKER.len())
            .saturating_add(trimmed.len())
            .saturating_add(2),
    );
    let _ = writeln!(block, "{PROVENANCE_BEGIN_MARKER}");
    if !trimmed.is_empty() {
        let _ = writeln!(block, "{trimmed}");
    }
    let _ = write!(block, "{PROVENANCE_END_MARKER}");
    block
}

/// Idempotently inserts or replaces the `<!-- ord-provenance:begin -->` ...
/// `<!-- ord-provenance:end -->` block inside `body`, preserving surrounding
/// user text and sibling marker blocks without leaving duplicate markers or
/// dangling blank lines.
pub(super) fn upsert_provenance_block(body: &mut String, markdown: &str) {
    let block = format_provenance_block(markdown);
    if let Some(start) = body.find(PROVENANCE_BEGIN_MARKER)
        && let Some(end_rel) = body
            .get(start..)
            .and_then(|s| s.find(PROVENANCE_END_MARKER))
    {
        let end = start
            .saturating_add(end_rel)
            .saturating_add(PROVENANCE_END_MARKER.len());
        body.replace_range(start..end, &block);
        return;
    }
    if body.trim().is_empty() {
        body.clear();
    } else {
        let trimmed = body.trim_end().to_owned();
        *body = trimmed;
        body.push_str("\n\n");
    }
    body.push_str(&block);
}

/// Result of refreshing managed stack, proof, and provenance sections in a PR body.
pub(super) struct BodyRefreshResult {
    pub(super) updated_body: Option<String>,
    pub(super) stack_updated: bool,
    pub(super) proof_digest: Option<String>,
    pub(super) provenance_updated: bool,
}

/// Refreshes managed stack, `.ocp` proof, and provenance blocks inside an open PR body.
#[allow(clippy::too_many_arguments)]
pub(super) fn refresh_pr_body(
    current_body: Option<&str>,
    surviving_links: &[StackLink],
    repo_root: &Path,
    git: &Git,
    head_ref: &str,
    new_base_ref: &str,
    head_rev: Option<&ObjectId>,
    refresh_provenance: bool,
    provenance_renderer: &mut Option<ProvenanceRenderer<'_>>,
) -> Result<BodyRefreshResult, CliError> {
    let Some(body_str) = current_body else {
        return Ok(BodyRefreshResult {
            updated_body: None,
            stack_updated: false,
            proof_digest: None,
            provenance_updated: false,
        });
    };
    let mut desired = body_str.to_owned();
    let mut stack_updated = false;
    if surviving_links.len() > 1 || body_str.contains("<!-- ord-stack:begin -->") {
        let before_stack = desired.clone();
        sync_stack_section(&mut desired, surviving_links, head_ref);
        stack_updated = desired != before_stack;
    }
    let mut proof_digest = None;
    if has_proof_block(body_str) {
        let git_head = git_rev_parse_head(git, head_ref);
        if let Ok(ProofCheckOutcome::Verified(summary)) =
            check_proof_for_branch(repo_root, head_ref, head_rev, git_head.as_deref(), None)
        {
            let before_proof = desired.clone();
            upsert_proof_summary(&mut desired, &summary);
            if desired != before_proof {
                proof_digest = Some(summary.proof_digest);
            }
        }
    }
    let mut provenance_updated = false;
    if refresh_provenance || has_provenance_block(body_str) {
        if let Some(renderer) = provenance_renderer.as_deref_mut() {
            let md = renderer(new_base_ref, head_ref)?;
            let before_prov = desired.clone();
            upsert_provenance_block(&mut desired, &md);
            provenance_updated = desired != before_prov;
        } else if refresh_provenance {
            return Err(CliError::Forge(
                "pr sync --refresh-provenance must be invoked through the ord CLI orchestrator"
                    .to_owned(),
            ));
        }
    }
    let updated_body = (desired != body_str).then_some(desired);
    Ok(BodyRefreshResult {
        updated_body,
        stack_updated,
        proof_digest,
        provenance_updated,
    })
}
