//! Orchestrator-side provenance renderer hook for `ord pr create` and `ord pr sync`.
//!
//! Composes `pqvcs-cli-inspect` offline verification and Markdown provenance
//! rendering with `pqvcs-cli-rehearse`'s PR creation/sync flows without adding
//! any crate dependency from `pqvcs-cli-rehearse` on `pqvcs-cli-inspect`.

use std::collections::BTreeMap;

use pqvcs_cli_inspect::commands::provenance::{self, ProvenanceReport};
use pqvcs_cli_inspect::commands::verify::{self, Summary as VerifySummary};
use pqvcs_cli_rehearse::commands::pr::{
    create_with_provenance, sync_with_provenance, PrCheckArgs, PrCreateArgs, PrSyncArgs,
    ProvenanceRenderer,
};
use pqvcs_cli_rehearse::rehearse::DEFAULT_CAP_BYTES;

use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::LockMode;

/// Dispatches `ord pr create` with optional preflight-backed provenance rendering.
pub(crate) fn run_create(
    args: &PrCreateArgs,
    ctx: &RunContext,
    preflight_reports: BTreeMap<(String, String), ProvenanceReport>,
) -> Result<(), CliError> {
    if args.attach_provenance {
        let mut renderer = PrProvenanceRenderer::new(ctx, args.local_trust_only, preflight_reports);
        let mut callback = |base_ref: &str, head_ref: &str| renderer.render(base_ref, head_ref);
        let hook: ProvenanceRenderer<'_> = &mut callback;
        create_with_provenance(args, ctx, Some(hook))
    } else {
        create_with_provenance(args, ctx, None)
    }
}

/// Dispatches `ord pr sync` with lazy provenance rendering for open PRs.
pub(crate) fn run_sync(args: &PrSyncArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut renderer = PrProvenanceRenderer::new(ctx, args.local_trust_only, BTreeMap::new());
    let mut callback = |base_ref: &str, head_ref: &str| renderer.render(base_ref, head_ref);
    let hook: ProvenanceRenderer<'_> = &mut callback;
    sync_with_provenance(args, ctx, Some(hook))
}

/// Builds [`PrCheckArgs`] for `ord pr create --check` preflight.
pub(super) fn preflight_check_args(args: &PrCreateArgs) -> PrCheckArgs {
    PrCheckArgs {
        head: args.head.clone(),
        stack: args.stack,
        base: args.base.clone(),
        against: Vec::new(),
        compare: None,
        predecessors: false,
        require_proof: args.attach_proof || args.proof.is_some(),
        proof: args.proof.clone(),
        overlay_cap_mib: DEFAULT_CAP_BYTES >> 20,
        remote: args.overrides.remote.clone(),
        require_trusted: false,
        fail_on_revoked: false,
        local_trust_only: args.local_trust_only,
        require_owners: false,
    }
}

/// Stateful per-command provenance renderer passed into `pr::create_with_provenance`
/// and `pr::sync_with_provenance`.
///
/// Reuses preflight [`ProvenanceReport`]s from `ord pr create --check` when
/// available, otherwise verifies the repository offline at most once under
/// [`LockMode::Read`] and releases repository locks before returning.
pub(crate) struct PrProvenanceRenderer<'a> {
    ctx: &'a RunContext,
    local_trust_only: bool,
    preflight_reports: BTreeMap<(String, String), ProvenanceReport>,
    cached_verification: Option<VerifySummary>,
    #[cfg(test)]
    pub(super) verification_calls: usize,
}

impl<'a> PrProvenanceRenderer<'a> {
    /// Creates a new renderer with optional preflight provenance reports keyed
    /// by `(base_ref, head_ref)`.
    pub(crate) fn new(
        ctx: &'a RunContext,
        local_trust_only: bool,
        preflight_reports: BTreeMap<(String, String), ProvenanceReport>,
    ) -> Self {
        Self {
            ctx,
            local_trust_only,
            preflight_reports,
            cached_verification: None,
            #[cfg(test)]
            verification_calls: 0,
        }
    }

    /// Renders verified PR-ready Markdown provenance for `base_ref..head_ref`.
    ///
    /// Always acquires [`LockMode::Read`] only when needed and drops all
    /// repository locks before returning.
    pub(crate) fn render(&mut self, base_ref: &str, head_ref: &str) -> Result<String, CliError> {
        let key = (base_ref.to_owned(), head_ref.to_owned());
        if let Some(report) = self.preflight_reports.get(&key) {
            return Ok(provenance::render_markdown(report));
        }

        let repo = self.ctx.open_repo(LockMode::Read)?;
        let verification = match &self.cached_verification {
            Some(summary) => summary.clone(),
            None => {
                let summary = verify::verify_repo_with_progress(
                    &repo,
                    self.local_trust_only,
                    &mut |_, _| {},
                )?;
                #[cfg(test)]
                {
                    self.verification_calls = self.verification_calls.saturating_add(1);
                }
                self.cached_verification = Some(summary.clone());
                summary
            }
        };
        let idx = OpIndex::open_read_only(&repo)?.0;
        let range_expr = format!("{base_ref}..{head_ref}");
        let (report, _selected, _warnings) = provenance::collect_provenance_for_revset(
            &repo,
            &idx,
            self.ctx,
            &range_expr,
            verification,
            self.local_trust_only,
        )?;
        drop(idx);
        drop(repo);

        Ok(provenance::render_markdown(&report))
    }
}
