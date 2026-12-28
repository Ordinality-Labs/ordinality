//! `ord pr check` and `ord pr create --check` readiness preflight orchestrator.
//!
//! Composes read-only verification and provenance (`pqvcs-cli-inspect`),
//! `Change_ID`-aware range-diff (`pqvcs-cli-inspect`), in-memory merge
//! conflict rehearsal (`pqvcs-cli-rehearse`), and offline `.ocp` proof
//! verification (`pqvcs-cli-rehearse`) under `LockMode::Read` with zero
//! repository mutations and zero network calls.

use std::collections::HashSet;
use std::fmt::Write as _;

use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_remote_trunk};
use pqvcs_cli_inspect::commands::provenance::{self, ProvenanceReport, ADVISORY_NOTE};
use pqvcs_cli_inspect::commands::range_diff::{self, RangeDiffSummary};
use pqvcs_cli_inspect::commands::verify::{self, Summary as VerifySummary};
use pqvcs_cli_rehearse::commands::pr::{
    branch_revision_and_description, check_proof_for_branch, collect_ordered_stack,
    collect_ordered_stack_without_git, git_rev_parse_head, PrCheckArgs, PrCreateArgs,
    ProofCheckOutcome,
};
use pqvcs_cli_rehearse::rehearse::{
    rehearse_branch_against, BranchRehearsalReport, CandidateState, Completion, PairClass,
    DEFAULT_CAP_BYTES,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::json::{self, JsonObject, JsonSink};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::{ProgressReporter, Style, HEX_PREFIX};

/// Overall or per-branch readiness verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessStatus {
    /// All local readiness checks passed.
    Ready,
    /// One or more checks found a blocking issue (verification failure, conflict, or refused/missing required proof).
    Blocked,
    /// One or more required inputs were missing or a rehearsal budget was reached.
    Incomplete,
}

impl ReadinessStatus {
    /// Returns the canonical lowercase status string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Blocked => "blocked",
            Self::Incomplete => "incomplete",
        }
    }

    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Blocked, _) | (_, Self::Blocked) => Self::Blocked,
            (Self::Incomplete, _) | (_, Self::Incomplete) => Self::Incomplete,
            (Self::Ready, Self::Ready) => Self::Ready,
        }
    }

    fn exit_code(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Blocked => 1,
            Self::Incomplete => 2,
        }
    }
}

#[derive(Debug)]
enum VerificationOutcome {
    Verified(VerifySummary),
    Failed(String),
}

#[derive(Debug)]
struct BranchCheckReport {
    head_ref: String,
    base_ref: String,
    status: ReadinessStatus,
    reasons: Vec<String>,
    branch_conflicts: Vec<String>,
    provenance: Option<ProvenanceReport>,
    rehearsal: BranchRehearsalReport,
    range_diff: Option<RangeDiffSummary>,
    range_diff_requested: bool,
    range_diff_note: Option<String>,
    proof: ProofCheckOutcome,
    require_proof: bool,
}

#[derive(Debug)]
struct CheckReport {
    status: ReadinessStatus,
    stack: bool,
    verification: VerificationOutcome,
    warnings: Vec<String>,
    working_copy_conflicts: Vec<String>,
    reasons: Vec<String>,
    branches: Vec<BranchCheckReport>,
}

/// Runs `ord pr check` under `LockMode::Read` with zero network calls or mutations.
pub fn pr_check(args: &PrCheckArgs, ctx: &RunContext) -> Result<(), CliError> {
    let report = run_readiness_check(args, ctx)?;
    if ctx.is_json() {
        json::print_success_stream(ctx, "pr check", |w| {
            w.object(|obj| write_check_report_json(obj, &report));
        })?;
    } else {
        let rendered = render_check_report_text(&report, ctx.presentation().style());
        ctx.print_human(&rendered)?;
    }

    match report.status {
        ReadinessStatus::Ready => Ok(()),
        other => Err(CliError::RehearseExit {
            exit_code: other.exit_code(),
        }),
    }
}

/// Runs the local readiness preflight for `ord pr create --check` under `LockMode::Read`,
/// releasing all repository locks before returning so `ord pr create` can safely invoke
/// external `git`, `gh`, or `glab` subprocesses.
pub fn preflight_for_create(args: &PrCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let check_args = PrCheckArgs {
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
    };
    let report = run_readiness_check(&check_args, ctx)?;
    if report.status == ReadinessStatus::Ready {
        return Ok(());
    }

    let summary = if report.reasons.is_empty() {
        format!("readiness status is {}", report.status.as_str())
    } else {
        report.reasons.join("; ")
    };
    if !ctx.is_json() {
        let rendered = render_check_report_text(&report, ctx.presentation().style());
        ctx.write_stderr(&rendered);
    }
    Err(CliError::Forge(format!(
        "pr create aborted by --check ({}): {summary}",
        report.status.as_str()
    )))
}

fn run_readiness_check(args: &PrCheckArgs, ctx: &RunContext) -> Result<CheckReport, CliError> {
    let _git_guard = ctx.scope_git_executable();
    let explicit_proof_path = args.proof.as_deref().map(|p| ctx.resolve_external(p));
    let cap_bytes = args.overlay_cap_mib.saturating_mul(1 << 20);
    let mut progress = ProgressReporter::new(ctx);
    // Strictly read-only lock; dropped explicitly before returning.
    progress.phase("opening repository...");
    let repo = ctx.open_repo(LockMode::Read)?;
    let repo_root = repo.root().to_path_buf();
    let mut overall_status = ReadinessStatus::Ready;
    let mut overall_reasons = Vec::new();
    let mut warnings = Vec::new();
    // 1. Offline repository verification.
    let verification = match verify::verify_repo_with_progress(&repo, false, &mut |step, count| {
        progress.set_phase(step, count.map(|n| (n, None)));
    }) {
        Ok(summary) => {
            if let Some(warning) = verify::tail_warning(&summary.report) {
                warnings.push(warning);
            }
            VerificationOutcome::Verified(summary)
        }
        Err(err) => {
            let msg = format!("offline verification failed: {err}");
            overall_status = overall_status.combine(ReadinessStatus::Blocked);
            overall_reasons.push(msg.clone());
            VerificationOutcome::Failed(msg)
        }
    };

    let idx = OpIndex::open_read_only(&repo)?.0;
    let stored_view = match idx.current_view() {
        Some(view_id) => {
            Some(View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?)
        }
        None => None,
    };

    // 2. Unresolved working-copy conflicts.
    progress.phase("scanning working-copy conflicts...");
    let mut working_copy_conflicts = Vec::new();
    if let Some(ref view) = stored_view {
        let wc_id = repo.workspace_working_copy(view)?;
        let wc_change = Change::decode(&repo.store().get(wc_id)?).map_err(KernelError::from)?;
        let paths = pqvcs_cli_wc::wc::tree_merge::conflict_paths(repo.store(), &wc_change.tree)?;
        for path in paths {
            working_copy_conflicts.push(escape(&path));
        }
        if !working_copy_conflicts.is_empty() {
            overall_status = overall_status.combine(ReadinessStatus::Blocked);
            overall_reasons.push(format!(
                "working copy has {} unresolved conflict(s)",
                working_copy_conflicts.len()
            ));
        }
    }

    // 3. Resolve optional colocated Git handle, remote, and trunk branch.
    let git = if crate::git::colocate::is_colocated(&repo) {
        Git::find(&repo_root).ok()
    } else {
        None
    };
    let remote = args.remote.as_deref().unwrap_or("origin");
    let trunk = resolve_default_trunk(
        args.base.as_deref(),
        git.as_ref(),
        remote,
        stored_view.as_ref(),
    );

    // 4. Resolve target branch(es): single branch or topological stack.
    progress.phase("discovering stack branches...");
    let mut targets: Vec<(String, String, Option<ObjectId>, Option<String>)> = Vec::new();
    if args.stack {
        let stack = match git.as_ref() {
            Some(g) => collect_ordered_stack(&repo, &idx, g, remote, &trunk)?,
            None => collect_ordered_stack_without_git(&repo, &idx, &trunk)?,
        };
        if stack.is_empty() {
            overall_status = overall_status.combine(ReadinessStatus::Incomplete);
            overall_reasons.push(format!(
                "no local stack branches found ahead of base '{trunk}'"
            ));
        } else {
            for entry in stack {
                targets.push((
                    entry.head_ref,
                    entry.base_ref,
                    Some(entry.revision),
                    entry.git_head,
                ));
            }
        }
    } else {
        let head_ref = resolve_head_branch(
            args.head.as_deref(),
            git.as_ref(),
            stored_view.as_ref(),
            &repo,
            &trunk,
        )?;
        match head_ref {
            Some(head) => {
                if head == trunk {
                    return Err(CliError::Forge(format!(
                        "head branch '{head}' matches base branch '{trunk}'; switch to a feature branch or pass --base"
                    )));
                }
                let (rev_opt, _) = branch_revision_and_description(&repo, &idx, &head)?;
                let git_head = git.as_ref().and_then(|g| git_rev_parse_head(g, &head));
                targets.push((head, trunk.clone(), rev_opt, git_head));
            }
            None => {
                overall_status = overall_status.combine(ReadinessStatus::Incomplete);
                overall_reasons.push(
                    "HEAD is detached and no local branch was found at @; switch to a branch or pass --head <BRANCH>"
                        .to_owned(),
                );
            }
        }
    }

    // 5. Evaluate each target branch.
    let mut branches = Vec::with_capacity(targets.len());
    let branch_total = u64::try_from(targets.len()).unwrap_or(u64::MAX);
    if branch_total > 0 {
        progress.phase_with_count("checking branches...", 0, Some(branch_total));
    }
    for (head_ref, base_ref, head_rev_opt, git_head_opt) in targets {
        let mut branch_status = ReadinessStatus::Ready;
        let mut branch_reasons = Vec::new();

        // 5a. Branch tip unresolved conflicts.
        let mut branch_conflicts = Vec::new();
        if let Some(ref rev_id) = head_rev_opt {
            let change = Change::decode(&repo.store().get(rev_id)?).map_err(KernelError::from)?;
            let paths = pqvcs_cli_wc::wc::tree_merge::conflict_paths(repo.store(), &change.tree)?;
            for path in paths {
                branch_conflicts.push(escape(&path));
            }
            if !branch_conflicts.is_empty() {
                branch_status = branch_status.combine(ReadinessStatus::Blocked);
                branch_reasons.push(format!(
                    "branch '{head_ref}' contains {} unresolved conflict(s)",
                    branch_conflicts.len()
                ));
            }
        }

        // 5b. Revision range & provenance collection.
        let range_expr = format!("{base_ref}..{head_ref}");
        let mut selected_revs: HashSet<ObjectId> = HashSet::new();
        let provenance = match &verification {
            VerificationOutcome::Verified(summary) => {
                match provenance::collect_provenance_for_revset(
                    &repo,
                    &idx,
                    ctx,
                    &range_expr,
                    summary.clone(),
                ) {
                    Ok((prov, selected, key_warnings)) => {
                        selected_revs = selected;
                        for w in key_warnings {
                            if !warnings.contains(&w) {
                                warnings.push(w);
                            }
                        }
                        Some(prov)
                    }
                    Err(err) => {
                        branch_status = branch_status.combine(ReadinessStatus::Incomplete);
                        branch_reasons.push(format!(
                            "could not resolve revision range '{range_expr}': {err}"
                        ));
                        None
                    }
                }
            }
            VerificationOutcome::Failed(_) => None,
        };

        // 6c. In-memory merge conflict rehearsal against base and optional --against siblings.
        let rehearsal =
            rehearse_branch_against(&repo, &idx, &base_ref, &head_ref, &args.against, cap_bytes)?;

        if rehearsal.head_state == CandidateState::ConflictsWithBase {
            branch_status = branch_status.combine(ReadinessStatus::Blocked);
            branch_reasons.push(format!(
                "merge conflict against base '{base_ref}' ({} conflicted path(s))",
                rehearsal.base_conflicts.len()
            ));
        }
        for sibling in &rehearsal.siblings {
            if sibling.state == CandidateState::ConflictsWithBase {
                branch_status = branch_status.combine(ReadinessStatus::Blocked);
                branch_reasons.push(format!(
                    "sibling '{}' conflicts with base '{base_ref}'",
                    escape(sibling.spec.as_bytes())
                ));
            } else if matches!(
                sibling.pair_class,
                Some(PairClass::Conflict | PairClass::Error)
            ) {
                branch_status = branch_status.combine(ReadinessStatus::Blocked);
                branch_reasons.push(format!(
                    "pairwise merge conflict with sibling '{}'",
                    escape(sibling.spec.as_bytes())
                ));
            }
        }
        if let Completion::Incomplete(ref msg) = rehearsal.completion {
            branch_status = branch_status.combine(ReadinessStatus::Incomplete);
            branch_reasons.push(format!("rehearsal incomplete: {msg}"));
        }

        // 6d. Optional range-diff (--compare or --predecessors).
        let range_diff_requested = args.compare.is_some() || args.predecessors;
        let mut range_diff_summary = None;
        let mut range_diff_note = None;
        if let Some(ref old_revset) = args.compare {
            match range_diff::summarize_compare(&repo, &idx, ctx, old_revset, &range_expr) {
                Ok(summary) => range_diff_summary = Some(summary),
                Err(err) => {
                    branch_status = branch_status.combine(ReadinessStatus::Incomplete);
                    let msg = format!("range-diff comparison against '{old_revset}' failed: {err}");
                    branch_reasons.push(msg.clone());
                    range_diff_note = Some(msg);
                }
            }
        } else if args.predecessors {
            let mut pred_targets = selected_revs.clone();
            if pred_targets.is_empty()
                && let Some(ref rev_id) = head_rev_opt
            {
                pred_targets.insert(rev_id.clone());
            }
            match range_diff::summarize_predecessors(&repo, &idx, ctx, &pred_targets) {
                Ok(Some(summary)) => range_diff_summary = Some(summary),
                Ok(None) => {
                    range_diff_note =
                        Some("no predecessors recorded for revisions in range".to_owned());
                }
                Err(err) => {
                    branch_status = branch_status.combine(ReadinessStatus::Incomplete);
                    let msg = format!("predecessor range-diff failed: {err}");
                    branch_reasons.push(msg.clone());
                    range_diff_note = Some(msg);
                }
            }
        }

        // 6e. Offline .ocp proof bundle check.
        let proof = check_proof_for_branch(
            &repo_root,
            &head_ref,
            head_rev_opt.as_ref(),
            git_head_opt.as_deref(),
            explicit_proof_path.as_deref(),
        )?;
        match &proof {
            ProofCheckOutcome::Verified(_) => {}
            ProofCheckOutcome::Missing => {
                if args.require_proof {
                    branch_status = branch_status.combine(ReadinessStatus::Blocked);
                    branch_reasons.push(format!(
                        "required `.ocp` proof bundle is missing for branch '{head_ref}'"
                    ));
                }
            }
            ProofCheckOutcome::Refused { message, .. } => {
                branch_status = branch_status.combine(ReadinessStatus::Blocked);
                branch_reasons.push(message.clone());
            }
            ProofCheckOutcome::Incomplete { message, .. } => {
                branch_status = branch_status.combine(ReadinessStatus::Incomplete);
                branch_reasons.push(message.clone());
            }
        }

        overall_status = overall_status.combine(branch_status);
        for reason in &branch_reasons {
            overall_reasons.push(format!("{head_ref}: {reason}"));
        }

        branches.push(BranchCheckReport {
            head_ref,
            base_ref,
            status: branch_status,
            reasons: branch_reasons,
            branch_conflicts,
            provenance,
            rehearsal,
            range_diff: range_diff_summary,
            range_diff_requested,
            range_diff_note,
            proof,
            require_proof: args.require_proof,
        });
        progress.set_count(
            u64::try_from(branches.len()).unwrap_or(u64::MAX),
            Some(branch_total),
        );
    }
    // Explicitly release the read lock before returning.
    drop(idx);
    drop(repo);
    progress.finish();
    Ok(CheckReport {
        status: overall_status,
        stack: args.stack,
        verification,
        warnings,
        working_copy_conflicts,
        reasons: overall_reasons,
        branches,
    })
}

fn resolve_default_trunk(
    explicit_base: Option<&str>,
    git: Option<&Git>,
    remote: &str,
    view: Option<&View>,
) -> String {
    if let Some(base) = explicit_base {
        return base.to_owned();
    }
    if let Some(g) = git
        && let Some(trunk) = resolve_remote_trunk(g, remote)
    {
        return trunk;
    }
    if let Some(v) = view {
        let has_main = v
            .branches()
            .iter()
            .any(|(name, _)| name.as_slice() == b"main");
        if has_main {
            return "main".to_owned();
        }
        let has_master = v
            .branches()
            .iter()
            .any(|(name, _)| name.as_slice() == b"master");
        if has_master {
            return "master".to_owned();
        }
    }
    "main".to_owned()
}

fn resolve_head_branch(
    explicit_head: Option<&str>,
    git: Option<&Git>,
    view: Option<&View>,
    repo: &Repo,
    trunk: &str,
) -> Result<Option<String>, CliError> {
    if let Some(head) = explicit_head {
        return Ok(Some(head.to_owned()));
    }
    if let Some(g) = git
        && let Some(attached) = current_attached_branch(g)
    {
        return Ok(Some(attached));
    }
    let Some(view) = view else {
        return Ok(None);
    };
    let wc_id = repo.workspace_working_copy(view)?;
    let wc_change = Change::decode(&repo.store().get(wc_id)?).map_err(KernelError::from)?;
    let mut candidate_revs = vec![wc_id.clone()];
    candidate_revs.extend(wc_change.parents);

    for target_rev in &candidate_revs {
        let mut matched: Vec<String> = view
            .branches()
            .iter()
            .filter(|(name, rev)| {
                *rev == *target_rev
                    && crate::git::drift::base_for_parked_branch(name).is_none()
                    && name.as_slice() != trunk.as_bytes()
            })
            .filter_map(|(name, _)| std::str::from_utf8(name).ok().map(str::to_owned))
            .collect();
        matched.sort();
        if let Some(first) = matched.into_iter().next() {
            return Ok(Some(first));
        }
    }
    Ok(None)
}

fn render_check_report_text(report: &CheckReport, style: Style) -> String {
    let mut out = String::new();
    let status_badge = match report.status {
        ReadinessStatus::Ready => style.ok("READY"),
        ReadinessStatus::Blocked => style.conflict("BLOCKED"),
        ReadinessStatus::Incomplete => style.warning("INCOMPLETE"),
    };
    let _ = writeln!(out, "{} {}", style.header("PR Readiness:"), status_badge);

    match &report.verification {
        VerificationOutcome::Verified(summary) => {
            let _ = writeln!(
                out,
                "{} {} ({} operations, {} signers, {} objects)",
                style.header("Verification:"),
                style.ok("verified offline"),
                summary.operations,
                summary.signers.len(),
                summary.objects
            );
        }
        VerificationOutcome::Failed(err) => {
            let _ = writeln!(
                out,
                "{} {} ({})",
                style.header("Verification:"),
                style.conflict("failed"),
                escape(err.as_bytes())
            );
        }
    }

    if report.working_copy_conflicts.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("Working Copy:"),
            style.ok("clean")
        );
    } else {
        let _ = writeln!(
            out,
            "{} {} ({})",
            style.header("Working Copy:"),
            style.conflict("unresolved conflicts"),
            report.working_copy_conflicts.join(", ")
        );
    }

    let _ = writeln!(
        out,
        "{} {}",
        style.header("Note:"),
        style.dim(ADVISORY_NOTE)
    );

    for warning in &report.warnings {
        let _ = writeln!(
            out,
            "{} {}",
            style.warning("Warning:"),
            escape(warning.as_bytes())
        );
    }

    for branch in &report.branches {
        let branch_badge = match branch.status {
            ReadinessStatus::Ready => style.ok("ready"),
            ReadinessStatus::Blocked => style.conflict("blocked"),
            ReadinessStatus::Incomplete => style.warning("incomplete"),
        };
        let _ = writeln!(
            out,
            "\n{} {} -> {} [{}]",
            style.header("Branch:"),
            style.branch_badge(&escape(branch.head_ref.as_bytes())),
            escape(branch.base_ref.as_bytes()),
            branch_badge
        );

        // Provenance section
        match &branch.provenance {
            Some(prov) => {
                let _ = writeln!(
                    out,
                    "  {} {} revisions ({} human, {} agent; {} human signers, {} agent runs)",
                    style.header("Provenance:"),
                    prov.total_revisions(),
                    prov.human_revision_count(),
                    prov.agent_revision_count(),
                    prov.human_signers.len(),
                    prov.agent_runs.len()
                );
                for human in &prov.human_signers {
                    let role = if human.is_you { "you" } else { "device" };
                    let key: String = hex::encode(human.key_id.as_bytes())
                        .chars()
                        .take(HEX_PREFIX)
                        .collect();
                    let _ = writeln!(
                        out,
                        "    human {role} {key}: {} rev(s), {} file(s)",
                        human.revisions.len(),
                        human.changed_files.len()
                    );
                }
                for agent in &prov.agent_runs {
                    let run_hex = hex::encode(&agent.run_id);
                    let workload = agent
                        .workload
                        .as_deref()
                        .map_or_else(|| "(workload unknown)".to_owned(), escape);
                    let _ = writeln!(
                        out,
                        "    agent run {run_hex} ({workload}): {} rev(s), {} file(s)",
                        agent.revisions.len(),
                        agent.changed_files.len()
                    );
                }
            }
            None => {
                let _ = writeln!(
                    out,
                    "  {} {}",
                    style.header("Provenance:"),
                    style.warning("unavailable")
                );
            }
        }

        // Rehearsal section
        let rehearsal_label = match branch.rehearsal.head_state {
            CandidateState::Rehearsed => style.ok("clean against base"),
            CandidateState::ConflictsWithBase => style.conflict("conflicts with base"),
            CandidateState::Unavailable => style.warning("unavailable"),
        };
        let _ = writeln!(out, "  {} {}", style.header("Rehearsal:"), rehearsal_label);
        if !branch.rehearsal.base_conflicts.is_empty() {
            for conflict in &branch.rehearsal.base_conflicts {
                let _ = writeln!(
                    out,
                    "    conflict ({}): {}",
                    conflict.kind,
                    style.path(&conflict.path)
                );
            }
        }
        if !branch.branch_conflicts.is_empty() {
            let _ = writeln!(
                out,
                "    branch unresolved conflicts: {}",
                branch.branch_conflicts.join(", ")
            );
        }
        for sib in &branch.rehearsal.siblings {
            let sib_status = match (sib.state, sib.pair_class) {
                (CandidateState::Rehearsed, Some(class)) => class.label().to_owned(),
                (state, _) => state.label().to_owned(),
            };
            let _ = writeln!(
                out,
                "    against {}: {}",
                escape(sib.spec.as_bytes()),
                sib_status
            );
            for conflict in &sib.conflicts {
                let _ = writeln!(
                    out,
                    "      conflict ({}): {}",
                    conflict.kind,
                    style.path(&conflict.path)
                );
            }
            if let Some(ref reason) = sib.reason {
                let _ = writeln!(out, "      note: {}", escape(reason.as_bytes()));
            }
        }
        if let Completion::Incomplete(ref msg) = branch.rehearsal.completion {
            let _ = writeln!(out, "    incomplete: {}", escape(msg.as_bytes()));
        }

        // Range-diff section (when requested)
        if branch.range_diff_requested {
            match &branch.range_diff {
                Some(summary) => {
                    let _ = writeln!(
                        out,
                        "  {} {} equal, {} modified, {} added, {} removed",
                        style.header("Range-Diff:"),
                        summary.equal,
                        summary.modified,
                        summary.added,
                        summary.removed
                    );
                    let text = summary.render_text(style);
                    for line in text.lines() {
                        let _ = writeln!(out, "    {line}");
                    }
                }
                None => {
                    let note = branch
                        .range_diff_note
                        .as_deref()
                        .unwrap_or("no comparison entries");
                    let _ = writeln!(
                        out,
                        "  {} {}",
                        style.header("Range-Diff:"),
                        style.dim(&escape(note.as_bytes()))
                    );
                }
            }
        }

        // Proof section
        match &branch.proof {
            ProofCheckOutcome::Verified(summary) => {
                let _ = writeln!(
                    out,
                    "  {} {} ({}, {})",
                    style.header("Proof:"),
                    style.ok("verified offline"),
                    summary.proof_digest,
                    escape(summary.display_path.as_bytes())
                );
            }
            ProofCheckOutcome::Missing => {
                let label = if branch.require_proof {
                    style.conflict("missing (required)")
                } else {
                    style.dim("none (optional)")
                };
                let _ = writeln!(out, "  {} {}", style.header("Proof:"), label);
            }
            ProofCheckOutcome::Refused { path, message, .. } => {
                let _ = writeln!(
                    out,
                    "  {} {} ({}: {})",
                    style.header("Proof:"),
                    style.conflict("refused"),
                    escape(path.as_bytes()),
                    escape(message.as_bytes())
                );
            }
            ProofCheckOutcome::Incomplete { path, message } => {
                let _ = writeln!(
                    out,
                    "  {} {} ({}: {})",
                    style.header("Proof:"),
                    style.warning("incomplete"),
                    escape(path.as_bytes()),
                    escape(message.as_bytes())
                );
            }
        }

        if !branch.reasons.is_empty() {
            let _ = writeln!(out, "  {}", style.header("Reasons:"));
            for reason in &branch.reasons {
                let _ = writeln!(out, "    - {}", escape(reason.as_bytes()));
            }
        }
    }

    if report.branches.is_empty() && !report.reasons.is_empty() {
        let _ = writeln!(out, "\n{}", style.header("Reasons:"));
        for reason in &report.reasons {
            let _ = writeln!(out, "  - {}", escape(reason.as_bytes()));
        }
    }

    out
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn write_check_report_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, report: &CheckReport) {
    obj.field_str("status", report.status.as_str());
    obj.field_bool("ready", report.status == ReadinessStatus::Ready);
    obj.field_bool("stack", report.stack);
    obj.field_str("advisory_note", ADVISORY_NOTE);
    obj.field_object("verification", |v| match &report.verification {
        VerificationOutcome::Verified(summary) => {
            v.field_str("status", "verified");
            v.field_u64("operations", summary.operations);
            v.field_u64("signers", to_u64(summary.signers.len()));
            v.field_u64("objects", summary.objects);
            v.field_null("error");
        }
        VerificationOutcome::Failed(err) => {
            v.field_str("status", "failed");
            v.field_u64("operations", 0);
            v.field_u64("signers", 0);
            v.field_u64("objects", 0);
            v.field_str("error", err);
        }
    });
    obj.field_array("warnings", |arr| {
        for w in &report.warnings {
            arr.str(w);
        }
    });
    obj.field_array("working_copy_conflicts", |arr| {
        for p in &report.working_copy_conflicts {
            arr.str(p);
        }
    });
    obj.field_array("reasons", |arr| {
        for r in &report.reasons {
            arr.str(r);
        }
    });
    obj.field_array("branches", |arr| {
        for branch in &report.branches {
            arr.object(|b| {
                b.field_str("head_ref", &branch.head_ref);
                b.field_str("base_ref", &branch.base_ref);
                b.field_str("status", branch.status.as_str());
                b.field_array("reasons", |r_arr| {
                    for r in &branch.reasons {
                        r_arr.str(r);
                    }
                });
                b.field_array("branch_conflicts", |c_arr| {
                    for p in &branch.branch_conflicts {
                        c_arr.str(p);
                    }
                });
                match &branch.provenance {
                    Some(prov) => b.field_object("provenance", |p| {
                        provenance::write_report_json(p, prov);
                    }),
                    None => b.field_null("provenance"),
                }
                b.field_object("rehearsal", |r| {
                    match &branch.rehearsal.base {
                        Some(pin) => r.field_object("base", |base_obj| {
                            base_obj.field_str("head", &pin.head);
                            base_obj.field_str("tree", &pin.tree);
                        }),
                        None => r.field_null("base"),
                    }
                    r.field_opt_str("head", branch.rehearsal.head.as_deref());
                    r.field_str("head_state", branch.rehearsal.head_state.label());
                    r.field_opt_str("head_reason", branch.rehearsal.head_reason.as_deref());
                    match &branch.rehearsal.completion {
                        Completion::Complete => {
                            r.field_str("completion", "complete");
                            r.field_null("incomplete_reason");
                        }
                        Completion::Incomplete(msg) => {
                            r.field_str("completion", "incomplete");
                            r.field_str("incomplete_reason", msg);
                        }
                    }
                    r.field_array("base_conflicts", |c_arr| {
                        for c in &branch.rehearsal.base_conflicts {
                            c_arr.object(|co| {
                                co.field_str("path", &c.path);
                                co.field_str("kind", c.kind);
                            });
                        }
                    });
                    r.field_array("siblings", |s_arr| {
                        for sib in &branch.rehearsal.siblings {
                            s_arr.object(|so| {
                                so.field_str("spec", &sib.spec);
                                so.field_opt_str("head", sib.head.as_deref());
                                so.field_str("state", sib.state.label());
                                so.field_opt_str(
                                    "pair_class",
                                    sib.pair_class.map(PairClass::label),
                                );
                                so.field_array("shared_paths", |sp| {
                                    for p in &sib.shared_paths {
                                        sp.str(p);
                                    }
                                });
                                so.field_array("conflicts", |c_arr| {
                                    for c in &sib.conflicts {
                                        c_arr.object(|co| {
                                            co.field_str("path", &c.path);
                                            co.field_str("kind", c.kind);
                                        });
                                    }
                                });
                                so.field_opt_str("reason", sib.reason.as_deref());
                            });
                        }
                    });
                });
                match &branch.range_diff {
                    Some(summary) => b.field_object("range_diff", |rd| {
                        summary.write_json(rd);
                    }),
                    None => b.field_null("range_diff"),
                }
                b.field_object("proof", |p| {
                    p.field_bool("required", branch.require_proof);
                    match &branch.proof {
                        ProofCheckOutcome::Verified(summary) => {
                            p.field_str("status", "verified");
                            p.field_str("schema", &summary.schema);
                            p.field_str("proof_digest", &summary.proof_digest);
                            p.field_str("bundle_id", &summary.bundle_id);
                            p.field_str("change_id", &summary.change_id);
                            p.field_str("path", &summary.display_path);
                            p.field_null("message");
                        }
                        ProofCheckOutcome::Missing => {
                            p.field_str("status", "missing");
                            p.field_null("path");
                            p.field_null("message");
                        }
                        ProofCheckOutcome::Refused {
                            path,
                            code,
                            field,
                            message,
                        } => {
                            p.field_str("status", "refused");
                            p.field_str("path", path);
                            p.field_str("code", code);
                            p.field_str("field", field);
                            p.field_str("message", message);
                        }
                        ProofCheckOutcome::Incomplete { path, message } => {
                            p.field_str("status", "incomplete");
                            p.field_str("path", path);
                            p.field_str("message", message);
                        }
                    }
                });
            });
        }
    });
}
