//! Implementation of `ord pr create` (single and stacked PR/MR creation,
//! pre-push export of stale Ordinality revisions, stack navigation links, and
//! idempotent `.ocp` proof receipt attachment).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::{finish_sync_with_context, open_index_write, prepare_sync};
use pqvcs_cli_git::git::remotes::{
    branches_needing_export, current_attached_branch, filter_pushable_stack_branches,
    resolve_remote_trunk,
};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_kernel::clock::{Clock, SystemClock};

use super::proof::{
    append_proof_summary, load_and_verify_proof_for_branch, upsert_proof_summary,
    ProofReceiptSummary,
};
use super::provenance::{upsert_provenance_block, ProvenanceRenderer};
use super::stack::{
    branch_revision_and_description, build_stack_links, collect_ordered_stack, git_rev_parse_head,
    split_description, upsert_stack_section,
};
use super::templates::{fill_from_git_commits, load_pr_template, merge_body_and_template};
use super::PrCreateArgs;
use crate::commands::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel_with_progress, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_handle, validate_label_name, validate_milestone,
    ChangeRequestSummary, ChangeRequestView, CreateChangeRequest, EditChangeRequest, ForgeTarget,
    ListChangeRequestFilters, PlannedForgeOp,
};
use crate::git::binary::Git;
use crate::json;
use crate::repo::LockMode;

/// Page size for the batched open-PR lookup in `ord pr create --stack`.
const OPEN_PR_LIST_LIMIT: usize = 100;

/// One planned branch item in a single or stacked `ord pr create`.
#[derive(Debug, Clone)]
struct PlannedBranchRequest {
    request: CreateChangeRequest,
    proof_digest: Option<String>,
    proof_summary: Option<ProofReceiptSummary>,
    provenance_markdown: Option<String>,
}

/// Result of executing or planning one branch request in `ord pr create`.
#[derive(Debug, Clone)]
struct CreateOutcome {
    action: &'static str,
    number: u64,
    head_ref: String,
    base_ref: String,
    title: String,
    url: String,
    draft: bool,
    proof_digest: Option<String>,
    provenance_attached: bool,
    command: Option<Vec<String>>,
}

/// Exports stale Ordinality revisions to colocated Git under `LockMode::Write`
/// and releases the repository lock before returning.
fn export_colocated_git(ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (_report, _import_summary, mut bridge) = prepare_sync(
        &repo,
        &mut idx,
        &signer,
        &signer,
        GitUnavailablePolicy::Fail,
    )?;
    let _ = finish_sync_with_context(
        &repo,
        &mut idx,
        &signer,
        Some(&mut bridge),
        GitUnavailablePolicy::Fail,
    )?;
    drop(signer);
    drop(idx);
    drop(repo);
    Ok(())
}

pub(super) fn create(
    args: &PrCreateArgs,
    ctx: &RunContext,
    provenance_renderer: Option<ProvenanceRenderer<'_>>,
) -> Result<(), CliError> {
    for r in &args.reviewers {
        validate_handle(r, "reviewer")?;
    }
    for a in &args.assignees {
        validate_handle(a, "assignee")?;
    }
    for l in &args.labels {
        validate_label_name(l)?;
    }
    if let Some(m) = args.milestone.as_deref() {
        validate_milestone(m)?;
    }
    let overrides = args.overrides.to_overrides();
    let attach_proof = args.attach_proof || args.proof.is_some();
    let explicit_proof_path = args.proof.as_deref().map(|p| ctx.resolve_external(p));
    let mut progress = ProgressReporter::new(ctx);
    progress.phase(if args.stack {
        "planning pull request stack..."
    } else {
        "planning pull request..."
    });

    // Phase 1: open repository under LockMode::Read, gather all local metadata
    // (target, trunk, stack order, descriptions, unpushed branches, verified
    // .ocp proof summaries), and drop the lock before any network / forge CLI.
    // For `--push` (without `--dry-run`), check whether any candidate branch
    // needs export; only release the read lock, export under LockMode::Write,
    // and re-read when an export is actually required.
    let mut repo = ctx.open_repo(LockMode::Read)?;
    let repo_root = repo.root().to_path_buf();
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    let mut idx = open_index_read_only(&repo)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };

    let approval = if args.dry_run {
        None
    } else {
        let repo_dir = repo.dir().to_path_buf();
        let mode = if args.stack { "stacked" } else { "single" };
        let push_note = if args.push { " (with --push)" } else { "" };
        let summary = format!(
            "{mode} {} in {} (remote: {remote}, base: {trunk}){push_note}",
            target.kind.short_label(),
            target.repo_arg(),
        );
        if ctx.in_agent_run() {
            drop(idx);
            drop(repo);
            let token = ctx.authorize_remote_action(Some(&repo_dir), "ord pr create", &summary)?;
            repo = ctx.open_repo(LockMode::Read)?;
            idx = open_index_read_only(&repo)?;
            Some(token)
        } else {
            Some(ctx.authorize_remote_action(Some(&repo_dir), "ord pr create", &summary)?)
        }
    };

    let mut planned = Vec::new();
    let mut push_branches = Vec::new();
    let pr_template = if args.body.is_none() {
        load_pr_template(&repo_root, target.kind)
    } else {
        None
    };

    if args.stack {
        let mut stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
        if args.push && !args.dry_run {
            let candidate_branches: Vec<String> =
                stack.iter().map(|entry| entry.head_ref.clone()).collect();
            let stale = branches_needing_export(&repo, &idx, &git, &candidate_branches)?;
            if !stale.is_empty() || crate::git::sync::has_pending_export(&repo) {
                drop(idx);
                drop(repo);
                progress.phase("exporting commits to git...");
                export_colocated_git(ctx)?;
                progress.phase("planning pull request stack...");
                repo = ctx.open_repo(LockMode::Read)?;
                idx = open_index_read_only(&repo)?;
                stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
            }
        }
        if stack.is_empty() {
            return Err(CliError::Forge(
                "no local stack branches found ahead of trunk; create a branch and save changes first"
                    .to_owned(),
            ));
        }
        if args.push {
            let ordered_branches: Vec<(String, _)> = stack
                .iter()
                .map(|entry| (entry.head_ref.clone(), entry.revision.clone()))
                .collect();
            push_branches =
                filter_pushable_stack_branches(&repo, &idx, &git, &remote, &ordered_branches)?;
        }
        let stack_total = u64::try_from(stack.len()).unwrap_or(u64::MAX);
        if attach_proof {
            progress.phase_with_count("verifying proof bundles...", 0, Some(stack_total));
        }
        for (stack_idx, entry) in stack.into_iter().enumerate() {
            validate_branch_name(&entry.head_ref)?;
            validate_branch_name(&entry.base_ref)?;
            let (default_title, default_body) = if args.fill {
                fill_from_git_commits(&git, &entry.base_ref, &entry.head_ref)
                    .unwrap_or_else(|| split_description(&entry.description, &entry.head_ref))
            } else {
                split_description(&entry.description, &entry.head_ref)
            };
            let title = if planned.is_empty() {
                args.title.clone().unwrap_or(default_title)
            } else {
                default_title
            };
            let mut body = args
                .body
                .clone()
                .unwrap_or_else(|| merge_body_and_template(default_body, pr_template.as_deref()));
            let (proof_digest, proof_summary) = if attach_proof {
                let summary = load_and_verify_proof_for_branch(
                    &repo_root,
                    &entry.head_ref,
                    Some(&entry.revision),
                    entry.git_head.as_deref(),
                    explicit_proof_path.as_deref(),
                )?;
                let done = u64::try_from(stack_idx.saturating_add(1)).unwrap_or(u64::MAX);
                progress.set_count(done, Some(stack_total));
                append_proof_summary(&mut body, &summary);
                let digest = summary.proof_digest.clone();
                (Some(digest), Some(summary))
            } else {
                (None, None)
            };
            planned.push(PlannedBranchRequest {
                request: CreateChangeRequest {
                    title,
                    body,
                    base_ref: entry.base_ref,
                    head_ref: entry.head_ref,
                    draft: args.draft,
                    reviewers: args.reviewers.clone(),
                    assignees: args.assignees.clone(),
                    labels: args.labels.clone(),
                    milestone: args.milestone.clone(),
                    web: args.web,
                    fill: args.fill,
                },
                proof_digest,
                proof_summary,
                provenance_markdown: None,
            });
        }
    } else {
        if args.push && !args.dry_run {
            let candidate_branches = if let Some(head) = args.head.as_deref() {
                validate_branch_name(head)?;
                vec![head.to_owned()]
            } else if let Some(head) = current_attached_branch(&git) {
                vec![head]
            } else {
                Vec::new()
            };
            let stale = branches_needing_export(&repo, &idx, &git, &candidate_branches)?;
            if !stale.is_empty() || crate::git::sync::has_pending_export(&repo) {
                drop(idx);
                drop(repo);
                progress.phase("exporting commits to git...");
                export_colocated_git(ctx)?;
                progress.phase("planning pull request...");
                repo = ctx.open_repo(LockMode::Read)?;
                idx = open_index_read_only(&repo)?;
            }
        }
        let head_ref = match args.head.as_deref() {
            Some(head) => head.to_owned(),
            None => current_attached_branch(&git).ok_or_else(|| {
                CliError::Forge(
                    "HEAD is detached; switch to a branch or pass --head <BRANCH>".to_owned(),
                )
            })?,
        };
        validate_branch_name(&head_ref)?;
        validate_branch_name(&trunk)?;
        if head_ref == trunk {
            return Err(CliError::Forge(format!(
                "head branch '{head_ref}' matches base branch '{trunk}'; switch to a feature branch or pass --base"
            )));
        }
        if args.push {
            push_branches.push(head_ref.clone());
        }
        let (rev_opt, desc) = branch_revision_and_description(&repo, &idx, &head_ref)?;
        let git_head = git_rev_parse_head(&git, &head_ref);
        let (default_title, default_body) = if args.fill {
            fill_from_git_commits(&git, &trunk, &head_ref)
                .unwrap_or_else(|| split_description(&desc, &head_ref))
        } else {
            split_description(&desc, &head_ref)
        };
        let title = args.title.clone().unwrap_or(default_title);
        let mut body = args
            .body
            .clone()
            .unwrap_or_else(|| merge_body_and_template(default_body, pr_template.as_deref()));
        let (proof_digest, proof_summary) = if attach_proof {
            progress.phase("verifying proof bundle...");
            let summary = load_and_verify_proof_for_branch(
                &repo_root,
                &head_ref,
                rev_opt.as_ref(),
                git_head.as_deref(),
                explicit_proof_path.as_deref(),
            )?;
            append_proof_summary(&mut body, &summary);
            let digest = summary.proof_digest.clone();
            (Some(digest), Some(summary))
        } else {
            (None, None)
        };
        planned.push(PlannedBranchRequest {
            request: CreateChangeRequest {
                title,
                body,
                base_ref: trunk,
                head_ref,
                draft: args.draft,
                reviewers: args.reviewers.clone(),
                assignees: args.assignees.clone(),
                labels: args.labels.clone(),
                milestone: args.milestone.clone(),
                web: args.web,
                fill: args.fill,
            },
            proof_digest,
            proof_summary,
            provenance_markdown: None,
        });
    }

    // Release the Ordinality repository lock before invoking external Git or forge CLIs.
    drop(idx);
    drop(repo);

    if args.attach_provenance {
        let Some(renderer) = provenance_renderer else {
            return Err(CliError::Forge(
                "pr create --attach-provenance must be invoked through the ord CLI orchestrator"
                    .to_owned(),
            ));
        };
        let total = u64::try_from(planned.len()).unwrap_or(u64::MAX);
        progress.phase_with_count("verifying provenance...", 0, Some(total));
        for (i, item) in planned.iter_mut().enumerate() {
            let md = renderer(&item.request.base_ref, &item.request.head_ref)?;
            upsert_provenance_block(&mut item.request.body, &md);
            item.provenance_markdown = Some(md);
            let done = u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX);
            progress.set_count(done, Some(total));
        }
    }

    let adapter = adapter_for(target.kind);

    if args.dry_run {
        let outcomes: Vec<CreateOutcome> = planned
            .iter()
            .map(|item| {
                let command =
                    adapter.plan_command(&target, PlannedForgeOp::Create(&item.request))?;
                Ok(CreateOutcome {
                    action: "would-create",
                    number: 0,
                    head_ref: item.request.head_ref.clone(),
                    base_ref: item.request.base_ref.clone(),
                    title: item.request.title.clone(),
                    url: String::new(),
                    draft: item.request.draft,
                    proof_digest: item.proof_digest.clone(),
                    provenance_attached: item.provenance_markdown.is_some(),
                    command: Some(command),
                })
            })
            .collect::<Result<Vec<_>, CliError>>()?;
        progress.finish();
        return render_create_output(
            ctx,
            &target,
            true,
            args.stack,
            &push_branches,
            &outcomes,
            &[],
            ctx.is_json(),
        );
    }

    let Some(approval) = approval else {
        return Ok(());
    };

    // Optional push of unpushed branches before opening requests.
    if args.push && !push_branches.is_empty() {
        progress.phase("pushing branches to remote...");
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote.as_str()));
        for branch in &push_branches {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = super::run_approved_git_push(&git, &git_args, &approval)?;
    }

    // For `--stack`, fetch open PRs in one batched list call and index by head_ref.
    // If the list reaches its limit (100), fall back to bounded parallel
    // `find_by_head` queries only for unmatched stack branches so repositories
    // with >100 open PRs never miss existing PRs or create duplicates.
    let mut existing_by_head: BTreeMap<String, ChangeRequestSummary> = BTreeMap::new();
    if args.stack {
        progress.phase("checking existing pull requests...");
        let open_prs = adapter.list(
            &target,
            "open",
            OPEN_PR_LIST_LIMIT,
            &ListChangeRequestFilters::default(),
        )?;
        let hit_limit = open_prs.len() >= OPEN_PR_LIST_LIMIT;
        for pr in open_prs {
            let should_replace = existing_by_head
                .get(&pr.head_ref)
                .is_none_or(|cur| pr.number > cur.number);
            if should_replace {
                existing_by_head.insert(pr.head_ref.clone(), pr);
            }
        }
        if hit_limit {
            let unmatched: Vec<&str> = planned
                .iter()
                .filter(|item| !existing_by_head.contains_key(&item.request.head_ref))
                .map(|item| item.request.head_ref.as_str())
                .collect();
            if !unmatched.is_empty() {
                let unmatched_total = u64::try_from(unmatched.len()).unwrap_or(u64::MAX);
                progress.phase_with_count(
                    "querying forge pull requests...",
                    0,
                    Some(unmatched_total),
                );
                let fallback_matches = run_bounded_parallel_with_progress(
                    &unmatched,
                    DEFAULT_FORGE_CONCURRENCY,
                    |head_ref| adapter.find_by_head(&target, head_ref, "open"),
                    |done, total| progress.set_count(done, Some(total)),
                )?;
                for (head_ref, matches) in unmatched.into_iter().zip(fallback_matches) {
                    if let Some(existing) = matches.into_iter().max_by_key(|pr| pr.number) {
                        existing_by_head.insert(head_ref.to_owned(), existing);
                    }
                }
            }
        }
    }

    // Pass 1: create missing PRs in bounded parallel and record number/url for
    // every branch in deterministic stack order.
    let to_create: Vec<(usize, &PlannedBranchRequest)> = planned
        .iter()
        .enumerate()
        .filter(|(_, item)| !existing_by_head.contains_key(&item.request.head_ref))
        .collect();
    let created_views = if to_create.is_empty() {
        Vec::new()
    } else {
        let create_total = u64::try_from(to_create.len()).unwrap_or(u64::MAX);
        progress.phase_with_count("creating pull requests...", 0, Some(create_total));
        run_bounded_parallel_with_progress(
            &to_create,
            DEFAULT_FORGE_CONCURRENCY,
            |(_, item)| adapter.create(&target, &item.request, &approval),
            |done, total| progress.set_count(done, Some(total)),
        )?
    };
    let mut created_by_idx: BTreeMap<usize, ChangeRequestView> = to_create
        .into_iter()
        .map(|(idx, _)| idx)
        .zip(created_views)
        .collect();

    let mut outcomes: Vec<CreateOutcome> = Vec::with_capacity(planned.len());
    let mut created_flags: Vec<bool> = Vec::with_capacity(planned.len());
    for (idx, item) in planned.iter().enumerate() {
        if let Some(existing) = existing_by_head.get(&item.request.head_ref) {
            outcomes.push(CreateOutcome {
                action: "unchanged",
                number: existing.number,
                head_ref: item.request.head_ref.clone(),
                base_ref: item.request.base_ref.clone(),
                title: if existing.title.is_empty() {
                    item.request.title.clone()
                } else {
                    existing.title.clone()
                },
                url: existing.url.clone(),
                draft: item.request.draft,
                proof_digest: item.proof_digest.clone(),
                provenance_attached: item.provenance_markdown.is_some(),
                command: None,
            });
            created_flags.push(false);
        } else if let Some(created) = created_by_idx.remove(&idx) {
            outcomes.push(CreateOutcome {
                action: "created",
                number: created.number,
                head_ref: item.request.head_ref.clone(),
                base_ref: item.request.base_ref.clone(),
                title: item.request.title.clone(),
                url: created.url,
                draft: item.request.draft,
                proof_digest: item.proof_digest.clone(),
                provenance_attached: item.provenance_markdown.is_some(),
                command: None,
            });
            created_flags.push(true);
        }
    }

    // Pass 2 (for `--stack`): synchronize base branches, deterministic stack
    // navigation links, and `.ocp` proof summaries across all PRs in bounded parallel.
    let mut warnings: Vec<String> = Vec::new();
    if args.stack {
        let links = build_stack_links(outcomes.iter().map(|o| {
            (
                o.number,
                o.head_ref.as_str(),
                o.base_ref.as_str(),
                o.url.as_str(),
            )
        }));

        struct PendingEdit {
            outcome_idx: usize,
            was_created: bool,
            request: EditChangeRequest,
        }

        let mut pending_edits: Vec<PendingEdit> = Vec::new();
        for (idx, item) in planned.iter().enumerate() {
            let Some(outcome) = outcomes.get(idx) else {
                continue;
            };
            let was_created = created_flags.get(idx).copied().unwrap_or(false);
            if was_created {
                if links.len() > 1 && outcome.number > 0 {
                    let mut body_with_stack = item.request.body.clone();
                    upsert_stack_section(&mut body_with_stack, &links, &item.request.head_ref);
                    pending_edits.push(PendingEdit {
                        outcome_idx: idx,
                        was_created: true,
                        request: EditChangeRequest {
                            number: outcome.number,
                            body: Some(body_with_stack),
                            ..EditChangeRequest::default()
                        },
                    });
                }
                continue;
            }

            let Some(existing) = existing_by_head.get(&item.request.head_ref) else {
                continue;
            };
            let base_changed = existing.base_ref != item.request.base_ref;
            let updated_body = if let Some(current_body) = existing.body.as_deref() {
                let mut desired = args.body.clone().unwrap_or_else(|| current_body.to_owned());
                if let Some(summary) = &item.proof_summary {
                    upsert_proof_summary(&mut desired, summary);
                }
                if let Some(prov_md) = &item.provenance_markdown {
                    upsert_provenance_block(&mut desired, prov_md);
                }
                upsert_stack_section(&mut desired, &links, &item.request.head_ref);
                if desired != current_body {
                    Some(desired)
                } else {
                    None
                }
            } else if args.body.is_some()
                || item.proof_summary.is_some()
                || item.provenance_markdown.is_some()
            {
                let mut desired = item.request.body.clone();
                upsert_stack_section(&mut desired, &links, &item.request.head_ref);
                Some(desired)
            } else {
                None
            };

            if base_changed || updated_body.is_some() {
                pending_edits.push(PendingEdit {
                    outcome_idx: idx,
                    was_created: false,
                    request: EditChangeRequest {
                        number: existing.number,
                        base_ref: base_changed.then(|| item.request.base_ref.clone()),
                        body: updated_body,
                        ..EditChangeRequest::default()
                    },
                });
            }
        }

        if !pending_edits.is_empty() && !adapter.capabilities(&target).edit {
            warnings.push(format!(
                "skipped stack link/base updates for {} {}(s): pr edit is not supported by the {} adapter",
                pending_edits.len(),
                target.kind.short_label(),
                target.kind.as_str()
            ));
        } else if !pending_edits.is_empty() {
            let edit_total = u64::try_from(pending_edits.len()).unwrap_or(u64::MAX);
            progress.phase_with_count("updating pull requests...", 0, Some(edit_total));
            let edit_results = run_bounded_parallel_with_progress(
                &pending_edits,
                DEFAULT_FORGE_CONCURRENCY,
                |edit| adapter.edit(&target, &edit.request, &approval),
                |done, total| progress.set_count(done, Some(total)),
            )?;
            for (edit, updated) in pending_edits.into_iter().zip(edit_results) {
                if !edit.was_created
                    && let Some(outcome) = outcomes.get_mut(edit.outcome_idx)
                {
                    if !updated.url.is_empty() {
                        outcome.url = updated.url;
                    }
                    outcome.action = "updated";
                }
            }
        }
    }

    progress.finish();
    render_create_output(
        ctx,
        &target,
        false,
        args.stack,
        &push_branches,
        &outcomes,
        &warnings,
        ctx.is_json(),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_create_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    dry_run: bool,
    stack: bool,
    pushed: &[String],
    outcomes: &[CreateOutcome],
    warnings: &[String],
    as_json: bool,
) -> Result<(), CliError> {
    if as_json {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr create", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_bool("dry_run", dry_run);
                obj.field_bool("stack", stack);
                obj.field_array("pushed_branches", |arr| {
                    for b in pushed {
                        arr.str(b);
                    }
                });
                obj.field_array("requests", |arr| {
                    for o in outcomes {
                        arr.object(|item| {
                            item.field_str("action", o.action);
                            item.field_u64("number", o.number);
                            item.field_str("head_ref", &o.head_ref);
                            item.field_str("base_ref", &o.base_ref);
                            item.field_str("title", &o.title);
                            item.field_str("url", &o.url);
                            item.field_bool("draft", o.draft);
                            item.field_opt_str("proof_digest", o.proof_digest.as_deref());
                            item.field_bool("provenance_attached", o.provenance_attached);
                            if let Some(cmd) = &o.command {
                                item.field_array("command", |cmd_arr| {
                                    for arg in cmd {
                                        cmd_arr.str(arg);
                                    }
                                });
                            }
                        });
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in warnings {
                        arr.str(warning);
                    }
                });
            });
        })
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in warnings {
                ctx.write_warning(warning);
            }
        }
        let style = ctx.presentation().style();
        let mut out = String::new();
        if dry_run && !pushed.is_empty() {
            let branch_list = pushed
                .iter()
                .map(|b| super::render::style_branch(style, b))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "{} {branch_list}",
                style.warning("Would push branches:")
            );
        }
        for o in outcomes {
            if dry_run {
                let _ = writeln!(
                    out,
                    "{} {} for {}: {}",
                    style.warning("Would create"),
                    target.kind.short_label(),
                    super::render::style_refs_right(style, &o.head_ref, &o.base_ref),
                    escape(o.title.as_bytes())
                );
            } else {
                let action_styled = match o.action {
                    "created" | "updated" => style.ok(o.action),
                    _ => style.dim(o.action),
                };
                let pr_part = if o.number > 0 {
                    super::render::style_pr_id(style, target.kind.short_label(), o.number)
                } else {
                    target.kind.short_label().to_owned()
                };
                let url_part = if o.url.is_empty() {
                    String::new()
                } else {
                    format!(" {}", style.dim(&format!("({})", escape(o.url.as_bytes()))))
                };
                let _ = writeln!(
                    out,
                    "{action_styled} {pr_part}: {}{url_part}",
                    super::render::style_refs_right(style, &o.head_ref, &o.base_ref)
                );
            }
            if let Some(digest) = &o.proof_digest {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.dim("  proof:"),
                    style.revision_id_unique(&escape(digest.as_bytes()))
                );
            }
            if o.provenance_attached {
                let label = if dry_run {
                    "verified offline (would attach)"
                } else {
                    "verified offline (attached)"
                };
                let _ = writeln!(out, "{} {}", style.dim("  provenance:"), style.ok(label));
            }
            if dry_run && let Some(cmd) = &o.command {
                let cmd_str = super::render::escape_command(cmd);
                let _ = writeln!(out, "{}", style.dim(&format!("  command: {cmd_str}")));
            }
        }
        ctx.print_human(&out)
    }
}
