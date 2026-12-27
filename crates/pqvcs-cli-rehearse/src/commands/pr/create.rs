//! Implementation of `ord pr create` (single and stacked PR/MR creation,
//! pre-push export of stale Ordinality revisions, stack navigation links, and
//! idempotent `.ocp` proof receipt attachment).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::{finish_sync_with_context, open_index_write, prepare_sync};
use pqvcs_cli_git::git::remotes::{
    branches_needing_export, collect_stack_branches, current_attached_branch, resolve_remote_trunk,
};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_cli_proof::commands::proof_verify_repo::RepoProofVerifyOptions;
use pqvcs_kernel::clock::{Clock, SystemClock};

use super::proof::{
    append_proof_summary, load_and_verify_proof_for_branch, upsert_proof_summary,
    ProofReceiptSummary,
};
use super::stack::{
    branch_revision_and_description, collect_ordered_stack, git_rev_parse_head, split_description,
    upsert_stack_section, StackLink,
};
use super::PrCreateArgs;
use crate::commands::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, ChangeRequestSummary, CreateChangeRequest,
    EditChangeRequest, ForgeTarget, PlannedForgeOp,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::repo::LockMode;

/// One planned branch item in a single or stacked `ord pr create`.
#[derive(Debug, Clone)]
struct PlannedBranchRequest {
    request: CreateChangeRequest,
    proof_digest: Option<String>,
    proof_summary: Option<ProofReceiptSummary>,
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

pub(super) fn create(args: &PrCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let attach_proof = args.attach_proof || args.proof.is_some();
    let explicit_proof_path = args.proof.as_deref().map(|p| ctx.resolve_external(p));
    let proof_options = RepoProofVerifyOptions {
        trust_anchors: &args.trust_anchors,
        witness_trust_anchors: args.witness_trust_anchors.as_deref(),
        evaluation_time: args.evaluation_time,
    };

    // Pre-export check for `--push`: when Ordinality has unexported commits on
    // any branch to be pushed, run the `pqvcs-cli-git` export flow under
    // `LockMode::Write` and release the lock before any network / forge CLI.
    if args.push && !args.dry_run {
        let needs_export = {
            let repo = ctx.open_repo(LockMode::Read)?;
            if !crate::git::colocate::is_colocated(&repo) {
                return Err(CliError::NotColocated);
            }
            let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
                command: "git".to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            })?;
            let (_target, remote_opt) = resolve_from_git(&git, &overrides)?;
            let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
            let idx = open_index_read_only(&repo)?;
            let candidate_branches = if args.stack {
                collect_stack_branches(&repo, &idx, &git, &remote, false)?
            } else if let Some(head) = args.head.as_deref() {
                validate_branch_name(head)?;
                vec![head.to_owned()]
            } else if let Some(head) = current_attached_branch(&git) {
                vec![head]
            } else {
                Vec::new()
            };
            let stale = branches_needing_export(&repo, &idx, &git, &candidate_branches)?;
            !stale.is_empty() || crate::git::sync::has_pending_export(&repo)
        };
        if needs_export {
            export_colocated_git(ctx)?;
        }
    }

    // Phase 1: open repository under LockMode::Read, gather all local metadata
    // (target, trunk, stack order, descriptions, unpushed branches, verified
    // .ocp proof summaries), and drop the lock before any network / forge CLI.
    let repo = ctx.open_repo(LockMode::Read)?;
    let repo_root = repo.root().to_path_buf();
    let repo_id = repo.config().repository;
    let colocated = crate::git::colocate::is_colocated(&repo);
    if !colocated {
        return Err(CliError::NotColocated);
    }
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    let idx = open_index_read_only(&repo)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };

    let mut planned = Vec::new();
    let mut push_branches = Vec::new();

    if args.stack {
        let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
        if stack.is_empty() {
            return Err(CliError::Forge(
                "no local stack branches found ahead of trunk; create a branch and save changes first"
                    .to_owned(),
            ));
        }
        if args.push {
            push_branches = collect_stack_branches(&repo, &idx, &git, &remote, false)?;
        }
        for entry in stack {
            validate_branch_name(&entry.head_ref)?;
            validate_branch_name(&entry.base_ref)?;
            let (default_title, default_body) =
                split_description(&entry.description, &entry.head_ref);
            let (title, mut body) = if planned.is_empty() {
                (
                    args.title.clone().unwrap_or(default_title),
                    args.body.clone().unwrap_or(default_body),
                )
            } else {
                (default_title, default_body)
            };
            let (proof_digest, proof_summary) = if attach_proof {
                let summary = load_and_verify_proof_for_branch(
                    &repo_root,
                    repo_id.as_slice(),
                    &entry.head_ref,
                    Some(&entry.revision),
                    entry.git_head.as_deref(),
                    None,
                    &proof_options,
                    ctx,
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
                    base_ref: entry.base_ref,
                    head_ref: entry.head_ref,
                    draft: args.draft,
                },
                proof_digest,
                proof_summary,
            });
        }
    } else {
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
        let (default_title, default_body) = split_description(&desc, &head_ref);
        let title = args.title.clone().unwrap_or(default_title);
        let mut body = args.body.clone().unwrap_or(default_body);
        let (proof_digest, proof_summary) = if attach_proof {
            let summary = load_and_verify_proof_for_branch(
                &repo_root,
                repo_id.as_slice(),
                &head_ref,
                rev_opt.as_ref(),
                git_head.as_deref(),
                explicit_proof_path.as_deref(),
                &proof_options,
                ctx,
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
            },
            proof_digest,
            proof_summary,
        });
    }

    // Release the Ordinality repository lock before invoking external Git or forge CLIs.
    drop(idx);
    drop(repo);

    let adapter = adapter_for(target.kind);

    if args.dry_run {
        let outcomes: Vec<CreateOutcome> = planned
            .iter()
            .map(|item| {
                let command = adapter.plan_command(&target, PlannedForgeOp::Create(&item.request));
                CreateOutcome {
                    action: "would-create",
                    number: 0,
                    head_ref: item.request.head_ref.clone(),
                    base_ref: item.request.base_ref.clone(),
                    title: item.request.title.clone(),
                    url: String::new(),
                    draft: item.request.draft,
                    proof_digest: item.proof_digest.clone(),
                    command: Some(command),
                }
            })
            .collect();
        return render_create_output(
            ctx,
            &target,
            true,
            args.stack,
            &push_branches,
            &outcomes,
            ctx.is_json(),
        );
    }

    // Optional push of unpushed branches before opening requests.
    if args.push && !push_branches.is_empty() {
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote.as_str()));
        for branch in &push_branches {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = git.run(&git_args, b"")?;
    }

    // For `--stack`, look up each head branch directly on the forge so
    // repositories with >100 open PRs never miss existing PRs or create duplicates.
    let mut existing_by_head: BTreeMap<String, ChangeRequestSummary> = BTreeMap::new();
    if args.stack {
        for item in &planned {
            let matches = adapter.find_by_head(&target, &item.request.head_ref, "open")?;
            if let Some(existing) = matches.into_iter().max_by_key(|pr| pr.number) {
                existing_by_head.insert(item.request.head_ref.clone(), existing);
            }
        }
    }

    // Pass 1: create missing PRs and record number/url for every branch in the stack.
    let mut outcomes: Vec<CreateOutcome> = Vec::with_capacity(planned.len());
    let mut created_flags: Vec<bool> = Vec::with_capacity(planned.len());
    for item in &planned {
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
                command: None,
            });
            created_flags.push(false);
        } else {
            let created = adapter.create(&target, &item.request)?;
            outcomes.push(CreateOutcome {
                action: "created",
                number: created.number,
                head_ref: item.request.head_ref.clone(),
                base_ref: item.request.base_ref.clone(),
                title: item.request.title.clone(),
                url: created.url,
                draft: item.request.draft,
                proof_digest: item.proof_digest.clone(),
                command: None,
            });
            created_flags.push(true);
        }
    }

    // Pass 2 (for `--stack`): synchronize base branches, deterministic stack
    // navigation links, and `.ocp` proof summaries across all PRs in the stack.
    if args.stack {
        let links: Vec<StackLink> = outcomes
            .iter()
            .map(|o| StackLink {
                number: o.number,
                head_ref: o.head_ref.clone(),
                base_ref: o.base_ref.clone(),
                url: o.url.clone(),
            })
            .collect();

        for (idx, item) in planned.iter().enumerate() {
            let Some(outcome) = outcomes.get_mut(idx) else {
                continue;
            };
            let was_created = created_flags.get(idx).copied().unwrap_or(false);
            if was_created {
                if links.len() > 1 && outcome.number > 0 {
                    let mut body_with_stack = item.request.body.clone();
                    upsert_stack_section(&mut body_with_stack, &links, &item.request.head_ref);
                    let _ = adapter.edit(
                        &target,
                        &EditChangeRequest {
                            number: outcome.number,
                            body: Some(body_with_stack),
                            ..EditChangeRequest::default()
                        },
                    )?;
                }
                continue;
            }

            let Some(existing) = existing_by_head.get(&item.request.head_ref) else {
                continue;
            };
            let base_changed = existing.base_ref != item.request.base_ref;
            let body_override = (idx == 0).then_some(args.body.as_deref()).flatten();
            let updated_body = if let Some(current_body) = existing.body.as_deref() {
                let mut desired = body_override.unwrap_or(current_body).to_owned();
                if let Some(summary) = &item.proof_summary {
                    upsert_proof_summary(&mut desired, summary);
                }
                upsert_stack_section(&mut desired, &links, &item.request.head_ref);
                if desired != current_body {
                    Some(desired)
                } else {
                    None
                }
            } else if body_override.is_some() || item.proof_summary.is_some() {
                let mut desired = item.request.body.clone();
                upsert_stack_section(&mut desired, &links, &item.request.head_ref);
                Some(desired)
            } else {
                None
            };

            if base_changed || updated_body.is_some() {
                let updated = adapter.edit(
                    &target,
                    &EditChangeRequest {
                        number: existing.number,
                        base_ref: base_changed.then(|| item.request.base_ref.clone()),
                        body: updated_body,
                        ..EditChangeRequest::default()
                    },
                )?;
                if !updated.url.is_empty() {
                    outcome.url = updated.url;
                }
                outcome.action = "updated";
            }
        }
    }

    render_create_output(
        ctx,
        &target,
        false,
        args.stack,
        &push_branches,
        &outcomes,
        ctx.is_json(),
    )
}

fn render_create_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    dry_run: bool,
    stack: bool,
    pushed: &[String],
    outcomes: &[CreateOutcome],
    as_json: bool,
) -> Result<(), CliError> {
    if as_json {
        let requests = outcomes
            .iter()
            .map(|o| {
                let mut fields = vec![
                    ("action", Json::text(o.action)),
                    ("number", Json::Number(o.number)),
                    ("head_ref", Json::text(&o.head_ref)),
                    ("base_ref", Json::text(&o.base_ref)),
                    ("title", Json::text(&o.title)),
                    ("url", Json::text(&o.url)),
                    ("draft", Json::Bool(o.draft)),
                    (
                        "proof_digest",
                        o.proof_digest.as_deref().map_or(Json::Null, Json::text),
                    ),
                ];
                if let Some(cmd) = &o.command {
                    fields.push(("command", Json::Array(cmd.iter().map(Json::text).collect())));
                }
                Json::Object(fields)
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("dry_run", Json::Bool(dry_run)),
            ("stack", Json::Bool(stack)),
            (
                "pushed_branches",
                Json::Array(pushed.iter().map(Json::text).collect()),
            ),
            ("requests", Json::Array(requests)),
        ]);
        ctx.print_stdout(&json::success("pr create", data))
    } else {
        let mut out = String::new();
        if dry_run && !pushed.is_empty() {
            let _ = writeln!(out, "Would push branches: {}", pushed.join(", "));
        }
        for o in outcomes {
            if dry_run {
                let _ = writeln!(
                    out,
                    "Would create {} for {} -> {}: {}",
                    target.kind.short_label(),
                    o.head_ref,
                    o.base_ref,
                    escape(o.title.as_bytes())
                );
                if let Some(digest) = &o.proof_digest {
                    let _ = writeln!(out, "  proof: {digest}");
                }
                if let Some(cmd) = &o.command {
                    let _ = writeln!(out, "  command: {}", cmd.join(" "));
                }
            } else {
                let num_part = if o.number > 0 {
                    format!(" #{}", o.number)
                } else {
                    String::new()
                };
                let url_part = if o.url.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", o.url)
                };
                let _ = writeln!(
                    out,
                    "{} {}{num_part}: {} -> {}{url_part}",
                    o.action,
                    target.kind.short_label(),
                    o.head_ref,
                    o.base_ref
                );
                if let Some(digest) = &o.proof_digest {
                    let _ = writeln!(out, "  proof: {digest}");
                }
            }
        }
        ctx.print_human(&out)
    }
}
