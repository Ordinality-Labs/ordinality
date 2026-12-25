//! `ord rehearse inventory`: list integration candidates and say why each is
//! or is not available. Read-only (`docs/m9/requirements.md` R3, R4).
//!
//! The command name is a proposal pending decision D5.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand, ValueEnum};

use super::pr::{resolve_target_releasing_lock, ForgeOverrideArgs};
use super::RunContext;
use crate::error::CliError;
use crate::forge::remote::ForgeOverrides;
use crate::forge::{adapter_for, validate_pr_number, ForgeKind, ForgeTarget};
use crate::json::{self, Json};
use crate::rehearse::capped::DEFAULT_CAP_BYTES;
use crate::rehearse::github::{self, PullRequest};
use crate::rehearse::groups::{DEFAULT_GROUP_SIZE, DEFAULT_MAX_GROUPS};
use crate::rehearse::inventory::{self, ForgeCandidates, Request, DEFAULT_LIMIT, MAX_LIMIT};
use crate::rehearse::package::{self, PackageRequest};
use crate::rehearse::package_render;
use crate::rehearse::pairs::{self, PairsRequest};
use crate::rehearse::pairs_types::{Completion, PairClass};
use crate::rehearse::plan::{self, PlanRequest};
use crate::rehearse::plan_render;
use crate::rehearse::plan_types::{GroupBudget, GroupClass};
use crate::rehearse::{pairs_export, pairs_matrix, pairs_render, render};
use crate::repo::LockMode;

/// Subcommands of `ord rehearse`.
#[derive(Debug, Subcommand)]
pub(crate) enum RehearseCommand {
    /// List integration candidates and their availability. Writes nothing.
    Inventory(InventoryArgs),
    /// Merge every candidate onto one base, then every pair, in memory.
    /// Writes nothing.
    Pairs(PairsArgs),
    /// Run the full read-only rehearsal pipeline (pairs, bounded groups,
    /// conflict graph, and verified repair waves) in one in-memory overlay.
    Plan(PlanArgs),
    /// Emit a digest-bound, advice-only repair package for one conflicted
    /// candidate (`pqvcs/repair-package/v1` JSON or plain text).
    Package(PackageArgs),
    /// Inspect one pull request or merge request's metadata and diff via `gh`/`glab` (read-only).
    Pr(PrArgs),
}

/// Arguments of `ord rehearse pr`.
#[derive(Debug, Args)]
pub(crate) struct PrArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// GitHub repository (`OWNER/REPO`). Optional: inferred from the colocated Git remote when omitted.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Optional overrides for self-hosted GitHub Enterprise or GitLab remotes.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
    /// Show only pull request metadata without fetching the unified diff.
    #[arg(long)]
    pub no_diff: bool,
    /// Emit machine-readable JSON in the `ordinality.cli.v1` envelope.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord rehearse inventory`.
#[derive(Debug, Args)]
pub(crate) struct InventoryArgs {
    /// Add a revision or Git commit to the listing. May be repeated.
    #[arg(long = "candidate", value_name = "REV")]
    pub candidates: Vec<String>,
    /// Also list open pull requests of OWNER/REPO through `gh`. This is an
    /// opt-in read-only network call; it fetches nothing.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Also list open pull/merge requests from the auto-detected Git remote
    /// forge (`gh` or `glab`, read-only; fetches nothing).
    #[arg(long)]
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    #[arg(long, value_name = "REMOTE", requires = "forge")]
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    #[arg(long, value_name = "REPO", requires = "forge")]
    pub repo: Option<String>,
    /// List at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// Emit machine-readable JSON (`pqvcs/rehearsal-inventory/v1` in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Output format for `ord rehearse pairs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum PairsFormat {
    /// Human-readable summary and non-disjoint pair details.
    #[default]
    Text,
    /// Symmetric terminal conflict matrix with legend, index key, and details.
    Matrix,
    /// Graphviz DOT graph export.
    Dot,
    /// Mermaid flowchart export.
    Mermaid,
}

/// Arguments of `ord rehearse pairs`.
#[derive(Debug, Args)]
pub(crate) struct PairsArgs {
    /// Add a revision or Git commit to the candidates. May be repeated.
    #[arg(long = "candidate", value_name = "REV")]
    pub candidates: Vec<String>,
    /// Also rehearse open pull requests of OWNER/REPO listed through `gh`.
    /// Fetches nothing: a head that is not local is reported unavailable.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    #[arg(long)]
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    #[arg(long, value_name = "REMOTE", requires = "forge")]
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    #[arg(long, value_name = "REPO", requires = "forge")]
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// The base every candidate is integrated onto: an ord revision or a Git
    /// commit. Default: the one base all available candidates declare.
    #[arg(long, value_name = "REV")]
    pub base: Option<String>,
    /// Stop with an incomplete result after this many MiB of new objects.
    #[arg(long, value_name = "MIB", default_value_t = DEFAULT_CAP_BYTES >> 20, value_parser = clap::value_parser!(u32).range(1..=65536).map(u64::from))]
    pub overlay_cap_mib: u64,
    /// Output format (`text`, `matrix`, `dot`, or `mermaid`).
    #[arg(
        long = "format",
        value_enum,
        default_value_t = PairsFormat::Text,
        conflicts_with = "json"
    )]
    pub format: PairsFormat,
    /// Emit machine-readable JSON (`pqvcs/rehearsal/v1` in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord rehearse plan`.
#[derive(Debug, Args)]
pub(crate) struct PlanArgs {
    /// Add a revision or Git commit to the candidates. May be repeated.
    #[arg(long = "candidate", value_name = "REV")]
    pub candidates: Vec<String>,
    /// Also rehearse open pull requests of OWNER/REPO listed through `gh`.
    /// Fetches nothing: a head that is not local is reported unavailable.
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    #[arg(long)]
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    #[arg(long, value_name = "REMOTE", requires = "forge")]
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    #[arg(long, value_name = "REPO", requires = "forge")]
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// The base every candidate is integrated onto: an ord revision or a Git
    /// commit. Default: the one base all available candidates declare.
    #[arg(long, value_name = "REV")]
    pub base: Option<String>,
    /// Stop with an incomplete result after this many MiB of new objects.
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = DEFAULT_CAP_BYTES >> 20,
        value_parser = clap::value_parser!(u32).range(1..=65536).map(u64::from)
    )]
    pub overlay_cap_mib: u64,
    /// Maximum group size for aggregate order simulation (default 3, maximum 8).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_GROUP_SIZE,
        value_parser = clap::value_parser!(u8).range(3..=8).map(usize::from)
    )]
    pub group_size: usize,
    /// Number of deterministic merge orders per group (default: each candidate last once).
    #[arg(
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u8).range(1..=64).map(usize::from)
    )]
    pub orders: Option<usize>,
    /// Stop with an incomplete result after simulating this many groups (default 512).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_MAX_GROUPS,
        value_parser = clap::value_parser!(u16).range(1..=10000).map(usize::from)
    )]
    pub max_groups: usize,
    /// Emit machine-readable JSON (`pqvcs/rehearsal/v1`, stage `plan`, in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord rehearse package`.
#[derive(Debug, Args)]
pub(crate) struct PackageArgs {
    /// Conflicted candidate to emit a repair package for (`source:name`, `name`,
    /// short branch name, or pinned head).
    #[arg(long, value_name = "CANDIDATE")]
    pub candidate: String,
    /// Reuse a previously saved `ord rehearse plan --json` or `pairs --json` file
    /// after re-verifying every pinned base, head, and tree digest locally.
    #[arg(long, value_name = "PATH")]
    pub from_rehearsal: Option<PathBuf>,
    /// Check command to include in the repair package (may be repeated; never inferred).
    #[arg(long = "check", value_name = "CMD")]
    pub checks: Vec<String>,
    /// Write the package to PATH instead of standard output.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// The base every candidate is integrated onto (used when `--from-rehearsal` is absent).
    #[arg(long, value_name = "REV")]
    pub base: Option<String>,
    /// Also rehearse open pull requests of OWNER/REPO (used when `--from-rehearsal` is absent).
    #[arg(long, value_name = "OWNER/REPO")]
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    #[arg(long)]
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    #[arg(long, value_name = "REMOTE", requires = "forge")]
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    #[arg(long, value_name = "REPO", requires = "forge")]
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1024).map(usize::from)
    )]
    pub limit: usize,
    /// Stop with an incomplete result after this many MiB of new objects.
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = DEFAULT_CAP_BYTES >> 20,
        value_parser = clap::value_parser!(u32).range(1..=65536).map(u64::from)
    )]
    pub overlay_cap_mib: u64,
    /// Maximum group size for aggregate order simulation (default 3, maximum 8).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_GROUP_SIZE,
        value_parser = clap::value_parser!(u8).range(3..=8).map(usize::from)
    )]
    pub group_size: usize,
    /// Number of deterministic merge orders per group (default: each candidate last once).
    #[arg(
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u8).range(1..=64).map(usize::from)
    )]
    pub orders: Option<usize>,
    /// Stop with an incomplete result after simulating this many groups (default 512).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_MAX_GROUPS,
        value_parser = clap::value_parser!(u16).range(1..=10000).map(usize::from)
    )]
    pub max_groups: usize,
    /// Emit machine-readable JSON (`pqvcs/repair-package/v1` in the
    /// `ordinality.cli.v1` envelope).
    #[arg(long)]
    pub json: bool,
}

/// Dispatches an `ord rehearse` subcommand.
pub(crate) fn rehearse(command: &RehearseCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        RehearseCommand::Inventory(args) => inventory(args, ctx),
        RehearseCommand::Pairs(args) => pairs(args, ctx),
        RehearseCommand::Plan(args) => plan(args, ctx),
        RehearseCommand::Package(args) => package(args, ctx),
        RehearseCommand::Pr(args) => pr(args, ctx),
    }
}

fn prefetch_forge_candidates(
    ctx: &RunContext,
    github_opt: Option<&str>,
    forge: bool,
    remote: Option<&str>,
    repo: Option<&str>,
) -> Result<Option<ForgeCandidates>, CliError> {
    if let Some(repo_spec) = github_opt {
        github::validate_repo(repo_spec)?;
        let target = ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: repo_spec.to_owned(),
        };
        let adapter = adapter_for(ForgeKind::GitHub);
        let result = adapter
            .list(&target, "open", MAX_LIMIT.saturating_add(1))
            .map(|items| {
                items
                    .into_iter()
                    .map(|item| PullRequest {
                        number: item.number,
                        head: item.head_oid,
                        branch: item.head_ref,
                    })
                    .collect()
            })
            .map_err(|err| err.to_string());
        return Ok(Some(ForgeCandidates {
            kind: ForgeKind::GitHub,
            repo_label: repo_spec.to_owned(),
            result,
        }));
    }
    if !forge {
        return Ok(None);
    }
    let overrides = ForgeOverrides {
        forge: None,
        remote: remote.map(str::to_owned),
        repo: repo.map(str::to_owned),
    };
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let result = adapter
        .list(&target, "open", MAX_LIMIT.saturating_add(1))
        .map(|items| {
            items
                .into_iter()
                .map(|item| PullRequest {
                    number: item.number,
                    head: item.head_oid,
                    branch: item.head_ref,
                })
                .collect()
        })
        .map_err(|err| err.to_string());
    Ok(Some(ForgeCandidates {
        kind: target.kind,
        repo_label: target.repo_arg(),
        result,
    }))
}

fn pr(args: &PrArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    validate_pr_number(args.number).map_err(|err| CliError::Rehearse(err.to_string()))?;
    let target = if let Some(repo_spec) = args.github.as_deref() {
        github::validate_repo(repo_spec)?;
        ForgeTarget {
            kind: ForgeKind::GitHub,
            host: None,
            repo: repo_spec.to_owned(),
        }
    } else {
        let overrides = args.overrides.to_overrides();
        let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
        target
    };

    // Strictly read-only: only `view` and `diff` are ever invoked by `ord rehearse pr`.
    let adapter = adapter_for(target.kind);
    let view = adapter
        .view(&target, args.number)
        .map_err(|err| CliError::Rehearse(err.to_string()))?;
    let diff = if args.no_diff {
        None
    } else {
        Some(
            adapter
                .diff(&target, args.number)
                .map_err(|err| CliError::Rehearse(err.to_string()))?,
        )
    };
    let repo_label = target.repo_arg();

    if args.json {
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(&repo_label)),
            ("number", Json::Number(view.number)),
            ("title", Json::text(&view.title)),
            ("state", Json::text(&view.state)),
            ("author", Json::text(&view.author)),
            ("base_ref", Json::text(&view.base_ref)),
            ("head_ref", Json::text(&view.head_ref)),
            ("head_oid", Json::text(&view.head_oid)),
            ("url", Json::text(&view.url)),
            ("body", Json::text(&view.body)),
            ("diff", diff.as_deref().map_or(Json::Null, Json::text)),
        ]);
        ctx.print_stdout(&json::success("rehearse pr", data))
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} #{}: {}",
            target.kind.short_label(),
            view.number,
            view.title
        );
        let _ = writeln!(out, "Repo:   {repo_label}");
        let _ = writeln!(out, "State:  {}", view.state);
        if !view.author.is_empty() {
            let _ = writeln!(out, "Author: {}", view.author);
        }
        let _ = writeln!(out, "Refs:   {} <- {}", view.base_ref, view.head_ref);
        if !view.head_oid.is_empty() {
            let _ = writeln!(out, "Head:   {}", view.head_oid);
        }
        if !view.url.is_empty() {
            let _ = writeln!(out, "URL:    {}", view.url);
        }
        if !view.body.trim().is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", view.body.trim_end());
        }
        if let Some(ref patch) = diff {
            if !patch.is_empty() {
                let _ = writeln!(out);
                out.push_str(patch);
                if !patch.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        ctx.print_human(&out)
    }
}

fn inventory(args: &InventoryArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let forge_candidates = prefetch_forge_candidates(
        ctx,
        args.github.as_deref(),
        args.forge,
        args.remote.as_deref(),
        args.repo.as_deref(),
    )?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let request = Request {
        explicit: args.candidates.clone(),
        github: args.github.clone(),
        forge_candidates,
        limit: args.limit.clamp(1, MAX_LIMIT),
    };
    let listing = inventory::collect(&repo, &request)?;
    if args.json {
        crate::json::print_success_stream(ctx, "rehearse inventory", |w| {
            w.object(|obj| render::write_json(obj, &listing));
        })
    } else {
        let body = render::text(&listing, ctx.presentation().style());
        ctx.print_paged(&body)
    }
}

fn pairs(args: &PairsArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let forge_candidates = prefetch_forge_candidates(
        ctx,
        args.github.as_deref(),
        args.forge,
        args.remote.as_deref(),
        args.repo.as_deref(),
    )?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let request = PairsRequest {
        candidates: Request {
            explicit: args.candidates.clone(),
            github: args.github.clone(),
            forge_candidates,
            limit: args.limit.clamp(1, MAX_LIMIT),
        },
        base: args.base.clone(),
        cap_bytes: args.overlay_cap_mib.saturating_mul(1 << 20),
    };
    let result = pairs::rehearse(&repo, &request)?;
    if args.json {
        crate::json::print_success_stream(ctx, "rehearse pairs", |w| {
            w.object(|obj| pairs_render::write_json(obj, &result));
        })?;
    } else {
        let style = ctx.presentation().style();
        match args.format {
            PairsFormat::Text => {
                let body = pairs_render::text(&result, style);
                ctx.print_paged(&body)?;
            }
            PairsFormat::Matrix => {
                let body = pairs_matrix::render(&result, style);
                ctx.print_paged(&body)?;
            }
            PairsFormat::Dot => {
                let body = pairs_export::render_dot(&result);
                ctx.print_stdout(&body)?;
            }
            PairsFormat::Mermaid => {
                let body = pairs_export::render_mermaid(&result);
                ctx.print_stdout(&body)?;
            }
        }
    }
    rehearsal_exit(&result)
}

fn plan(args: &PlanArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let forge_candidates = prefetch_forge_candidates(
        ctx,
        args.github.as_deref(),
        args.forge,
        args.remote.as_deref(),
        args.repo.as_deref(),
    )?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let request = PlanRequest {
        pairs: PairsRequest {
            candidates: Request {
                explicit: args.candidates.clone(),
                github: args.github.clone(),
                forge_candidates,
                limit: args.limit.clamp(1, MAX_LIMIT),
            },
            base: args.base.clone(),
            cap_bytes: args.overlay_cap_mib.saturating_mul(1 << 20),
        },
        group_budget: GroupBudget {
            group_size: args.group_size,
            orders_limit: args.orders,
            max_groups: args.max_groups,
        },
    };
    let result = plan::rehearse(&repo, &request)?;
    if args.json {
        ctx.print_stdout(&plan_render::json(&result))?;
    } else {
        ctx.print_human(&plan_render::text(&result))?;
    }
    rehearsal_exit(&result)
}

fn rehearsal_exit(result: &crate::rehearse::pairs_types::Rehearsal) -> Result<(), CliError> {
    if matches!(result.completion, Completion::Incomplete(_)) {
        return Err(CliError::RehearseExit { exit_code: 2 });
    }
    let has_pair_error = result.count(PairClass::Error) > 0;
    let has_group_error = result
        .groups
        .as_ref()
        .is_some_and(|g| g.count(GroupClass::Error) > 0);
    if has_pair_error || has_group_error {
        return Err(CliError::RehearseExit { exit_code: 1 });
    }
    Ok(())
}

fn package(args: &PackageArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let forge_candidates = if args.from_rehearsal.is_some() {
        None
    } else {
        prefetch_forge_candidates(
            ctx,
            args.github.as_deref(),
            args.forge,
            args.remote.as_deref(),
            args.repo.as_deref(),
        )?
    };
    let repo = ctx.open_repo(LockMode::Read)?;
    let request = PackageRequest {
        candidate: args.candidate.clone(),
        from_rehearsal: args.from_rehearsal.clone(),
        checks: args.checks.clone(),
        plan: PlanRequest {
            pairs: PairsRequest {
                candidates: Request {
                    explicit: Vec::new(),
                    github: args.github.clone(),
                    forge_candidates,
                    limit: args.limit.clamp(1, MAX_LIMIT),
                },
                base: args.base.clone(),
                cap_bytes: args.overlay_cap_mib.saturating_mul(1 << 20),
            },
            group_budget: GroupBudget {
                group_size: args.group_size,
                orders_limit: args.orders,
                max_groups: args.max_groups,
            },
        },
    };
    let pkg = package::build(&repo, &request)?;
    match &args.output {
        Some(path) => {
            let body = if args.json {
                package_render::json(&pkg)
            } else {
                package_render::text(&pkg)
            };
            fs::write(path, body.as_bytes()).map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })
        }
        None => {
            if args.json {
                ctx.print_stdout(&package_render::json(&pkg))
            } else {
                ctx.print_human(&package_render::text(&pkg))
            }
        }
    }
}
