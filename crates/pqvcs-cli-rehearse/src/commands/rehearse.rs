//! `ord rehearse inventory`: list integration candidates and say why each is
//! or is not available. Read-only (`docs/m9/requirements.md` R3, R4).
//!
//! The command name is a proposal pending decision D5.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};

use super::pr::{resolve_target_releasing_lock, ForgeOverrideArgs, PrViewArgs};
use super::RunContext;
use crate::error::CliError;
use crate::forge::remote::ForgeOverrides;
use crate::forge::{list_change_requests, ForgeKind, ForgeTarget};
use crate::json;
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
use crate::rehearse::{html_export, pairs_export, pairs_matrix, pairs_render, render};
use crate::repo::LockMode;
use pqvcs_cli_runtime::term::ProgressReporter;

/// Subcommands of `ord rehearse`.
#[derive(Debug)]
pub enum RehearseCommand {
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
    /// Inspect one pull request or merge request's metadata and diff via `gh`, `glab`, `tea`, or `az` (read-only).
    Pr(PrArgs),
}

/// Arguments of `ord rehearse pr`.
#[derive(Debug)]
pub struct PrArgs {
    /// Pull request or merge request number.
    pub number: u64,
    /// GitHub repository (`OWNER/REPO`). Optional: inferred from the colocated Git remote when omitted.
    pub github: Option<String>,
    /// Optional overrides for GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, Bitbucket Data Center, or self-hosted remotes.
    pub overrides: ForgeOverrideArgs,
    /// Show only pull request metadata without fetching the unified diff.
    pub no_diff: bool,
}

/// Arguments of `ord rehearse inventory`.
#[derive(Debug)]
pub struct InventoryArgs {
    /// Add a revision or Git commit to the listing. May be repeated.
    pub candidates: Vec<String>,
    /// Also list open pull requests of OWNER/REPO through `gh`. This is an
    /// opt-in read-only network call; it fetches nothing.
    pub github: Option<String>,
    /// Also list open pull/merge requests from the auto-detected Git remote
    /// forge (`gh`, `glab`, `tea`, or `az`, or native HTTPS for GitHub, GitLab,
    /// Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, or Bitbucket Data Center;
    /// read-only, fetches nothing).
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    pub repo: Option<String>,
    /// List at most this many candidates (default 256, maximum 1024).
    pub limit: usize,
}

/// Output format for `ord rehearse pairs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PairsFormat {
    /// Human-readable summary and non-disjoint pair details.
    #[default]
    Text,
    /// Symmetric terminal conflict matrix with legend, index key, and details.
    Matrix,
    /// Graphviz DOT graph export.
    Dot,
    /// Mermaid flowchart export.
    Mermaid,
    /// Interactive self-contained offline HTML viewer.
    Html,
}

/// Output format for `ord rehearse plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PlanFormat {
    /// Human-readable summary, group simulations, and verified waves.
    #[default]
    Text,
    /// Interactive self-contained offline HTML viewer.
    Html,
}

/// Arguments of `ord rehearse pairs`.
#[derive(Debug)]
pub struct PairsArgs {
    /// Add a revision or Git commit to the candidates. May be repeated.
    pub candidates: Vec<String>,
    /// Also rehearse open pull requests of OWNER/REPO listed through `gh`.
    /// Fetches nothing: a head that is not local is reported unavailable.
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    pub limit: usize,
    /// The base every candidate is integrated onto: an ord revision or a Git
    /// commit. Default: the one base all available candidates declare.
    pub base: Option<String>,
    /// Stop with an incomplete result after this many MiB of new objects.
    pub overlay_cap_mib: u64,
    /// Output format (`text`, `matrix`, `dot`, `mermaid`, or `html`).
    pub format: PairsFormat,
    /// Atomically write the `ordinality.cli.v1` JSON envelope to PATH while still emitting stdout (requires `--json`).
    pub out: Option<PathBuf>,
}

/// Arguments of `ord rehearse plan`.
#[derive(Debug)]
pub struct PlanArgs {
    /// Add a revision or Git commit to the candidates. May be repeated.
    pub candidates: Vec<String>,
    /// Also rehearse open pull requests of OWNER/REPO listed through `gh`.
    /// Fetches nothing: a head that is not local is reported unavailable.
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    pub limit: usize,
    /// The base every candidate is integrated onto: an ord revision or a Git
    /// commit. Default: the one base all available candidates declare.
    pub base: Option<String>,
    /// Stop with an incomplete result after this many MiB of new objects.
    pub overlay_cap_mib: u64,
    /// Maximum group size for aggregate order simulation (default 3, maximum 8).
    pub group_size: usize,
    /// Number of deterministic merge orders per group (default: each candidate last once).
    pub orders: Option<usize>,
    /// Stop with an incomplete result after simulating this many groups (default 512).
    pub max_groups: usize,
    /// Output format (`text` or `html`).
    pub(crate) format: PlanFormat,
    /// Atomically write the `ordinality.cli.v1` JSON envelope to PATH while still emitting stdout (requires `--json`).
    pub out: Option<PathBuf>,
}

/// Arguments of `ord rehearse package`.
#[derive(Debug)]
pub struct PackageArgs {
    /// Conflicted candidate to emit a repair package for (`source:name`, `name`,
    /// short branch name, or pinned head).
    pub candidate: String,
    /// Reuse a previously saved `ord rehearse plan --json` or `pairs --json` file
    /// after re-verifying every pinned base, head, and tree digest locally.
    pub from_rehearsal: Option<PathBuf>,
    /// Check command to include in the repair package (may be repeated; never inferred).
    pub checks: Vec<String>,
    /// Write the package to PATH instead of standard output.
    pub output: Option<PathBuf>,
    /// Export matching local resolution cache entries for the package's conflicted paths to a companion bundle file and record its SHA-384 digest.
    pub resolution_bundle: Option<PathBuf>,
    /// The base every candidate is integrated onto (used when `--from-rehearsal` is absent).
    pub base: Option<String>,
    /// Also rehearse open pull requests of OWNER/REPO (used when `--from-rehearsal` is absent).
    pub github: Option<String>,
    /// Also rehearse open pull/merge requests from the auto-detected Git remote forge (read-only).
    pub forge: bool,
    /// Override the Git remote used with `--forge`.
    pub remote: Option<String>,
    /// Override the forge repository used with `--forge`.
    pub repo: Option<String>,
    /// Rehearse at most this many candidates (default 256, maximum 1024).
    pub limit: usize,
    /// Stop with an incomplete result after this many MiB of new objects.
    pub overlay_cap_mib: u64,
    /// Maximum group size for aggregate order simulation (default 3, maximum 8).
    pub group_size: usize,
    /// Number of deterministic merge orders per group (default: each candidate last once).
    pub orders: Option<usize>,
    /// Stop with an incomplete result after simulating this many groups (default 512).
    pub max_groups: usize,
}

/// Dispatches an `ord rehearse` subcommand.
pub fn rehearse(command: &RehearseCommand, ctx: &RunContext) -> Result<(), CliError> {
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
        let result = list_change_requests(&target, "open", MAX_LIMIT.saturating_add(1))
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
    let result = list_change_requests(&target, "open", MAX_LIMIT.saturating_add(1))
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
    ctx.write_warning("`ord rehearse pr` is deprecated; use `ord pr view` instead.");
    let overrides = if let Some(repo_spec) = args.github.as_deref() {
        github::validate_repo(repo_spec)?;
        ForgeOverrideArgs {
            forge: Some(ForgeKind::GitHub),
            remote: args.overrides.remote.clone(),
            repo: Some(repo_spec.to_owned()),
        }
    } else {
        ForgeOverrideArgs {
            forge: args.overrides.forge,
            remote: args.overrides.remote.clone(),
            repo: args.overrides.repo.clone(),
        }
    };
    let view_args = PrViewArgs {
        number: Some(args.number),
        overrides,
        no_diff: args.no_diff,
        comments: false,
        unresolved: false,
    };
    super::pr::view_with_command_name(&view_args, ctx, "rehearse pr")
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
    if ctx.is_json() {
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
    let mut progress = ProgressReporter::new(ctx);
    if args.github.is_some() || args.forge {
        progress.phase("fetching forge candidates...");
    }
    let forge_candidates = prefetch_forge_candidates(
        ctx,
        args.github.as_deref(),
        args.forge,
        args.remote.as_deref(),
        args.repo.as_deref(),
    )?;
    progress.phase("opening repository...");
    let repo = ctx.open_repo(LockMode::Read)?;
    let out_path = args
        .out
        .as_deref()
        .map(|raw| validate_and_resolve_out_path(raw, ctx, repo.dir()))
        .transpose()?;
    let request = PairsRequest {
        candidates: Request {
            explicit: args.candidates.clone(),
            github: args.github.clone(),
            forge_candidates,
            limit: args.limit.clamp(1, MAX_LIMIT),
        },
        base: args.base.clone(),
        cap_bytes: crate::rehearse::capped::effective_cap_bytes(
            args.overlay_cap_mib.saturating_mul(1 << 20),
        ),
    };
    progress.phase("rehearsing pairwise merges...");
    let result = pairs::rehearse(&repo, &request)?;
    progress.finish();
    if ctx.is_json() {
        if let Some(path) = out_path.as_deref() {
            let body = json::success_stream("rehearse pairs", 4096, |w| {
                w.object(|obj| pairs_render::write_json(obj, &result));
            });
            write_rehearsal_out(path, &body)?;
            write_json_stdout(ctx, &body)?;
        } else {
            crate::json::print_success_stream(ctx, "rehearse pairs", |w| {
                w.object(|obj| pairs_render::write_json(obj, &result));
            })?;
        }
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
            PairsFormat::Html => {
                let body = html_export::render_html(&result);
                ctx.print_stdout(&body)?;
            }
        }
    }
    rehearsal_exit(&result)
}

fn plan(args: &PlanArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    let mut progress = ProgressReporter::new(ctx);
    if args.github.is_some() || args.forge {
        progress.phase("fetching forge candidates...");
    }
    let forge_candidates = prefetch_forge_candidates(
        ctx,
        args.github.as_deref(),
        args.forge,
        args.remote.as_deref(),
        args.repo.as_deref(),
    )?;
    progress.phase("opening repository...");
    let repo = ctx.open_repo(LockMode::Read)?;
    let out_path = args
        .out
        .as_deref()
        .map(|raw| validate_and_resolve_out_path(raw, ctx, repo.dir()))
        .transpose()?;
    let request = PlanRequest {
        pairs: PairsRequest {
            candidates: Request {
                explicit: args.candidates.clone(),
                github: args.github.clone(),
                forge_candidates,
                limit: args.limit.clamp(1, MAX_LIMIT),
            },
            base: args.base.clone(),
            cap_bytes: crate::rehearse::capped::effective_cap_bytes(
                args.overlay_cap_mib.saturating_mul(1 << 20),
            ),
        },
        group_budget: GroupBudget {
            group_size: args.group_size,
            orders_limit: args.orders,
            max_groups: args.max_groups,
        },
    };
    progress.phase("rehearsing merge plan...");
    let result = plan::rehearse(&repo, &request)?;
    progress.finish();
    if ctx.is_json() {
        if let Some(path) = out_path.as_deref() {
            let body = json::success_stream("rehearse plan", 4096, |w| {
                plan_render::write_json(w, &result);
            });
            write_rehearsal_out(path, &body)?;
            write_json_stdout(ctx, &body)?;
        } else {
            json::print_success_stream(ctx, "rehearse plan", |w| {
                plan_render::write_json(w, &result);
            })?;
        }
    } else {
        match args.format {
            PlanFormat::Text => ctx.print_human(&plan_render::text(&result))?,
            PlanFormat::Html => ctx.print_stdout(&html_export::render_html(&result))?,
        }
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

fn path_contains_ord_component(path: &Path) -> bool {
    path.components().any(|comp| {
        if let Component::Normal(seg) = comp {
            if cfg!(windows) {
                seg.to_string_lossy().eq_ignore_ascii_case(".ord")
            } else {
                seg == ".ord"
            }
        } else {
            false
        }
    })
}

fn validate_and_resolve_out_path(
    raw: &Path,
    ctx: &RunContext,
    repo_dir: &Path,
) -> Result<PathBuf, CliError> {
    if !ctx.is_json() {
        return Err(CliError::Rehearse("`--out` requires `--json`".to_owned()));
    }
    if raw.as_os_str().is_empty() {
        return Err(CliError::Rehearse(
            "`--out` path must not be empty".to_owned(),
        ));
    }
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        ctx.external_dir().join(raw)
    };
    if path_contains_ord_component(raw) || path_contains_ord_component(&resolved) {
        return Err(CliError::Rehearse(format!(
            "refusing to write rehearsal output inside `.ord/` metadata directory: '{}'",
            resolved.display()
        )));
    }
    if resolved.is_dir() {
        return Err(CliError::Rehearse(format!(
            "`--out` path '{}' is a directory",
            resolved.display()
        )));
    }
    let parent = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_repo_dir = fs::canonicalize(repo_dir).map_err(|source| CliError::Io {
        path: repo_dir.to_path_buf(),
        source,
    })?;
    let mut existing_ancestor = parent;
    while !existing_ancestor.exists() {
        let Some(next) = existing_ancestor.parent() else {
            break;
        };
        if next == existing_ancestor || next.as_os_str().is_empty() {
            break;
        }
        existing_ancestor = next;
    }
    let canon_ancestor = fs::canonicalize(existing_ancestor).map_err(|source| CliError::Io {
        path: existing_ancestor.to_path_buf(),
        source,
    })?;
    if canon_ancestor.starts_with(&canon_repo_dir) {
        return Err(CliError::Rehearse(format!(
            "refusing to write rehearsal output inside `.ord/` metadata directory: '{}'",
            resolved.display()
        )));
    }
    if resolved.exists()
        && let Ok(canon_target) = fs::canonicalize(&resolved)
        && canon_target.starts_with(&canon_repo_dir)
    {
        return Err(CliError::Rehearse(format!(
            "refusing to write rehearsal output inside `.ord/` metadata directory: '{}'",
            resolved.display()
        )));
    }
    Ok(resolved)
}

fn write_rehearsal_out(path: &Path, body: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    atomic_publish_file(path, body.as_bytes(), AtomicPublishOptions::default()).map_err(|source| {
        CliError::Io {
            path: path.to_path_buf(),
            source: source.into(),
        }
    })
}

fn write_json_stdout(ctx: &RunContext, body: &str) -> Result<(), CliError> {
    match ctx.write_stdout(body) {
        Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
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
    let resolution_bundle = args.resolution_bundle.as_ref().map(|path| {
        if path.is_absolute() {
            path.clone()
        } else {
            ctx.external_dir().join(path)
        }
    });
    let request = PackageRequest {
        candidate: args.candidate.clone(),
        from_rehearsal: args.from_rehearsal.clone(),
        checks: args.checks.clone(),
        resolution_bundle,
        plan: PlanRequest {
            pairs: PairsRequest {
                candidates: Request {
                    explicit: Vec::new(),
                    github: args.github.clone(),
                    forge_candidates,
                    limit: args.limit.clamp(1, MAX_LIMIT),
                },
                base: args.base.clone(),
                cap_bytes: crate::rehearse::capped::effective_cap_bytes(
                    args.overlay_cap_mib.saturating_mul(1 << 20),
                ),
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
            let body = if ctx.is_json() {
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
            if ctx.is_json() {
                json::print_success_stream(ctx, "rehearse package", |w| {
                    package_render::write_json(w, &pkg);
                })
            } else {
                ctx.print_human(&package_render::text(&pkg))
            }
        }
    }
}

mod cli_args;
