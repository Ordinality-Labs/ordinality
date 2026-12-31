//! Read-only O(1) single-workspace lookup for `ord workspace resolve <NAME>`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::workspace::primary_root;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};

const SECONDARY_LOCK_TIMEOUT: Duration = Duration::from_millis(250);
const STALE_REASON: &str = "working copy is stale; run `ord workspace update-stale`";

/// Arguments of `ord workspace resolve`.
#[derive(Debug)]
pub struct WorkspaceResolveArgs {
    /// Registered workspace name to resolve.
    pub name: String,
}

struct ResolveOutcome {
    name: String,
    found: bool,
    path: Option<PathBuf>,
    available: bool,
    stale: bool,
    unavailable_reason: Option<String>,
    registered_workspaces: Vec<String>,
}

/// Resolves a single named workspace strictly read-only and in O(1) with respect
/// to workspace count and working-copy file count.
pub(super) fn resolve(args: &WorkspaceResolveArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name != Repo::DEFAULT_WORKSPACE_NAME {
        Repo::validate_workspace_name(&args.name)?;
    }

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let Some(view_id) = idx.current_view() else {
        return emit_outcome(
            ctx,
            &ResolveOutcome {
                name: args.name.clone(),
                found: false,
                path: None,
                available: false,
                stale: false,
                unavailable_reason: None,
                registered_workspaces: Vec::new(),
            },
        );
    };
    let view = load_view(&repo, view_id)?;

    let view_rev = if args.name == Repo::DEFAULT_WORKSPACE_NAME {
        Some(view.default_working_copy())
    } else {
        view.workspace(args.name.as_bytes())
    };

    let Some(view_rev) = view_rev else {
        let mut secondary_names: Vec<String> = view
            .workspaces()
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();
        secondary_names.sort();
        let mut registered = Vec::with_capacity(1usize.saturating_add(secondary_names.len()));
        registered.push(Repo::DEFAULT_WORKSPACE_NAME.to_owned());
        registered.extend(secondary_names);
        return emit_outcome(
            ctx,
            &ResolveOutcome {
                name: args.name.clone(),
                found: false,
                path: None,
                available: false,
                stale: false,
                unavailable_reason: None,
                registered_workspaces: registered,
            },
        );
    };

    let outcome = inspect_single_workspace(&repo, &args.name, view_rev)?;
    emit_outcome(ctx, &outcome)
}

fn inspect_single_workspace(
    primary_repo: &Repo,
    name: &str,
    view_rev: &ObjectId,
) -> Result<ResolveOutcome, CliError> {
    let (path, opened_repo) = if name == primary_repo.workspace_name() {
        let root = if name == Repo::DEFAULT_WORKSPACE_NAME {
            primary_root(primary_repo)?
        } else {
            primary_repo.root().to_path_buf()
        };
        if !root.is_dir() {
            return Ok(unavailable_outcome(
                name,
                Some(root.clone()),
                format!(
                    "workspace root '{}' does not exist or is not a directory",
                    root.display()
                ),
            ));
        }
        (root, None)
    } else {
        let root = if name == Repo::DEFAULT_WORKSPACE_NAME {
            primary_root(primary_repo)?
        } else {
            match workspace_registry::read_workspace_root(primary_repo.dir(), name) {
                Ok(Some(root)) => root,
                Ok(None) => {
                    return Ok(unavailable_outcome(
                        name,
                        None,
                        format!("workspace '{name}' root is not registered"),
                    ));
                }
                Err(err) => {
                    return Ok(unavailable_outcome(
                        name,
                        None,
                        format!("workspace '{name}' registry error: {err}"),
                    ));
                }
            }
        };

        if !root.is_dir() {
            return Ok(unavailable_outcome(
                name,
                Some(root.clone()),
                format!(
                    "workspace root '{}' does not exist or is not a directory",
                    root.display()
                ),
            ));
        }

        match Repo::open_with_options(
            &root,
            LockMode::Read,
            Some(SECONDARY_LOCK_TIMEOUT),
            Some("workspace resolve"),
        ) {
            Ok(ws_repo) => {
                if !same_primary_dir(ws_repo.dir(), primary_repo.dir()) {
                    return Ok(unavailable_outcome(
                        name,
                        Some(root.clone()),
                        format!(
                            "workspace root '{}' points to a different repository",
                            root.display()
                        ),
                    ));
                }
                (root, Some(ws_repo))
            }
            Err(err) => {
                return Ok(unavailable_outcome(
                    name,
                    Some(root),
                    format!("cannot open workspace '{name}': {err}"),
                ));
            }
        }
    };

    let target_repo = opened_repo.as_ref().unwrap_or(primary_repo);
    let stale = target_repo
        .read_wc_rev()
        .ok()
        .flatten()
        .is_some_and(|recorded| recorded != *view_rev);

    if stale {
        return Ok(ResolveOutcome {
            name: name.to_owned(),
            found: true,
            path: Some(path),
            available: false,
            stale: true,
            unavailable_reason: Some(STALE_REASON.to_owned()),
            registered_workspaces: Vec::new(),
        });
    }

    Ok(ResolveOutcome {
        name: name.to_owned(),
        found: true,
        path: Some(path),
        available: true,
        stale: false,
        unavailable_reason: None,
        registered_workspaces: Vec::new(),
    })
}

fn unavailable_outcome(name: &str, path: Option<PathBuf>, reason: String) -> ResolveOutcome {
    ResolveOutcome {
        name: name.to_owned(),
        found: true,
        path,
        available: false,
        stale: false,
        unavailable_reason: Some(reason),
        registered_workspaces: Vec::new(),
    }
}

fn emit_outcome(ctx: &RunContext, outcome: &ResolveOutcome) -> Result<(), CliError> {
    if ctx.is_json() {
        let path_json = match &outcome.path {
            Some(p) => Json::text(p.display().to_string()),
            None => Json::Null,
        };
        let reason_json = match &outcome.unavailable_reason {
            Some(r) => Json::text(escape(r.as_bytes())),
            None => Json::Null,
        };
        let registered_json = Json::Array(
            outcome
                .registered_workspaces
                .iter()
                .map(|w| Json::text(w.clone()))
                .collect(),
        );
        return ctx.write_stdout(&json::success(
            "workspace resolve",
            Json::Object(vec![
                ("name", Json::text(outcome.name.clone())),
                ("found", Json::Bool(outcome.found)),
                ("path", path_json),
                ("available", Json::Bool(outcome.available)),
                ("stale", Json::Bool(outcome.stale)),
                ("unavailable_reason", reason_json),
                ("registered_workspaces", registered_json),
            ]),
        ));
    }

    if !outcome.found {
        return Err(CliError::Workspace(format!(
            "workspace '{}' not found",
            escape(outcome.name.as_bytes())
        )));
    }
    if outcome.available
        && let Some(ref p) = outcome.path
    {
        return ctx.write_stdout(&format!("{}\n", p.display()));
    }
    if outcome.stale {
        return Err(CliError::StaleWorkspace {
            workspace: outcome.name.clone(),
        });
    }
    let reason = outcome
        .unavailable_reason
        .as_deref()
        .unwrap_or("unavailable");
    Err(CliError::Workspace(format!(
        "workspace '{}' is unavailable: {}",
        escape(outcome.name.as_bytes()),
        escape(reason.as_bytes()),
    )))
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn same_primary_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

impl clap::Args for WorkspaceResolveArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Registered workspace name to resolve"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceResolveArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
