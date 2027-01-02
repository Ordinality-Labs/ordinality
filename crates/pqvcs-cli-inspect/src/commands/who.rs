//! `ord who [[-r REV] [-n N] <path>]` (Requirements 15.4, 15.5).
//!
//! Takes no Snapshot. Key mode (no `<path>` and no `--owners`) opens the
//! repository read-only without blocking on `.ord/lock`; `--owners` and
//! path-blaming modes take the repository's shared lock.
//!
//! - Without a path: this computer's Device_Key: its full Key_ID, the
//!   Repository's Profile, the key's algorithm ID and the Key_Store location,
//!   and the Run_ID when run inside an Agent_Run. It never creates a key.
//! - With a path: the Revisions along first parents from `-r` (default `@`)
//!   where that path's Tree_Entry changed, newest first, each with its signer
//!   and description. The path is read relative to the current directory, `..`
//!   is resolved by name without looking at the disk, and the path itself need
//!   not exist.
//!
//! Names and descriptions are untrusted bytes and are shown through
//! [`escape`] (Requirement 18.3).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::codeowners::{Codeowners, CodeownersRule};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::store::ObjectStore;

use super::log::{device_algorithm, device_key, print_paged, warn_unreadable_key, Listing};
use super::save::write_stdout;
use super::tree_path::{self, TreeEntry};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::keys::AGENT_RUN_VAR;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::term::{shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::trust::TrustStore;

/// Stable schema tag for `ord who --json` payloads.
pub(crate) const WHO_JSON_SCHEMA: &str = "pqvcs/who/v1";

/// Arguments of `ord who`.
#[derive(Debug)]
pub struct WhoArgs {
    /// Start searching from this revision instead of `@` (requires `<PATH>`).
    pub revision: Option<String>,
    /// Show at most this many matching revisions (requires `<PATH>`).
    pub count: Option<u64>,
    /// Show declared `CODEOWNERS` for `<PATH>` instead of revision history (requires `<PATH>`).
    pub owners: bool,
    /// Show who changed this path, instead of this computer's key.
    pub path: Option<PathBuf>,
}

/// Shows the device key, who changed a path, or declared `CODEOWNERS` (Requirements 15.4, 15.5).
pub fn who(args: &WhoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if !args.owners && args.path.is_none() {
        let (repo, _lock_status) = ctx.open_repo_read_only_nonblocking()?;
        if ctx.is_json() {
            let out = key_report_json(&repo, ctx)?;
            return write_stdout(ctx, &out);
        }
        let text = key_report(&repo, ctx, ctx.presentation().style())?;
        return print_paged(&text, ctx);
    }

    let repo = ctx.open_repo(LockMode::Read)?;
    let Some(path) = args.path.as_deref() else {
        return Err(CliError::InvalidUsage(
            "ord who --owners requires <PATH>".to_owned(),
        ));
    };
    if args.owners {
        if ctx.is_json() {
            let out = owners_report_json(&repo, ctx, path)?;
            return write_stdout(ctx, &out);
        }
        let text = owners_report(&repo, ctx, path, ctx.presentation().style())?;
        return print_paged(&text, ctx);
    }
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    if ctx.is_json() {
        let out = path_report_json(&repo, ctx, path, args.revision.as_deref(), limit)?;
        return write_stdout(ctx, &out);
    }
    let text = path_report(&repo, ctx, path, args.revision.as_deref(), limit)?;
    print_paged(&text, ctx)
}

fn key_report_json(repo: &Repo, ctx: &RunContext) -> Result<String, CliError> {
    let store = ctx.key_store()?;
    let config = repo.config();
    let (key_id, alg, label) = match device_key(repo, &store)? {
        Some((id, alg)) => {
            let trust = TrustStore::load_merged(Some(repo), Some(&store))?;
            let label = trust.label(&id).map(str::to_owned);
            (Some(hex::encode(id.as_bytes())), alg, label)
        }
        None => (None, device_algorithm(config.profile), None),
    };
    let profile = match config.profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    };
    let run_id = agent_run();
    Ok(json::success_stream("who", 320, |w| {
        w.object(|obj| {
            obj.field_str("schema", WHO_JSON_SCHEMA);
            obj.field_str("mode", "key");
            match &key_id {
                Some(id) => obj.field_str("key_id", id),
                None => obj.field_null("key_id"),
            }
            match &label {
                Some(l) => obj.field_str("label", l),
                None => obj.field_null("label"),
            }
            obj.field_str("profile", profile);
            obj.field_str("algorithm", &String::from_utf8_lossy(alg.id()));
            obj.field_str("key_store", &store.describe());
            match &run_id {
                Some(r) => obj.field_str("agent_run_id", r),
                None => obj.field_null("agent_run_id"),
            }
        });
    }))
}

fn change_action_name(here: &TreeEntry, before: &TreeEntry) -> &'static str {
    match (here, before) {
        (Some(_), None) => "added",
        (None, _) => "deleted",
        (Some(_), Some(_)) => "changed",
    }
}

fn path_report_json(
    repo: &Repo,
    ctx: &RunContext,
    path: &Path,
    revision: Option<&str>,
    limit: usize,
) -> Result<String, CliError> {
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        path,
        repo.config().name_folding(),
    )?;
    let idx = super::open_index_read_only(repo)?;
    let mut listing = Listing::open_with_presentation(
        repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let shown_path = names
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect::<Vec<_>>()
        .join("/");

    let mut matched = Vec::new();
    let start_id = match revision {
        Some(expr) => Some(revset::resolve(repo, &idx, expr)?),
        None => listing
            .view()?
            .map(|view| repo.workspace_working_copy(&view).cloned())
            .transpose()?,
    };
    if limit > 0
        && let Some(mut id) = start_id
    {
        let mut change = listing.change(&id)?;
        let mut here = tree_path::lookup(repo, &change.tree, &names)?;
        loop {
            let parent = match change.parents.first() {
                Some(parent_id) => {
                    let parent = listing.change(parent_id)?;
                    let entry = tree_path::lookup(repo, &parent.tree, &names)?;
                    Some((parent_id.clone(), parent, entry))
                }
                None => None,
            };
            let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
            if here != before {
                let action = change_action_name(&here, &before);
                matched.push((action, id.clone(), change.clone()));
                if matched.len() >= limit {
                    break;
                }
            }
            match parent {
                Some((parent_id, parent_change, entry)) => {
                    id = parent_id;
                    change = parent_change;
                    here = entry;
                }
                None => break,
            }
        }
    }

    let mut rows = Vec::with_capacity(matched.len());
    for (action, rev_id, rev_change) in matched {
        let (timestamp_ns, signer, raw_tag) = listing.revision_origin(&rev_id, &rev_change);
        let creator = idx.creator(&rev_id);
        let signer_key_id = creator.map(|op| hex::encode(op.signer.as_bytes()));
        let tag = raw_tag
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::to_owned);
        rows.push((
            action,
            rev_id,
            rev_change,
            timestamp_ns,
            signer,
            signer_key_id,
            tag,
        ));
    }

    Ok(json::success_stream(
        "who",
        256usize.saturating_add(rows.len().saturating_mul(192)),
        |w| {
            w.object(|obj| {
                obj.field_str("schema", WHO_JSON_SCHEMA);
                obj.field_str("mode", "path");
                obj.field_str("path", &shown_path);
                obj.field_array("revisions", |arr| {
                    for (action, rev_id, rev_change, timestamp_ns, signer, signer_key_id, tag) in
                        &rows
                    {
                        arr.object(|item| {
                            item.field_str("action", action);
                            item.field_str("revision_id", &rev_id.render());
                            item.field_str("change_id", &rev_change.id.render());
                            item.field_u64("timestamp_ns", *timestamp_ns);
                            item.field_str("signer", signer);
                            item.field_opt_str("signer_key_id", signer_key_id.as_deref());
                            item.field_opt_str("tag", tag.as_deref());
                            item.field_str(
                                "description",
                                &String::from_utf8_lossy(&rev_change.description),
                            );
                        });
                    }
                });
            });
        },
    ))
}

/// The Device_Key, one `name: value` line each.
fn key_report(repo: &Repo, ctx: &RunContext, style: Style) -> Result<String, CliError> {
    let store = ctx.key_store()?;
    let config = repo.config();
    let (key_id, alg, label) = match device_key(repo, &store)? {
        Some((id, alg)) => {
            let trust = TrustStore::load_merged(Some(repo), Some(&store))?;
            let label = trust.label(&id).map(str::to_owned);
            (
                style.revision_id_unique(&hex::encode(id.as_bytes())),
                alg,
                label,
            )
        }
        None => (
            style.dim("none yet (ord creates it when it first records a change)"),
            device_algorithm(config.profile),
            None,
        ),
    };
    let profile = match config.profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    };
    let mut out = String::new();
    let _ = writeln!(out, "{}    {key_id}", style.header("Key_ID:"));
    if let Some(label) = label {
        let _ = writeln!(
            out,
            "{}     {}",
            style.header("Label:"),
            escape(label.as_bytes())
        );
    }
    let _ = writeln!(out, "{}   {profile}", style.header("Profile:"));
    let _ = writeln!(out, "{} {}", style.header("Algorithm:"), escape(alg.id()));
    let _ = writeln!(out, "{} {}", style.header("Key store:"), store.describe());
    if let Some(run) = agent_run() {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("Run_ID:"),
            style.change_id_unique(&run)
        );
    }
    Ok(out)
}

/// The Run_ID of the Agent_Run this process runs in: the 32 hex digits of
/// `ORD_AGENT_RUN`, lowercase. A value that isn't one is not shown.
fn agent_run() -> Option<String> {
    let value = crate::env::var_os(AGENT_RUN_VAR)?;
    let text = value.to_str()?;
    let valid = text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| text.to_ascii_lowercase())
}

/// How a Revision changed the path against its first parent.
fn change_name(here: &TreeEntry, before: &TreeEntry, style: Style) -> String {
    match (here, before) {
        (Some(_), None) => style.added("added"),
        (None, _) => style.deleted("deleted"),
        (Some(_), Some(_)) => style.modified("changed"),
    }
}

/// Revisions where `path` changed, newest first.
fn path_report(
    repo: &Repo,
    ctx: &RunContext,
    path: &Path,
    revision: Option<&str>,
    limit: usize,
) -> Result<String, CliError> {
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        path,
        repo.config().name_folding(),
    )?;
    let idx = super::open_index_read_only(repo)?;
    let _ = super::warn_if_git_stale(ctx, repo, &idx);
    let mut listing = Listing::open_with_presentation(
        repo,
        &idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    path_report_with_listing(repo, &idx, &mut listing, &names, revision, limit)
}

pub(crate) fn path_report_with_listing<S: ObjectStore>(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    listing: &mut Listing<'_, S>,
    names: &[Vec<u8>],
    revision: Option<&str>,
    limit: usize,
) -> Result<String, CliError> {
    let mut out = String::new();
    let mut id = match revision {
        Some(expr) => revset::resolve(repo, idx, expr)?,
        None => match listing.view()? {
            Some(view) => repo.workspace_working_copy(&view)?.clone(),
            None => return Ok(out),
        },
    };
    if limit == 0 {
        return Ok(out);
    }

    let style = listing.presentation().style();
    let mut change = listing.change(&id)?;
    let mut here = tree_path::lookup(repo, &change.tree, names)?;
    let mut matched = Vec::new();
    loop {
        let parent = match change.parents.first() {
            Some(parent_id) => {
                let parent = listing.change(parent_id)?;
                let entry = tree_path::lookup(repo, &parent.tree, names)?;
                Some((parent_id.clone(), parent, entry))
            }
            None => None,
        };
        let before = parent.as_ref().and_then(|(_, _, entry)| entry.clone());
        if here != before {
            let label = change_name(&here, &before, style);
            matched.push((label, id.clone(), change.clone()));
            if matched.len() >= limit {
                break;
            }
        }
        match parent {
            Some((parent_id, parent_change, entry)) => {
                id = parent_id;
                change = parent_change;
                here = entry;
            }
            None => break,
        }
    }

    let change_id_strings: Vec<String> = matched.iter().map(|(_, _, c)| c.id.render()).collect();
    let rev_hex_strings: Vec<String> = matched
        .iter()
        .map(|(_, rev_id, _)| hex::encode(rev_id.digest()))
        .collect();
    let change_unique = shortest_unique_prefixes(
        change_id_strings.iter().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rev_hex_strings.iter().map(String::as_str),
        MIN_UNIQUE_PREFIX,
    );

    for (((label, rev_id, rev_change), change_str), rev_hex) in matched
        .into_iter()
        .zip(&change_id_strings)
        .zip(&rev_hex_strings)
    {
        let change_u = change_unique
            .get(change_str)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let row = listing.revision_row_with_prefixes(
            &rev_id,
            &rev_change,
            super::log::RowDecorations::default(),
            change_u,
            rev_u,
        )?;
        let _ = writeln!(out, "{label} {row}");
    }
    if out.is_empty() {
        let shown = names
            .iter()
            .map(|n| escape(n))
            .collect::<Vec<_>>()
            .join("/");
        let _ = writeln!(out, "no revision changed {shown}");
    }
    Ok(out)
}

fn owners_report_json(repo: &Repo, ctx: &RunContext, path: &Path) -> Result<String, CliError> {
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        path,
        repo.config().name_folding(),
    )?;
    let shown_path = names
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let codeowners = Codeowners::load_from_repo(repo.root(), false)?;
    let matched: Option<&CodeownersRule> = codeowners
        .as_ref()
        .and_then(|co| co.owners_for(&shown_path));
    Ok(json::success_stream("who", 320, |w| {
        w.object(|obj| {
            obj.field_str("schema", WHO_JSON_SCHEMA);
            obj.field_str("mode", "owners");
            obj.field_str("path", &shown_path);
            obj.field_opt_str(
                "codeowners_path",
                codeowners.as_ref().map(Codeowners::source_path),
            );
            obj.field_bool("owned", matched.is_some());
            match matched {
                Some(rule) => {
                    obj.field_object("matched_rule", |r| {
                        r.field_u64("line", u64::try_from(rule.line_number).unwrap_or(u64::MAX));
                        r.field_str("pattern", &rule.pattern);
                    });
                    obj.field_array("owners", |arr| {
                        for owner in &rule.owners {
                            arr.str(owner);
                        }
                    });
                }
                None => {
                    obj.field_null("matched_rule");
                    obj.field_array("owners", |_| {});
                }
            }
        });
    }))
}

fn owners_report(
    repo: &Repo,
    ctx: &RunContext,
    path: &Path,
    style: Style,
) -> Result<String, CliError> {
    let names = tree_path::repo_names(
        repo.root(),
        ctx.work_dir(),
        path,
        repo.config().name_folding(),
    )?;
    let shown_path = names
        .iter()
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let escaped_path = names
        .iter()
        .map(|n| escape(n))
        .collect::<Vec<_>>()
        .join("/");
    let codeowners = Codeowners::load_from_repo(repo.root(), false)?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}",
        style.header("Path:"),
        style.path(&escaped_path)
    );
    match codeowners {
        None => {
            let _ = writeln!(
                out,
                "{} {}",
                style.header("CODEOWNERS:"),
                style.dim("none found")
            );
            let _ = writeln!(
                out,
                "{} {}",
                style.header("Owners:"),
                style.warning("unowned")
            );
        }
        Some(co) => match co.owners_for(&shown_path) {
            Some(rule) => {
                let _ = writeln!(
                    out,
                    "{} {}:{}",
                    style.header("CODEOWNERS:"),
                    escape(co.source_path().as_bytes()),
                    rule.line_number
                );
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.header("Pattern:"),
                    escape(rule.pattern.as_bytes())
                );
                let owners = rule
                    .owners
                    .iter()
                    .map(|o| escape(o.as_bytes()))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "{} {owners}", style.header("Owners:"));
            }
            None => {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.header("CODEOWNERS:"),
                    escape(co.source_path().as_bytes())
                );
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.header("Owners:"),
                    style.warning("unowned")
                );
            }
        },
    }
    Ok(out)
}

impl clap::Args for WhoArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .requires("path")
                .help("Start searching from this revision instead of `@` (requires `<PATH>`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("count")
                .short('n')
                .value_name("COUNT")
                .requires("path")
                .help("Show at most this many matching revisions (requires `<PATH>`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("owners")
                .long("owners")
                .requires("path")
                .conflicts_with_all(["revision", "count"])
                .help("Show declared CODEOWNERS for `<PATH>` instead of revision history (requires `<PATH>`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .value_name("PATH")
                .help("Show who changed this path, instead of this computer's key"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WhoArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            count: pqvcs_cli_runtime::cli_args::take_opt(matches, "count")?,
            owners: pqvcs_cli_runtime::cli_args::take_flag(matches, "owners"),
            path: pqvcs_cli_runtime::cli_args::take_opt(matches, "path")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
