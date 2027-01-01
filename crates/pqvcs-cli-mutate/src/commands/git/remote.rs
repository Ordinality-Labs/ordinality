//! `ord git remote` subcommands (`list`, `add`, `remove`, `rename`, `set-url`, `show`).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt::Write as _;

use pqvcs_kernel::clock::{Clock, SystemClock};

use super::super::RunContext;
use super::clone_pull::validate_git_arg;
use super::{find_checked_git, find_checked_git_with_config, json_output, open_write};
use crate::display::escape;
use crate::git::binary::Git;
use crate::keys::ensure_key_store_outside_repo;
use crate::repo::LockMode;
use crate::CliError;

mod parse;
use self::parse::{parse_show_remote_urls, remotes_from_config};

/// Arguments of `ord git remote`.
#[derive(Debug, Default)]
pub struct RemoteArgs {
    /// Remote management subcommand (defaults to `list` when omitted).
    pub command: Option<RemoteCommand>,
}

/// Subcommands of `ord git remote`.
#[derive(Debug)]
pub enum RemoteCommand {
    /// List configured Git remotes and their URLs.
    List(RemoteListArgs),
    /// Add a new Git remote and sync remote-tracking refs.
    Add(RemoteAddArgs),
    /// Remove a configured Git remote and sync remote-tracking refs.
    Remove(RemoteRemoveArgs),
    /// Rename a configured Git remote and sync remote-tracking refs.
    Rename(RemoteRenameArgs),
    /// Update the fetch or push URL of a configured Git remote.
    SetUrl(RemoteSetUrlArgs),
    /// Show details about a configured Git remote.
    Show(RemoteShowArgs),
}

/// Arguments of `ord git remote list`.
#[derive(Debug, Default)]
pub struct RemoteListArgs {}

/// Arguments of `ord git remote add`.
#[derive(Debug)]
pub struct RemoteAddArgs {
    /// Fetch from the remote immediately after adding it.
    pub fetch: bool,
    /// Name of the remote to add.
    pub name: String,
    /// URL or local path of the remote repository.
    pub url: String,
}

/// Arguments of `ord git remote remove`.
#[derive(Debug)]
pub struct RemoteRemoveArgs {
    /// Name of the remote to remove.
    pub name: String,
}

/// Arguments of `ord git remote rename`.
#[derive(Debug)]
pub struct RemoteRenameArgs {
    /// Existing remote name.
    pub old: String,
    /// New remote name.
    pub new: String,
}

/// Arguments of `ord git remote set-url`.
#[derive(Debug)]
pub struct RemoteSetUrlArgs {
    /// Update push URL(s) instead of fetch URL(s).
    pub push: bool,
    /// Name of the remote to update.
    pub name: String,
    /// New URL for the remote.
    pub new_url: String,
    /// Optional regex matching the old URL to replace.
    pub old_url: Option<String>,
}

/// Arguments of `ord git remote show`.
#[derive(Debug)]
pub struct RemoteShowArgs {
    /// Do not query remote heads over the network (inspect local configuration only).
    pub no_query: bool,
    /// Name of the remote to inspect.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RemoteEntry {
    pub(super) name: String,
    pub(super) fetch_url: Option<String>,
    pub(super) push_url: Option<String>,
}

/// Runs an `ord git remote` subcommand.
pub(super) fn remote(args: &RemoteArgs, ctx: &RunContext) -> Result<(), CliError> {
    match &args.command {
        None => list_remotes(ctx, "git remote"),
        Some(RemoteCommand::List(_)) => list_remotes(ctx, "git remote list"),
        Some(RemoteCommand::Add(a)) => add_remote(a, ctx),
        Some(RemoteCommand::Remove(a)) => remove_remote(a, ctx),
        Some(RemoteCommand::Rename(a)) => rename_remote(a, ctx),
        Some(RemoteCommand::SetUrl(a)) => set_url_remote(a, ctx),
        Some(RemoteCommand::Show(a)) => show_remote(a, ctx),
    }
}

fn parse_remotes_verbose(raw: &[u8]) -> Vec<RemoteEntry> {
    let mut map: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    let text = String::from_utf8_lossy(raw);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, rest)) = trimmed.split_once('\t') else {
            map.entry(trimmed.to_owned()).or_insert((None, None));
            continue;
        };
        let entry = map.entry(name.to_owned()).or_insert((None, None));
        if let Some(url) = rest.strip_suffix(" (fetch)") {
            entry.0 = Some(url.to_owned());
        } else if let Some(url) = rest.strip_suffix(" (push)") {
            entry.1 = Some(url.to_owned());
        } else if entry.0.is_none() {
            entry.0 = Some(rest.to_owned());
        }
    }
    map.into_iter()
        .map(|(name, (fetch_url, push_url))| RemoteEntry {
            name,
            fetch_url,
            push_url,
        })
        .collect()
}

fn query_remotes(git: &Git) -> Result<Vec<RemoteEntry>, CliError> {
    let out = git.run(&[OsStr::new("remote"), OsStr::new("-v")], b"")?;
    Ok(parse_remotes_verbose(&out))
}

fn list_remotes(ctx: &RunContext, json_cmd: &str) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (git, cfg) = find_checked_git_with_config(&repo, "remote")?;
    drop(repo);

    let remotes = match remotes_from_config(&git, &cfg) {
        Some(remotes) => remotes,
        None => query_remotes(&git)?,
    };
    if ctx.is_json() {
        let out = json_output::format_remote_list_json(json_cmd, &remotes);
        return super::super::save::write_stdout(ctx, &out);
    }
    let mut out = String::new();
    let verbose = ctx.presentation().is_verbose();
    for entry in &remotes {
        let name = escape(entry.name.as_bytes());
        if verbose {
            if let Some(url) = &entry.fetch_url {
                let _ = writeln!(out, "{name}\t{} (fetch)", escape(url.as_bytes()));
            }
            if let Some(url) = &entry.push_url {
                let _ = writeln!(out, "{name}\t{} (push)", escape(url.as_bytes()));
            }
            if entry.fetch_url.is_none() && entry.push_url.is_none() {
                let _ = writeln!(out, "{name}");
            }
        } else if let Some(url) = &entry.fetch_url {
            let _ = writeln!(out, "{name}\t{}", escape(url.as_bytes()));
        } else {
            let _ = writeln!(out, "{name}");
        }
    }
    super::super::save::write_stdout(ctx, &out)
}

fn show_remote(args: &RemoteShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.name,
        "remote name must be non-empty and not start with '-'",
    )?;
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let git = find_checked_git(&repo, "remote")?;
    drop(repo);

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("remote"), OsStr::new("show")];
    if args.no_query {
        git_args.push(OsStr::new("-n"));
    }
    git_args.push(OsStr::new(args.name.as_str()));

    let raw = git.run(&git_args, b"")?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if ctx.is_json() {
        let (fetch_url, push_url) = parse_show_remote_urls(&text);
        let out = json_output::format_remote_show_json(&args.name, fetch_url, push_url, &text);
        return super::super::save::write_stdout(ctx, &out);
    }
    super::super::save::write_stdout(ctx, &text)
}

fn run_approved_git_remote(
    git: &Git,
    args: &[&OsStr],
    _approval: &pqvcs_cli_runtime::RemoteActionApproval,
) -> Result<Vec<u8>, CliError> {
    git.run(args, b"")
}

fn run_mutating_remote(
    ctx: &RunContext,
    action_label: &str,
    approval_details: &str,
    git_args: &[&OsStr],
) -> Result<crate::git::import::ImportSummary, CliError> {
    let (mut repo, mut idx, key_store) = open_write(ctx)?;
    let verified_key_store = ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let mut signer =
        ctx.lazy_signer_from_verified(&repo, verified_key_store.clone(), SystemClock.now())?;
    let signer_is_agent = signer.is_agent();
    let approval = if ctx.in_agent_run() || signer_is_agent {
        let repo_dir = repo.dir().to_path_buf();
        // Release the repository write lock before prompting an interactive
        // operator so concurrent `ord` commands do not block waiting on locks.
        drop(signer);
        drop(idx);
        drop(repo);
        let token = ctx.authorize_remote_action_for_signer(
            Some(&repo_dir),
            signer_is_agent,
            action_label,
            approval_details,
        )?;
        let (reopened_repo, reopened_idx, _) = open_write(ctx)?;
        repo = reopened_repo;
        idx = reopened_idx;
        signer =
            ctx.lazy_signer_from_verified(&repo, verified_key_store.clone(), SystemClock.now())?;
        token
    } else {
        ctx.authorize_remote_action_for_signer(
            Some(repo.dir()),
            false,
            action_label,
            approval_details,
        )?
    };
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::super::prepare_before_snapshot(&repo, &mut idx, &signer, &signer)?;
    let git = find_checked_git(&repo, "remote")?;

    // Release the repository write lock during Git remote command / network I/O.
    drop(signer);
    drop(idx);
    drop(repo);
    let _ = run_approved_git_remote(&git, git_args, &approval)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::super::open_index_write(&repo)?;
    let signer = ctx.lazy_signer_from_verified(&repo, verified_key_store, SystemClock.now())?;
    let mut post_bridge = super::super::BridgeContext::default();
    crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )
}

fn add_remote(args: &RemoteAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.name,
        "remote name must be non-empty and not start with '-'",
    )?;
    validate_git_arg(
        &args.url,
        "remote URL must be non-empty and not start with '-'",
    )?;
    let mut git_args: Vec<&OsStr> = vec![OsStr::new("remote"), OsStr::new("add")];
    if args.fetch {
        git_args.push(OsStr::new("-f"));
    }
    git_args.push(OsStr::new("--"));
    git_args.push(OsStr::new(args.name.as_str()));
    git_args.push(OsStr::new(args.url.as_str()));

    let details = format!(
        "name: {}, url: {}, fetch: {}",
        args.name, args.url, args.fetch
    );
    let imported = run_mutating_remote(ctx, "ord git remote add", &details, &git_args)?;
    if ctx.is_json() {
        let out = json_output::format_remote_add_json(
            &args.name,
            &args.url,
            args.fetch,
            imported.commits,
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    let msg = format!(
        "Added Git remote {} ({}) and synced remote-tracking refs.\n",
        escape(args.name.as_bytes()),
        escape(args.url.as_bytes())
    );
    super::super::save::write_stdout(ctx, &msg)
}

fn remove_remote(args: &RemoteRemoveArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.name,
        "remote name must be non-empty and not start with '-'",
    )?;
    let git_args = [
        OsStr::new("remote"),
        OsStr::new("remove"),
        OsStr::new(args.name.as_str()),
    ];
    let details = format!("name: {}", args.name);
    let _imported = run_mutating_remote(ctx, "ord git remote remove", &details, &git_args)?;
    if ctx.is_json() {
        let out = json_output::format_remote_remove_json(&args.name);
        return super::super::save::write_stdout(ctx, &out);
    }
    let msg = format!(
        "Removed Git remote {} and synced remote-tracking refs.\n",
        escape(args.name.as_bytes())
    );
    super::super::save::write_stdout(ctx, &msg)
}

fn rename_remote(args: &RemoteRenameArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.old,
        "remote name must be non-empty and not start with '-'",
    )?;
    validate_git_arg(
        &args.new,
        "remote name must be non-empty and not start with '-'",
    )?;
    let git_args = [
        OsStr::new("remote"),
        OsStr::new("rename"),
        OsStr::new(args.old.as_str()),
        OsStr::new(args.new.as_str()),
    ];
    let details = format!("old: {}, new: {}", args.old, args.new);
    let _imported = run_mutating_remote(ctx, "ord git remote rename", &details, &git_args)?;
    if ctx.is_json() {
        let out = json_output::format_remote_rename_json(&args.old, &args.new);
        return super::super::save::write_stdout(ctx, &out);
    }
    let msg = format!(
        "Renamed Git remote {} to {} and synced remote-tracking refs.\n",
        escape(args.old.as_bytes()),
        escape(args.new.as_bytes())
    );
    super::super::save::write_stdout(ctx, &msg)
}

fn set_url_remote(args: &RemoteSetUrlArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_git_arg(
        &args.name,
        "remote name must be non-empty and not start with '-'",
    )?;
    validate_git_arg(
        &args.new_url,
        "remote URL must be non-empty and not start with '-'",
    )?;
    if let Some(old_url) = &args.old_url {
        validate_git_arg(
            old_url,
            "old remote URL must be non-empty and not start with '-'",
        )?;
    }
    let mut git_args: Vec<&OsStr> = vec![OsStr::new("remote"), OsStr::new("set-url")];
    if args.push {
        git_args.push(OsStr::new("--push"));
    }
    git_args.push(OsStr::new("--"));
    git_args.push(OsStr::new(args.name.as_str()));
    git_args.push(OsStr::new(args.new_url.as_str()));
    if let Some(old_url) = &args.old_url {
        git_args.push(OsStr::new(old_url.as_str()));
    }
    let details = format!(
        "name: {}, url: {}, push: {}",
        args.name, args.new_url, args.push
    );
    let _imported = run_mutating_remote(ctx, "ord git remote set-url", &details, &git_args)?;
    if ctx.is_json() {
        let out = json_output::format_remote_set_url_json(&args.name, &args.new_url, args.push);
        return super::super::save::write_stdout(ctx, &out);
    }
    let kind = if args.push { "push URL" } else { "URL" };
    let msg = format!(
        "Updated Git remote {} {kind} to {} and synced remote-tracking refs.\n",
        escape(args.name.as_bytes()),
        escape(args.new_url.as_bytes())
    );
    super::super::save::write_stdout(ctx, &msg)
}

impl clap::Args for RemoteArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = <RemoteCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            command: if matches.subcommand().is_some() {
                Some(<RemoteCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?)
            } else {
                None
            },
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for RemoteCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<RemoteListArgs as clap::Args>::augment_args(
            clap::Command::new("list").about("List configured Git remotes and their URLs"),
        ));
        cmd = cmd.subcommand(<RemoteAddArgs as clap::Args>::augment_args(
            clap::Command::new("add").about("Add a new Git remote and sync remote-tracking refs"),
        ));
        cmd = cmd.subcommand(<RemoteRemoveArgs as clap::Args>::augment_args(
            clap::Command::new("remove")
                .about("Remove a configured Git remote and sync remote-tracking refs"),
        ));
        cmd = cmd.subcommand(<RemoteRenameArgs as clap::Args>::augment_args(
            clap::Command::new("rename")
                .about("Rename a configured Git remote and sync remote-tracking refs"),
        ));
        cmd = cmd.subcommand(<RemoteSetUrlArgs as clap::Args>::augment_args(
            clap::Command::new("set-url")
                .about("Update the fetch or push URL of a configured Git remote"),
        ));
        cmd = cmd.subcommand(<RemoteShowArgs as clap::Args>::augment_args(
            clap::Command::new("show").about("Show details about a configured Git remote"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "list" | "add" | "remove" | "rename" | "set-url" | "show"
        )
    }
}

impl clap::FromArgMatches for RemoteCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "list" => Ok(Self::List(
                <RemoteListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "add" => Ok(Self::Add(
                <RemoteAddArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "remove" => Ok(Self::Remove(
                <RemoteRemoveArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "rename" => Ok(Self::Rename(
                <RemoteRenameArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "set-url" => Ok(Self::SetUrl(
                <RemoteSetUrlArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <RemoteShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for RemoteListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for RemoteAddArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("fetch")
                .short('f')
                .long("fetch")
                .help("Fetch from the remote immediately after adding it"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the remote to add"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("url")
                .required(true)
                .value_name("URL")
                .help("URL or local path of the remote repository"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteAddArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            fetch: pqvcs_cli_runtime::cli_args::take_flag(matches, "fetch"),
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            url: pqvcs_cli_runtime::cli_args::take_req(matches, "url")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for RemoteRemoveArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the remote to remove"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteRemoveArgs {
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

impl clap::Args for RemoteRenameArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("old")
                .required(true)
                .value_name("OLD")
                .help("Existing remote name"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("new")
                .required(true)
                .value_name("NEW")
                .help("New remote name"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteRenameArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            old: pqvcs_cli_runtime::cli_args::take_req(matches, "old")?,
            new: pqvcs_cli_runtime::cli_args::take_req(matches, "new")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for RemoteSetUrlArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("push")
                .long("push")
                .help("Update push URL(s) instead of fetch URL(s)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the remote to update"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("new_url")
                .required(true)
                .value_name("NEW_URL")
                .help("New URL for the remote"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("old_url")
                .value_name("OLD_URL")
                .help("Optional regex matching the old URL to replace"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteSetUrlArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            push: pqvcs_cli_runtime::cli_args::take_flag(matches, "push"),
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            new_url: pqvcs_cli_runtime::cli_args::take_req(matches, "new_url")?,
            old_url: pqvcs_cli_runtime::cli_args::take_opt(matches, "old_url")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for RemoteShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_query")
                .short('n')
                .long("no-query")
                .help(
                    "Do not query remote heads over the network (inspect local configuration only)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the remote to inspect"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RemoteShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            no_query: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_query"),
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
