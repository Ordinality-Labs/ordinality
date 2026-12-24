//! `ord git colocate`, `ord git sync`, `ord git fetch`, `ord git push`, and
//! the machine-readable `ord git mapping`.

use std::ffi::OsStr;
use std::fmt::Write as _;

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::CliError;

/// Commands for the colocated Git bridge.
#[derive(Debug, Subcommand)]
pub enum GitCommand {
    /// Set up colocation with Git.
    Colocate,
    /// Import from and export to colocated Git.
    Sync,
    /// Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality.
    Fetch(FetchArgs),
    /// Export local changes, push to a Git remote, and sync updated remote-tracking refs.
    Push(PushArgs),
    /// List every Git commit the Repository records, with its Revision.
    Mapping(MappingArgs),
}

/// Arguments of `ord git fetch`.
#[derive(Debug, Args)]
pub struct FetchArgs {
    /// Remove remote-tracking references that no longer exist on the remote.
    #[arg(long)]
    pub prune: bool,
    /// Fetch all configured remotes.
    #[arg(long, conflicts_with = "remote")]
    pub all: bool,
    /// Remote name to fetch from (defaults to Git's configured remote).
    pub remote: Option<String>,
    /// Optional refspecs to fetch.
    pub refspecs: Vec<String>,
}

/// Arguments of `ord git push`.
#[derive(Debug, Args)]
pub struct PushArgs {
    /// Push all local branches in the current stack using `--force-with-lease`.
    #[arg(long, conflicts_with = "refspecs")]
    pub stack: bool,
    /// Force-update remote refs safely using `--force-with-lease`.
    #[arg(long)]
    pub force: bool,
    /// Set upstream tracking for pushed branches.
    #[arg(short = 'u', long)]
    pub set_upstream: bool,
    /// Show the target remote, planned branches, and force mode without pushing.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Include the remote's trunk branch when pushing with `--stack`.
    #[arg(long, requires = "stack")]
    pub include_trunk: bool,
    /// Remote name to push to (defaults to the branch's configured remote or `origin`).
    pub remote: Option<String>,
    /// Optional refspecs to push (defaults to the current branch).
    pub refspecs: Vec<String>,
}

/// Arguments of `ord git mapping`.
#[derive(Debug, Args)]
pub struct MappingArgs {}

/// Runs a Git bridge command.
pub fn git(command: &GitCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        GitCommand::Colocate => colocate(ctx),
        GitCommand::Sync => sync(ctx),
        GitCommand::Fetch(args) => fetch(args, ctx),
        GitCommand::Push(args) => push(args, ctx),
        GitCommand::Mapping(args) => mapping(args, ctx),
    }
}

/// Opens the repository with its writing lock and locates the key store.
fn open_write(ctx: &RunContext) -> Result<(Repo, OpIndex, KeyStore), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    Ok((repo, idx, key_store))
}

/// Prints `<Git_ID> <Revision>` per line, sorted, for every Git commit in the
/// replayed Mapping, including commits of older and undone exports and imports.
/// Reads under the shared lock, like `ord log`, and warns on stderr if `.git`
/// has moved ahead of the last sync without mutating the repository.
fn mapping(_args: &MappingArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    crate::git::import::warn_if_git_stale(&repo, &idx);
    let mapping = crate::git::mapping::load(&repo, &idx)?;
    let mut entries: Vec<(String, String)> = mapping
        .commits()
        .map(|(git, revision)| (hex::encode(git.bytes()), revision.render()))
        .collect();
    entries.sort_unstable();
    if ctx.json() {
        let entries = entries
            .into_iter()
            .map(|(git, revision)| {
                Json::Object(vec![
                    ("git", Json::text(git)),
                    ("revision", Json::text(revision)),
                ])
            })
            .collect();
        super::log::print(&json::success(
            "git mapping",
            Json::Object(vec![("entries", Json::Array(entries))]),
        ))
    } else {
        let mut lines = String::new();
        for (git, revision) in entries {
            lines.push_str(&format!("{git} {revision}\n"));
        }
        super::log::print(&lines)
    }
}

fn colocate(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if crate::git::colocate::read_config(&repo)?.is_some() {
        if ctx.json() {
            return super::save::write_stdout(&json::success(
                "git colocate",
                Json::Object(vec![
                    ("already_colocated", Json::Bool(true)),
                    ("colocated", Json::Bool(true)),
                ]),
            ));
        }
        return super::save::write_stdout("already colocated with Git; nothing to do\n");
    }
    crate::git::colocate::colocate(&repo)?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    super::save::print_snapshot_warnings(&report);
    super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    if ctx.json() {
        return super::save::write_stdout(&json::success(
            "git colocate",
            Json::Object(vec![
                ("already_colocated", Json::Bool(false)),
                ("colocated", Json::Bool(true)),
            ]),
        ));
    }
    super::save::write_stdout(
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n",
    )
}

fn sync(ctx: &RunContext) -> Result<(), CliError> {
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (report, import_summary, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
    if ctx.json() {
        return super::save::write_stdout(&json::success(
            "git sync",
            sync_summary_json(&import_summary, &export_summary),
        ));
    }
    let output = format_sync_summary(&import_summary, &export_summary);
    super::save::write_stdout(&output)
}

fn validate_git_arg(value: &str, label: &'static str) -> Result<(), CliError> {
    if value.is_empty() || value.starts_with('-') {
        return Err(KernelError::InvalidParams(label).into());
    }
    Ok(())
}

fn find_checked_git(repo: &Repo, command: &str) -> Result<Git, CliError> {
    if repo.lock_mode() == LockMode::Read {
        return match crate::git::config::find_and_read_read_only(repo)? {
            crate::git::config::FoundGitConfig::Ready(git, _cfg) => Ok(git),
            crate::git::config::FoundGitConfig::Unavailable(reason) => Err(CliError::Git {
                command: command.to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            }),
        };
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: command.to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let _ = crate::git::config::read(&git, repo)?;
    Ok(git)
}

fn fetch(args: &FetchArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    for refspec in &args.refspecs {
        validate_git_arg(refspec, "refspec must be non-empty and not start with '-'")?;
    }
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    super::prepare_before_snapshot(&repo, &mut idx, &signer, &key_store)?;
    let git = find_checked_git(&repo, "fetch")?;

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("fetch")];
    if args.prune {
        git_args.push(OsStr::new("--prune"));
    }
    if args.all {
        git_args.push(OsStr::new("--all"));
    }
    if let Some(remote) = &args.remote {
        git_args.push(OsStr::new(remote.as_str()));
    }
    for refspec in &args.refspecs {
        git_args.push(OsStr::new(refspec.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if ctx.json() {
        let _ = git.run(&git_args, b"")?;
    } else {
        git.run_interactive(&git_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let imported = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if ctx.json() {
        let parked = imported
            .parked_refs
            .iter()
            .map(|r| Json::text(escape(r)))
            .collect();
        return super::save::write_stdout(&json::success(
            "git fetch",
            Json::Object(vec![
                ("remote", Json::opt_text(args.remote.as_deref())),
                ("all", Json::Bool(args.all)),
                ("prune", Json::Bool(args.prune)),
                (
                    "imported_commits",
                    Json::Number(u64::try_from(imported.commits).unwrap_or(u64::MAX)),
                ),
                ("parked_refs", Json::Array(parked)),
            ]),
        ));
    }
    let output = format_fetch_summary(&imported);
    super::save::write_stdout(&output)
}

struct PushPlan {
    git: Git,
    remote: String,
    push_specs: Vec<String>,
    use_force_with_lease: bool,
}

fn resolve_push_plan(repo: &Repo, idx: &OpIndex, args: &PushArgs) -> Result<PushPlan, CliError> {
    let git = find_checked_git(repo, "push")?;
    let current_branch = current_attached_branch(&git);
    let remote = resolve_push_remote(&git, args.remote.as_deref(), current_branch.as_deref())?;

    let mut push_specs: Vec<String> = Vec::new();
    let use_force_with_lease;
    if args.stack {
        use_force_with_lease = true;
        push_specs = collect_stack_branches(repo, idx, &git, &remote, args.include_trunk)?;
    } else {
        use_force_with_lease = args.force;
        if !args.refspecs.is_empty() {
            push_specs.extend(args.refspecs.iter().cloned());
        } else if let Some(branch) = current_branch {
            push_specs.push(branch);
        } else {
            return Err(CliError::Git {
                command: "push".to_owned(),
                status: None,
                stderr: "HEAD is detached; pass a branch or refspec to push".to_owned(),
            });
        }
    }

    Ok(PushPlan {
        git,
        remote,
        push_specs,
        use_force_with_lease,
    })
}

fn push_dry_run(args: &PushArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    crate::git::import::warn_if_git_stale(&repo, &idx);

    let plan = resolve_push_plan(&repo, &idx, args)?;
    let empty_export = ExportSummary::default();
    if args.stack && plan.push_specs.is_empty() {
        if ctx.json() {
            return super::save::write_stdout(&json::success(
                "git push",
                push_summary_json(
                    &plan.remote,
                    &[],
                    plan.use_force_with_lease,
                    true,
                    true,
                    &empty_export,
                ),
            ));
        }
        return super::save::write_stdout("Git push: stack is already up to date.\n");
    }
    if ctx.json() {
        return super::save::write_stdout(&json::success(
            "git push",
            push_summary_json(
                &plan.remote,
                &plan.push_specs,
                plan.use_force_with_lease,
                true,
                false,
                &empty_export,
            ),
        ));
    }
    let output = format_push_dry_run(&plan.remote, &plan.push_specs, plan.use_force_with_lease);
    super::save::write_stdout(&output)
}

fn push(args: &PushArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(remote) = &args.remote {
        validate_git_arg(
            remote,
            "remote name must be non-empty and not start with '-'",
        )?;
    }
    for refspec in &args.refspecs {
        validate_git_arg(refspec, "refspec must be non-empty and not start with '-'")?;
    }
    if args.dry_run {
        return push_dry_run(args, ctx);
    }
    let (repo, mut idx, key_store) = open_write(ctx)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let (report, _pre_import, mut bridge) =
        super::prepare_sync(&repo, &mut idx, &signer, &key_store)?;
    super::save::print_snapshot_warnings(&report);
    let export_summary =
        super::finish_sync_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;

    let PushPlan {
        git,
        remote,
        push_specs,
        use_force_with_lease,
    } = resolve_push_plan(&repo, &idx, args)?;
    if args.stack && push_specs.is_empty() {
        if ctx.json() {
            return super::save::write_stdout(&json::success(
                "git push",
                push_summary_json(
                    &remote,
                    &[],
                    use_force_with_lease,
                    false,
                    true,
                    &export_summary,
                ),
            ));
        }
        return super::save::write_stdout("Git push: stack is already up to date.\n");
    }

    let mut git_args: Vec<&OsStr> = vec![OsStr::new("push")];
    if use_force_with_lease {
        git_args.push(OsStr::new("--force-with-lease"));
    }
    if args.set_upstream {
        git_args.push(OsStr::new("--set-upstream"));
    }
    git_args.push(OsStr::new(remote.as_str()));
    for spec in &push_specs {
        git_args.push(OsStr::new(spec.as_str()));
    }
    // Release the repository write lock during remote network I/O so concurrent
    // `ord` commands do not block until `LOCK_WAIT`.
    drop(signer);
    drop(idx);
    drop(repo);
    if ctx.json() {
        let _ = git.run(&git_args, b"")?;
    } else {
        git.run_interactive(&git_args)?;
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;
    let mut post_bridge = super::BridgeContext::default();
    let _post_import = crate::git::sync::import_before_snapshot_with_context(
        &repo,
        &mut idx,
        &signer,
        &mut post_bridge,
    )?;
    if ctx.json() {
        return super::save::write_stdout(&json::success(
            "git push",
            push_summary_json(
                &remote,
                &push_specs,
                use_force_with_lease,
                false,
                false,
                &export_summary,
            ),
        ));
    }
    let output = format_push_summary(&remote, &push_specs, use_force_with_lease, &export_summary);
    super::save::write_stdout(&output)
}

fn current_attached_branch(git: &Git) -> Option<String> {
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new("HEAD"),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    full.strip_prefix("refs/heads/").map(str::to_owned)
}

fn resolve_push_remote(
    git: &Git,
    explicit: Option<&str>,
    current_branch: Option<&str>,
) -> Result<String, CliError> {
    if let Some(remote) = explicit {
        return Ok(remote.to_owned());
    }
    if let Some(branch) = current_branch {
        let key = format!("branch.{branch}.remote");
        if let Ok(out) = git.run(
            &[
                OsStr::new("config"),
                OsStr::new("--get"),
                OsStr::new(key.as_str()),
            ],
            b"",
        ) {
            if let Ok(text) = std::str::from_utf8(&out) {
                let remote = text.trim();
                if !remote.is_empty() {
                    return Ok(remote.to_owned());
                }
            }
        }
    }
    let out = git.run(&[OsStr::new("remote")], b"")?;
    let remotes: Vec<&str> = std::str::from_utf8(&out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if remotes.contains(&"origin") {
        return Ok("origin".to_owned());
    }
    if let [only] = remotes.as_slice() {
        return Ok((*only).to_owned());
    }
    Err(CliError::Git {
        command: "push".to_owned(),
        status: None,
        stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
    })
}

fn resolve_remote_trunk(git: &Git, remote: &str) -> Option<String> {
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new(head_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    let prefix = format!("refs/remotes/{remote}/");
    full.strip_prefix(&prefix)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn is_excluded_trunk(branch: &str, remote_trunk: Option<&str>) -> bool {
    match remote_trunk {
        Some(trunk) => branch == trunk,
        None => matches!(branch, "main" | "master"),
    }
}

fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let reachable = crate::revset::ancestors_of(repo, wc.parents)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = (!include_trunk)
        .then(|| resolve_remote_trunk(git, remote))
        .flatten();

    let mut branches = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        if !reachable.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !include_trunk && is_excluded_trunk(branch, remote_trunk.as_deref()) {
            continue;
        }
        let local_ref = format!("refs/heads/{branch}");
        let exported_hex = mapping
            .git_for_revision(rev)
            .map(|git_id| hex::encode(git_id.bytes()));
        let local_head_hex = git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(local_ref.as_str()),
                ],
                b"",
            )
            .ok()
            .and_then(|out| std::str::from_utf8(&out).ok().map(|s| s.trim().to_owned()));
        let needs_export = match (&exported_hex, &local_head_hex) {
            (Some(expected), Some(actual)) => expected != actual,
            _ => true,
        };
        if !needs_export {
            let remote_ref = format!("refs/remotes/{remote}/{branch}");
            // Skip branches that are already equal to or behind their remote-tracking ref.
            let remote_exists = git
                .run(
                    &[
                        OsStr::new("rev-parse"),
                        OsStr::new("--verify"),
                        OsStr::new("--quiet"),
                        OsStr::new(remote_ref.as_str()),
                    ],
                    b"",
                )
                .is_ok();
            if remote_exists
                && git
                    .run(
                        &[
                            OsStr::new("merge-base"),
                            OsStr::new("--is-ancestor"),
                            OsStr::new(local_ref.as_str()),
                            OsStr::new(remote_ref.as_str()),
                        ],
                        b"",
                    )
                    .is_ok()
            {
                continue;
            }
        }
        branches.push(branch.to_owned());
    }
    Ok(branches)
}

fn format_fetch_summary(imported: &ImportSummary) -> String {
    if imported.is_empty() {
        return "Fetched from Git and synced remote-tracking refs.\n".to_owned();
    }
    let mut out = String::new();
    if imported.commits > 0 {
        let _ = writeln!(
            out,
            "Fetched from Git and imported {} {}.",
            imported.commits,
            commit_noun(imported.commits)
        );
    } else {
        let _ = writeln!(out, "Fetched from Git and synced remote-tracking refs.");
    }
    if !imported.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &imported.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    out
}

fn format_push_dry_run(remote: &str, specs: &[String], force_with_lease: bool) -> String {
    let mut out = String::new();
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Would push {} to {}{mode}.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

fn format_push_summary(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    export: &ExportSummary,
) -> String {
    let mut out = String::new();
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Pushed {} to {}{mode} and synced remote-tracking refs.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

fn commit_noun(count: usize) -> &'static str {
    if count == 1 {
        "commit"
    } else {
        "commits"
    }
}

fn format_sync_summary(import: &ImportSummary, export: &ExportSummary) -> String {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());

    if combined_import.is_empty()
        && export.commits == 0
        && export.updates.is_empty()
        && export.head.is_none()
        && export.warnings.is_empty()
    {
        return "Git sync: nothing changed.\n".to_owned();
    }

    let mut out = String::new();
    if combined_import.commits > 0 {
        let _ = writeln!(
            out,
            "Imported {} {} from Git.",
            combined_import.commits,
            commit_noun(combined_import.commits)
        );
    }
    if !combined_import.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &combined_import.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    if !export.updates.is_empty() {
        let _ = writeln!(out, "Updated refs:");
        for update in &export.updates {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            let _ = writeln!(out, "  {action} {}", escape(&update.name));
        }
    }
    if let Some(head) = &export.head {
        match head {
            HeadState::Attached(name) => {
                let _ = writeln!(out, "Updated HEAD: {}", escape(name));
            }
            HeadState::Detached(id) => {
                let _ = writeln!(out, "Updated HEAD: detached at {}", hex::encode(id.bytes()));
            }
            HeadState::Unborn(name) => {
                let _ = writeln!(out, "Updated HEAD: unborn {}", escape(name));
            }
        }
    }
    if !export.warnings.is_empty() {
        let _ = writeln!(out, "Warnings ({}):", export.warnings.len());
        for warning in &export.warnings {
            let _ = writeln!(out, "  {warning}");
        }
    }
    out
}

fn push_summary_json(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    dry_run: bool,
    up_to_date: bool,
    export: &ExportSummary,
) -> Json {
    Json::Object(vec![
        ("remote", Json::text(escape(remote.as_bytes()))),
        (
            "refs",
            Json::Array(
                specs
                    .iter()
                    .map(|s| Json::text(escape(s.as_bytes())))
                    .collect(),
            ),
        ),
        ("force_with_lease", Json::Bool(force_with_lease)),
        ("dry_run", Json::Bool(dry_run)),
        ("up_to_date", Json::Bool(up_to_date)),
        (
            "exported_commits",
            Json::Number(u64::try_from(export.commits).unwrap_or(u64::MAX)),
        ),
    ])
}

fn sync_summary_json(import: &ImportSummary, export: &ExportSummary) -> Json {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());
    let parked_refs = combined_import
        .parked_refs
        .iter()
        .map(|r| Json::text(escape(r)))
        .collect();
    let updated_refs = export
        .updates
        .iter()
        .map(|update| {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            Json::Object(vec![
                ("name", Json::text(escape(&update.name))),
                ("action", Json::text(action)),
            ])
        })
        .collect();
    let head = match &export.head {
        Some(HeadState::Attached(name)) => Json::Object(vec![
            ("state", Json::text("attached")),
            ("target", Json::text(escape(name))),
        ]),
        Some(HeadState::Detached(id)) => Json::Object(vec![
            ("state", Json::text("detached")),
            ("target", Json::text(hex::encode(id.bytes()))),
        ]),
        Some(HeadState::Unborn(name)) => Json::Object(vec![
            ("state", Json::text("unborn")),
            ("target", Json::text(escape(name))),
        ]),
        None => Json::Null,
    };
    let warnings = export
        .warnings
        .iter()
        .map(|w| Json::text(w.as_str()))
        .collect();
    Json::Object(vec![
        (
            "imported_commits",
            Json::Number(u64::try_from(combined_import.commits).unwrap_or(u64::MAX)),
        ),
        ("parked_refs", Json::Array(parked_refs)),
        (
            "exported_commits",
            Json::Number(u64::try_from(export.commits).unwrap_or(u64::MAX)),
        ),
        ("updated_refs", Json::Array(updated_refs)),
        ("head", head),
        ("warnings", Json::Array(warnings)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::sync::ExportRefChange;

    #[test]
    fn format_sync_summary_reports_nothing_changed_when_empty() {
        let out = format_sync_summary(&ImportSummary::default(), &ExportSummary::default());
        assert_eq!(out, "Git sync: nothing changed.\n");
    }

    #[test]
    fn format_sync_summary_reports_imports_exports_refs_head_and_warnings() {
        let import = ImportSummary {
            commits: 2,
            parked_refs: vec![b"refs/ord/parked/main/1".to_vec()],
        };
        let export = ExportSummary {
            commits: 1,
            updates: vec![
                ExportRefChange {
                    name: b"refs/heads/main".to_vec(),
                    kind: RefChangeKind::Updated,
                },
                ExportRefChange {
                    name: b"refs/heads/old".to_vec(),
                    kind: RefChangeKind::Deleted,
                },
            ],
            head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
            warnings: vec!["could not export parent".to_owned()],
            reimported: ImportSummary {
                commits: 1,
                parked_refs: Vec::new(),
            },
        };
        let out = format_sync_summary(&import, &export);
        assert_eq!(
            out,
            concat!(
                "Imported 3 commits from Git.\n",
                "Parked refs:\n",
                "  refs/ord/parked/main/1\n",
                "Exported 1 commit to Git.\n",
                "Updated refs:\n",
                "  updated refs/heads/main\n",
                "  deleted refs/heads/old\n",
                "Updated HEAD: refs/heads/main\n",
                "Warnings (1):\n",
                "  could not export parent\n",
            )
        );
    }

    #[test]
    fn is_excluded_trunk_uses_remote_head_or_falls_back_to_main_and_master() {
        assert!(is_excluded_trunk("main", None));
        assert!(is_excluded_trunk("master", None));
        assert!(!is_excluded_trunk("develop", None));
        assert!(!is_excluded_trunk("feat-1", None));

        assert!(is_excluded_trunk("develop", Some("develop")));
        assert!(!is_excluded_trunk("main", Some("develop")));
        assert!(!is_excluded_trunk("master", Some("develop")));
    }

    #[test]
    fn format_push_dry_run_includes_remote_branches_and_force_mode() {
        let specs = vec!["feat-1".to_owned(), "feat-2".to_owned()];
        let out = format_push_dry_run("origin", &specs, true);
        assert_eq!(
            out,
            "Would push feat-1, feat-2 to origin (--force-with-lease).\n"
        );
        assert!(!out.contains("Exported "));

        let plain = format_push_dry_run("upstream", &["feat-1".to_owned()], false);
        assert_eq!(plain, "Would push feat-1 to upstream.\n");
        assert!(!plain.contains("Exported "));
    }
}
