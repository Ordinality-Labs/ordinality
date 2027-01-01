//! `ord describe [-r REV] [-m MSG] [--force] [-n|--dry-run]` — update a
//! revision's description while preserving its `ChangeId` and replaying any
//! descendants onto the updated revision.

use std::collections::HashMap;
use std::io::{self, BufRead};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::editor;
use super::integrate::{
    dedup_preserving_order, descendants_of_target_in_repo_cached, load_change, load_change_cached,
    load_current_view, replay_revision_with_cache, resolve_single, rev_prefix, topo_sort_cached,
};
use super::message::{self, MessageArgs};
use super::reshape::{
    change_prefix, run_reshape_allowing_rebase, run_reshape_dry_run, ReshapePlan, ReshapeSummary,
};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Arguments of `ord describe`.
#[derive(Debug)]
pub struct DescribeArgs {
    /// Revision to describe (default `@`).
    pub revision: Option<String>,
    /// Message input (`-m`/`--message`, `-F`/`--file`) and trailers (`--trailer`, `-s`/`--signoff`).
    pub message: MessageArgs,
    /// Allow describe during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what describe would change without modifying the repository or working copy.
    pub dry_run: bool,
}

/// Updates the description of a revision (default `@`) and replays any
/// descendants onto the updated revision.
pub fn describe(args: &DescribeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    if args.dry_run {
        return describe_dry_run(args, ctx, &mut input);
    }
    let key_store = crate::keys::device_key_store()?;
    describe_with_terminal_and_input(
        args,
        ctx,
        &key_store,
        ctx.stdin_is_interactive(),
        &mut input,
    )
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn describe_with_terminal_for_test(
    args: &DescribeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    let mut empty: &[u8] = &[];
    describe_with_terminal_and_input(args, ctx, key_store, is_terminal, &mut empty)
}

fn describe_with_terminal_and_input(
    args: &DescribeArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    args.message.validate(false, "")?;
    if args.dry_run {
        return describe_dry_run(args, ctx, input);
    }
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    let message = match explicit_message {
        Some(msg) => msg,
        None if ctx.is_interactive(is_terminal) => {
            let (editor_spec, template) = {
                let repo = ctx.open_repo(LockMode::Read)?;
                super::bisect::refuse_bisect_in_progress(&repo)?;
                refuse_git_in_progress(&repo, args.force)?;
                let _ = message::resolve_trailers(&args.message, &repo)?;
                let idx = super::open_index_read_only(&repo)?;
                let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
                let simulated_view = if idx.current_view().is_some() {
                    let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                    scan.changed.map(|(view, _)| view)
                } else {
                    None
                };
                let view = match simulated_view {
                    Some(view) => view,
                    None => load_current_view(&overlay, &idx)?,
                };
                let rev_expr = args.revision.as_deref().unwrap_or("@");
                let target_id = resolve_single(&repo, &overlay, &idx, &view, rev_expr)?;
                let target_change = load_change(&overlay, &target_id)?;
                let template = describe_editor_template(&target_id, &target_change);
                (
                    editor::resolve_interactive_editor_for_repo(
                        &repo,
                        ctx,
                        is_terminal,
                        "ord describe",
                        "pass '-m <MESSAGE>' or '-F <PATH>' to provide a description without launching an editor",
                    )?,
                    template,
                )
            };
            // `repo` and its read lock are dropped before spawning the editor.
            editor::prompt_message_with(&editor_spec, &template)?
        }
        None => {
            return Err(CliError::Integrate(
                "describe requires -m <MESSAGE> or -F <PATH> when not running on an interactive terminal"
                    .to_owned(),
            ));
        }
    };

    run_reshape_allowing_rebase(ctx, key_store, args.force, |repo, store, idx, view| {
        compute_describe(repo, store, idx, view, args, &message, false)
    })
}

fn describe_dry_run(
    args: &DescribeArgs,
    ctx: &RunContext,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    args.message.validate(false, "")?;
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;
    let preview_msg = explicit_message.as_deref().unwrap_or("");
    run_reshape_dry_run(ctx, args.force, "ord describe", |repo, store, idx, view| {
        compute_describe(repo, store, idx, view, args, preview_msg, true)
    })
}

fn describe_editor_template(target_id: &ObjectId, target_change: &Change) -> String {
    let existing = String::from_utf8_lossy(&target_change.description);
    let mut out = String::new();
    if !existing.is_empty() {
        out.push_str(&existing);
        if !existing.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "\n# Please enter the new description for revision {} ({}).\n\
         # Lines starting with '#' will be ignored, and an empty message aborts.\n",
        change_prefix(&target_change.id),
        rev_prefix(target_id),
    ));
    out
}

fn compute_describe(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &DescribeArgs,
    message: &str,
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let old_wc_change = load_change_cached(store, active_wc, &mut changes)?.clone();
    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let target_id = resolve_single(repo, store, idx, view, rev_expr)?;
    let target_change = load_change_cached(store, &target_id, &mut changes)?.clone();

    let descendants =
        descendants_of_target_in_repo_cached(repo, store, view, &target_id, &mut changes)?;
    let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;

    let trailers = message::resolve_trailers(&args.message, repo)?;
    let composed = message::compose_message(message, &trailers);

    let now = SystemClock.now();
    let new_target = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_id.clone()],
        tree: target_change.tree.clone(),
        description: composed.as_bytes().to_vec(),
        time: now,
    };
    let new_target_id = store.put(&new_target.encode()?)?;

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    rewritten.insert(target_id, new_target_id.clone());
    created.push(new_target_id.clone());

    let mut cache = TreeCache::new(store);
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
    for desc_id in &desc_order {
        let desc_change = load_change_cached(store, desc_id, &mut changes)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts, _) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            desc_id,
            desc_change,
            new_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(desc_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    let summary = ReshapeSummary::Describe {
        dry_run,
        change_prefix: change_prefix(&target_change.id),
        rev_prefix: rev_prefix(&new_target_id),
        message: composed,
        replayed_descendants: desc_order.len(),
    };

    Ok(ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary,
        conflicted_revs,
        preview_diff: None,
    })
}

impl clap::Args for DescribeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to describe (default `@`)"),
        );
        cmd = <MessageArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow describe during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what describe would change without modifying the repository or working copy"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for DescribeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            message: <MessageArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
