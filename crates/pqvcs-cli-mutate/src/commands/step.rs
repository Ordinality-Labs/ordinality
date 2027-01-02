//! `ord next [OFFSET]` and `ord prev [OFFSET]`: step forward or backward
//! through a linear commit stack from the working-copy parent (`@-`), with
//! optional `--conflict` traversal, dirty working copy guards, unique-branch
//! re-attachment, `--dry-run`, and `--json`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::edit::{
    is_in_place_revision, refuse_branch_checked_out_elsewhere, refuse_immutable_edit,
};
use super::integrate::{children_above_min_generation_in_repo_cached, load_change};
use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::switch::{plan_target_switch, run_switch_with_planner, SwitchOptions, SwitchPlan};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::head::LocalHead;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;

/// Maximum number of candidate revisions printed when a fork or merge is ambiguous.
const MAX_AMBIGUOUS_CANDIDATES: usize = 5;

/// Arguments of `ord next` and `ord prev`.
#[derive(Debug)]
pub struct StepArgs {
    /// Number of linear steps to move (defaults to 1; must be >= 1).
    pub offset: Option<i64>,
    /// Jump to the nearest conflicted revision along a linear path.
    pub conflict: bool,
    /// Edit the target revision directly in place without creating a child working-copy change.
    pub edit: bool,
    /// Carry unsaved working-copy edits onto the target revision.
    pub carry: bool,
    /// Discard unsaved working-copy edits into an unreferenced snapshot revision and switch cleanly.
    pub discard: bool,
    /// Preview planned working-copy changes without mutating `.ord/`, `.git/`, or the working copy.
    pub dry_run: bool,
    /// Allow stepping during an active Git merge/rebase or onto a branch checked out in another workspace.
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepDirection {
    Next,
    Prev,
}

impl StepDirection {
    const fn cmd_name(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Prev => "prev",
        }
    }

    const fn dry_run_label(self) -> &'static str {
        match self {
            Self::Next => "ord next",
            Self::Prev => "ord prev",
        }
    }
}

/// Steps the working-copy parent forward along a linear stack of child revisions.
pub fn next(args: &StepArgs, ctx: &RunContext) -> Result<(), CliError> {
    step(StepDirection::Next, args, ctx)
}

/// Steps the working-copy parent backward along a linear stack of parent revisions.
pub fn prev(args: &StepArgs, ctx: &RunContext) -> Result<(), CliError> {
    step(StepDirection::Prev, args, ctx)
}

fn step(direction: StepDirection, args: &StepArgs, ctx: &RunContext) -> Result<(), CliError> {
    let steps = validate_offset(args)?;
    let carry_suggestion = format_step_carry_suggestion(direction, args);
    let opts = SwitchOptions {
        carry: args.carry,
        discard: args.discard,
        dry_run: args.dry_run,
        force: args.force,
        edit_in_place: args.edit,
    };
    run_switch_with_planner(
        direction.cmd_name(),
        direction.dry_run_label(),
        &carry_suggestion,
        opts,
        ctx,
        |repo, store, idx, view, persist_stats| {
            plan_step(
                repo,
                store,
                idx,
                view,
                direction,
                steps,
                args.conflict,
                opts,
                &carry_suggestion,
                persist_stats,
            )
        },
    )
}

fn validate_offset(args: &StepArgs) -> Result<usize, CliError> {
    if args.conflict {
        return Ok(1);
    }
    let raw = args.offset.unwrap_or(1);
    if raw <= 0 {
        return Err(CliError::Switch(format!(
            "step offset must be a positive integer (>= 1), got {raw}"
        )));
    }
    usize::try_from(raw).map_err(|_| CliError::Switch(format!("step offset is too large: {raw}")))
}

fn format_step_carry_suggestion(direction: StepDirection, args: &StepArgs) -> String {
    let mut cmd = format!("ord {}", direction.cmd_name());
    if args.conflict {
        cmd.push_str(" --conflict");
    } else if let Some(offset) = args.offset {
        let _ = write!(cmd, " {offset}");
    }
    if args.edit {
        cmd.push_str(" --edit");
    }
    cmd.push_str(" --carry");
    cmd
}

#[allow(clippy::too_many_arguments)]
fn plan_step(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    direction: StepDirection,
    steps: usize,
    conflict_only: bool,
    opts: SwitchOptions,
    carry_suggestion: &str,
    persist_stats: bool,
) -> Result<SwitchPlan, CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let current = load_change(store, active_wc)?;
    let start_rev = if is_in_place_revision(repo, store, view, active_wc)? {
        active_wc.clone()
    } else {
        match current.parents.as_slice() {
            [] => {
                return Err(CliError::Switch(
                    "working copy has no parent revision to step from".to_owned(),
                ));
            }
            [only] => only.clone(),
            many => {
                return Err(ambiguous_candidates_error(
                    store,
                    "working copy has multiple parents",
                    many,
                )?);
            }
        }
    };

    let (target_rev, target_change) = match direction {
        StepDirection::Prev => walk_prev(repo, store, start_rev, steps, conflict_only)?,
        StepDirection::Next => walk_next(repo, store, view, start_rev, steps, conflict_only)?,
    };

    if opts.edit_in_place && !opts.force {
        refuse_immutable_edit(repo, store, idx, view, &target_rev)?;
    }

    let next_head = if opts.edit_in_place {
        LocalHead::Detached
    } else {
        let matching_branches: Vec<&[u8]> = view
            .branches()
            .iter()
            .filter(|(_, tip)| tip == &target_rev)
            .map(|(name, _)| name.as_slice())
            .collect();
        match matching_branches.as_slice() {
            [only] => {
                if !opts.force {
                    refuse_branch_checked_out_elsewhere(repo, store, view, only)?;
                }
                LocalHead::Attached(only.to_vec())
            }
            _ => LocalHead::Detached,
        }
    };

    plan_target_switch(
        repo,
        store,
        view,
        opts,
        carry_suggestion,
        persist_stats,
        target_rev,
        target_change,
        next_head,
    )
}

fn walk_prev(
    repo: &Repo,
    store: &dyn ObjectStore,
    start_rev: ObjectId,
    steps: usize,
    conflict_only: bool,
) -> Result<(ObjectId, Change), CliError> {
    let mut cur_rev = start_rev;
    let mut cur_change = load_change(store, &cur_rev)?;
    if conflict_only {
        let mut tree_cache = TreeCache::with_local_stats(store, repo);
        let mut visited = HashSet::new();
        visited.insert(cur_rev.clone());
        loop {
            match cur_change.parents.as_slice() {
                [] => {
                    return Err(CliError::Switch(
                        "no conflicted ancestor revision found".to_owned(),
                    ));
                }
                [parent] => {
                    if !visited.insert(parent.clone()) {
                        return Err(CliError::Switch(
                            "no conflicted ancestor revision found".to_owned(),
                        ));
                    }
                    let parent_change = load_change(store, parent)?;
                    if tree_cache.has_conflict(&parent_change.tree)? {
                        return Ok((parent.clone(), parent_change));
                    }
                    cur_rev = parent.clone();
                    cur_change = parent_change;
                }
                many => {
                    return Err(ambiguous_candidates_error(
                        store,
                        &format!(
                            "cannot step back past merge commit {} ({}): multiple parents",
                            short_change_id(&cur_change),
                            short_rev_id(&cur_rev),
                        ),
                        many,
                    )?);
                }
            }
        }
    }

    for _ in 0..steps {
        match cur_change.parents.as_slice() {
            [] => {
                return Err(CliError::Switch(format!(
                    "cannot step back: revision {} ({}) has no parent (root commit)",
                    short_change_id(&cur_change),
                    short_rev_id(&cur_rev),
                )));
            }
            [parent] => {
                let parent_change = load_change(store, parent)?;
                cur_rev = parent.clone();
                cur_change = parent_change;
            }
            many => {
                return Err(ambiguous_candidates_error(
                    store,
                    &format!(
                        "cannot step back past merge commit {} ({}): multiple parents",
                        short_change_id(&cur_change),
                        short_rev_id(&cur_rev),
                    ),
                    many,
                )?);
            }
        }
    }
    Ok((cur_rev, cur_change))
}

fn walk_next(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    start_rev: ObjectId,
    steps: usize,
    conflict_only: bool,
) -> Result<(ObjectId, Change), CliError> {
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let children_map = children_above_min_generation_in_repo_cached(
        repo,
        store,
        view,
        [&start_rev],
        &mut change_cache,
    )?;
    let wc_ids: HashSet<&ObjectId> = view.all_working_copies().map(|(_, id)| id).collect();

    let mut cur_rev = start_rev;
    let mut cur_change = load_cached_or_store(store, &change_cache, &cur_rev)?;
    if conflict_only {
        let mut tree_cache = TreeCache::with_local_stats(store, repo);
        let mut visited = HashSet::new();
        visited.insert(cur_rev.clone());
        loop {
            let kids = direct_non_wc_children(&children_map, &wc_ids, &cur_rev);
            match kids.as_slice() {
                [] => {
                    return Err(CliError::Switch(
                        "no conflicted descendant revision found".to_owned(),
                    ));
                }
                [child] => {
                    if !visited.insert(child.clone()) {
                        return Err(CliError::Switch(
                            "no conflicted descendant revision found".to_owned(),
                        ));
                    }
                    let child_change = load_cached_or_store(store, &change_cache, child)?;
                    if tree_cache.has_conflict(&child_change.tree)? {
                        return Ok((child.clone(), child_change));
                    }
                    cur_rev = child.clone();
                    cur_change = child_change;
                }
                many => {
                    return Err(ambiguous_candidates_error(
                        store,
                        &format!(
                            "cannot step forward past fork at {} ({}): multiple children",
                            short_change_id(&cur_change),
                            short_rev_id(&cur_rev),
                        ),
                        many,
                    )?);
                }
            }
        }
    }

    for _ in 0..steps {
        let kids = direct_non_wc_children(&children_map, &wc_ids, &cur_rev);
        match kids.as_slice() {
            [] => {
                return Err(CliError::Switch(format!(
                    "cannot step forward: revision {} ({}) has no child revision",
                    short_change_id(&cur_change),
                    short_rev_id(&cur_rev),
                )));
            }
            [child] => {
                let child_change = load_cached_or_store(store, &change_cache, child)?;
                cur_rev = child.clone();
                cur_change = child_change;
            }
            many => {
                return Err(ambiguous_candidates_error(
                    store,
                    &format!(
                        "cannot step forward past fork at {} ({}): multiple children",
                        short_change_id(&cur_change),
                        short_rev_id(&cur_rev),
                    ),
                    many,
                )?);
            }
        }
    }
    Ok((cur_rev, cur_change))
}

fn direct_non_wc_children(
    children_map: &HashMap<ObjectId, Vec<ObjectId>>,
    wc_ids: &HashSet<&ObjectId>,
    rev: &ObjectId,
) -> Vec<ObjectId> {
    children_map
        .get(rev)
        .map(|list| {
            list.iter()
                .filter(|child| !wc_ids.contains(child))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn load_cached_or_store(
    store: &dyn ObjectStore,
    cache: &HashMap<ObjectId, Change>,
    rev: &ObjectId,
) -> Result<Change, CliError> {
    if let Some(change) = cache.get(rev) {
        return Ok(change.clone());
    }
    load_change(store, rev)
}

fn short_change_id(change: &Change) -> String {
    let rendered = change.id.render();
    prefix(&rendered, CHANGE_PREFIX).to_owned()
}

fn short_rev_id(rev: &ObjectId) -> String {
    hex_prefix(rev.digest(), HEX_PREFIX)
}

fn first_description_line(description: &[u8]) -> Option<String> {
    let first = description.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let trimmed = escape(first);
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn ambiguous_candidates_error(
    store: &dyn ObjectStore,
    header: &str,
    candidates: &[ObjectId],
) -> Result<CliError, CliError> {
    let mut msg = format!("{header}; candidates:\n");
    for rev in candidates.iter().take(MAX_AMBIGUOUS_CANDIDATES) {
        let change = load_change(store, rev)?;
        let change_short = short_change_id(&change);
        let rev_short = short_rev_id(rev);
        if let Some(summary) = first_description_line(&change.description) {
            let _ = writeln!(msg, "  {change_short} {rev_short}  {summary}");
        } else {
            let _ = writeln!(msg, "  {change_short} {rev_short}");
        }
    }
    if candidates.len() > MAX_AMBIGUOUS_CANDIDATES {
        let extra = candidates.len().saturating_sub(MAX_AMBIGUOUS_CANDIDATES);
        let _ = writeln!(msg, "  ... and {extra} more");
    }
    msg.push_str("run 'ord switch --detach <rev>' to choose a specific revision");
    Ok(CliError::Switch(msg))
}

impl clap::Args for StepArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::i64_arg("offset")
                .value_name("OFFSET")
                .conflicts_with("conflict")
                .allow_negative_numbers(true)
                .help("Number of linear steps to move (defaults to 1; must be >= 1)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("conflict")
                .long("conflict")
                .conflicts_with("offset")
                .help("Jump to the nearest conflicted revision along a linear path"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("edit").long("edit").help("Edit the target revision directly in place without creating a child working-copy change"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("carry")
                .long("carry")
                .conflicts_with("discard")
                .help("Carry unsaved working-copy edits onto the target revision"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("discard").long("discard").conflicts_with("carry").help("Discard unsaved working-copy edits into an unreferenced snapshot revision and switch cleanly"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview planned working-copy changes without mutating `.ord/`, `.git/`, or the working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow stepping during an active Git merge/rebase or onto a branch checked out in another workspace"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for StepArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            offset: pqvcs_cli_runtime::cli_args::take_opt(matches, "offset")?,
            conflict: pqvcs_cli_runtime::cli_args::take_flag(matches, "conflict"),
            edit: pqvcs_cli_runtime::cli_args::take_flag(matches, "edit"),
            carry: pqvcs_cli_runtime::cli_args::take_flag(matches, "carry"),
            discard: pqvcs_cli_runtime::cli_args::take_flag(matches, "discard"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
