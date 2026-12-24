//! Shared selective-undo planning, 3-way merge, preview, confirmation, and
//! checkout target building used by both `ord undo --op --selective` and
//! `ord undo --run`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use pqvcs_kernel::chunk::{read_file, read_file_prefix, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{load_change_from_store, load_view};
use crate::ops::IndexedOp;
use crate::repo::Repo;
use crate::wc::checkout;
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache};

/// A Tree's entries by `/`-separated path, with ordinary directories expanded.
pub type FlatTree = BTreeMap<Vec<u8>, Entry>;

/// What the undo will do to one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Put the before-run entry back over the after-run entry.
    Revert,
    /// Remove a path the run added.
    Remove,
    /// Restore a path the run removed.
    Restore,
    /// Cleanly 3-way merge non-overlapping text edits from before and current.
    Merge,
    /// Keep both sides in a Conflict object because later work touched the path.
    Conflict,
    /// Refuse the undo because the current entry is already a Conflict.
    Refuse,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Revert => "revert",
            Self::Remove => "remove",
            Self::Restore => "restore",
            Self::Merge => "merge",
            Self::Conflict => "conflict",
            Self::Refuse => "refusing",
        }
    }
}

/// One preview line and the entries needed to apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Repository-relative path affected by this plan item.
    pub path: Vec<u8>,
    /// Action to take on `path`.
    pub action: Action,
    /// Tree entry before the target operation/run.
    pub before: Option<Entry>,
    /// Tree entry after the target operation/run.
    pub after: Option<Entry>,
    /// Current working-copy tree entry.
    pub current: Option<Entry>,
    /// Merged file bytes computed during `prepare` for `Action::Merge`.
    /// Stored in the object store only in `build_target` after confirmation.
    pub merged: Option<Vec<u8>>,
}

/// Everything computed before confirmation. Nothing in it owns a repository
/// lock or borrows the operation index.
#[derive(Debug)]
pub struct Prepared {
    /// The starting operation of the undo target.
    pub start: IndexedOp,
    /// Short hex identifier of the target run or operation.
    pub run_hex: String,
    /// Per-path undo plans computed before confirmation.
    pub plans: Vec<Plan>,
    /// Current repository view at preparation time.
    pub current_view: View,
    /// Current working-copy change at preparation time.
    pub current_change: Change,
}

/// The stored target Revision, ready for the checkout marker and Operation.
#[derive(Debug)]
pub struct Target {
    /// Root tree object ID of the target state.
    pub tree: ObjectId,
    /// Target revision object ID.
    pub revision: ObjectId,
    /// Target repository view referencing `revision`.
    pub view: View,
    /// Whether any conflict in the target tree is non-text.
    pub has_non_text_conflict: bool,
}

/// Computes per-path undo plans across `changed` paths between `before_tree`,
/// `after_tree`, and `current_tree`.
pub fn plan_changed_paths<'a>(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    changed: impl IntoIterator<Item = &'a Vec<u8>>,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
) -> Result<Vec<Plan>, CliError> {
    let mut plans = Vec::new();
    for path in changed {
        let before_entry = tree_cache.flat_entry_at(before_tree, path)?;
        let after_entry = tree_cache.flat_entry_at(after_tree, path)?;
        if before_entry == after_entry {
            continue;
        }
        let mut current_entry = tree_cache.flat_entry_at(current_tree, path)?;
        // Flattening omits a non-empty directory, so a path absent before the
        // target and a directory there now both read as no entry. Only a genuine
        // match is already reverted; a later directory is a shape change that
        // the collision planner must see.
        if current_entry.is_none()
            && before_entry.is_none()
            && tree_cache.has_descendant(current_tree, path)?
            && !tree_cache.has_descendant(before_tree, path)?
        {
            current_entry = tree_cache.entry_at(current_tree, path)?;
        }
        if current_entry == before_entry {
            continue;
        }
        let (action, merged) = if current_entry
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            (Action::Refuse, None)
        } else if current_entry == after_entry {
            let act = match (&before_entry, &after_entry) {
                (None, Some(_)) => Action::Remove,
                (Some(_), None) => Action::Restore,
                _ => Action::Revert,
            };
            (act, None)
        } else if let Some(merged_bytes) = try_merge_text_entries(
            store,
            current_entry.as_ref(),
            after_entry.as_ref(),
            before_entry.as_ref(),
        )? {
            (Action::Merge, Some(merged_bytes))
        } else {
            (Action::Conflict, None)
        };
        plans.push(Plan {
            path: path.clone(),
            action,
            before: before_entry,
            after: after_entry,
            current: current_entry,
            merged,
        });
    }

    // Collapsing can replace a refused child with one conflict at a parent
    // whose current entry is a directory, so keep the refusals separately.
    let refused: Vec<Plan> = plans
        .iter()
        .filter(|plan| plan.action == Action::Refuse)
        .cloned()
        .collect();
    let mut plans = collapse_collisions(tree_cache, plans, before_tree, after_tree, current_tree)?;
    for plan in &mut plans {
        if plan
            .current
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            plan.action = Action::Refuse;
        }
    }
    for plan in refused {
        if !plans.iter().any(|kept| kept.path == plan.path) {
            plans.push(plan);
        }
    }
    plans.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(plans)
}

/// The root Tree Object_ID of a View.
pub fn view_root_tree(store: &dyn ObjectStore, view_id: &ObjectId) -> Result<ObjectId, CliError> {
    let view = load_view(store, view_id)?;
    let change = load_change_from_store(store, &view.working_copy)?;
    Ok(change.tree)
}

/// True when `path` is strictly below `ancestor` in a `/`-separated Tree.
fn is_descendant(path: &[u8], ancestor: &[u8]) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.get(ancestor.len()) == Some(&b'/')
}

/// Returns `path` with a trailing `/` for descendant prefix matching.
pub fn descendant_prefix(path: &[u8]) -> Vec<u8> {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    prefix
}

fn remove_at_and_below(flat: &mut FlatTree, path: &[u8]) {
    flat.remove(path);
    let prefix = descendant_prefix(path);
    let below: Vec<Vec<u8>> = flat
        .range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(other, _)| other.starts_with(&prefix))
        .map(|(other, _)| other.clone())
        .collect();
    for other in below {
        flat.remove(&other);
    }
}

/// Applies `entry` at `path` in `flat`, removing any conflicting descendants.
pub fn apply_shape(flat: &mut FlatTree, path: &[u8], entry: Option<Entry>) {
    remove_at_and_below(flat, path);
    if let Some(entry) = entry {
        flat.insert(path.to_vec(), entry);
    }
}

/// Target entry shape produced by applying `plan`.
pub fn shape_entry(plan: &Plan) -> Option<Entry> {
    match plan.action {
        Action::Revert | Action::Remove | Action::Restore => plan.before.clone(),
        Action::Merge => plan.current.clone(),
        Action::Conflict => plan
            .after
            .as_ref()
            .or(plan.current.as_ref())
            .or(plan.before.as_ref())
            .map(|entry| Entry {
                kind: EntryKind::Conflict,
                target: entry.target.clone(),
            }),
        Action::Refuse => plan.current.clone(),
    }
}

/// Attempts a pure-Rust line-level 3-way merge when `current`, `after` (base),
/// and `before` (other) are all present text files (`File` or `Executable`)
/// with identical `EntryKind`. Reads from `store` only; writes nothing.
fn try_merge_text_entries(
    store: &dyn ObjectStore,
    current: Option<&Entry>,
    after: Option<&Entry>,
    before: Option<&Entry>,
) -> Result<Option<Vec<u8>>, CliError> {
    let (Some(cur), Some(aft), Some(bef)) = (current, after, before) else {
        return Ok(None);
    };
    if cur.kind != aft.kind
        || cur.kind != bef.kind
        || !matches!(cur.kind, EntryKind::File | EntryKind::Executable)
    {
        return Ok(None);
    }
    for id in [&cur.target, &aft.target, &bef.target] {
        let prefix = read_file_prefix(store, id, merge::MERGE_BINARY_SNIFF_LEN)?;
        if !merge::is_utf8_text_prefix(&prefix, prefix.len() == merge::MERGE_BINARY_SNIFF_LEN) {
            return Ok(None);
        }
    }
    let cur_bytes = read_file(store, &cur.target)?;
    let aft_bytes = read_file(store, &aft.target)?;
    let bef_bytes = read_file(store, &bef.target)?;
    if !(merge::is_utf8_text(&cur_bytes)
        && merge::is_utf8_text(&aft_bytes)
        && merge::is_utf8_text(&bef_bytes))
    {
        return Ok(None);
    }
    match merge::merge_text(&cur_bytes, &aft_bytes, &bef_bytes) {
        MergeOutcome::Clean(merged) => Ok(Some(merged)),
        MergeOutcome::Conflict { .. } => Ok(None),
    }
}

/// Replaces colliding file/directory shapes by one conflict at their shallowest
/// common path. Without this, a planned entry at `x` and the current entries
/// below `x` (or the reverse) cannot coexist in one canonical Tree, and the
/// whole undo would fail after confirmation.
fn collapse_collisions(
    tree_cache: &mut TreeCache<'_>,
    mut plans: Vec<Plan>,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
) -> Result<Vec<Plan>, CliError> {
    loop {
        let Some(path) = next_collision(tree_cache, &plans, current_tree)? else {
            return Ok(plans);
        };
        plans.retain(|plan| plan.path != path && !is_descendant(&plan.path, &path));
        plans.push(Plan {
            before: tree_cache.entry_at(before_tree, &path)?,
            after: tree_cache.entry_at(after_tree, &path)?,
            current: tree_cache.entry_at(current_tree, &path)?,
            path,
            action: Action::Conflict,
            merged: None,
        });
        plans.sort_by(|left, right| left.path.cmp(&right.path));
    }
}

/// Finds the lexicographically smallest path that would have both an entry and
/// a descendant after applying `plans` onto `current_tree`, without flattening
/// `current_tree`.
/// Finds the next file/directory path collision in `plans`.
pub fn next_collision(
    tree_cache: &mut TreeCache<'_>,
    plans: &[Plan],
    current_tree: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut present_plans: Vec<&[u8]> = Vec::new();
    let mut removed_plans: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut owns_subtree_paths: Vec<&[u8]> = Vec::new();

    for plan in plans {
        // Detection must see the collision a plain restore or a per-path
        // conflict would cause. A conflict whose current side is already
        // the directory replaces that whole subtree in the final Tree, so
        // applying one removes everything below it here.
        let owns_subtree = plan.action == Action::Conflict
            && plan
                .current
                .as_ref()
                .is_some_and(|entry| entry.kind == EntryKind::Directory);
        if owns_subtree {
            owns_subtree_paths.push(&plan.path);
        }
        if shape_entry(plan).is_some() {
            present_plans.push(&plan.path);
        } else {
            removed_plans.insert(plan.path.clone());
        }
    }

    let covered_by_owns_subtree = |path: &[u8]| {
        owns_subtree_paths
            .iter()
            .any(|&owner| path == owner || is_descendant(path, owner))
    };

    let mut best: Option<Vec<u8>> = None;
    let consider = |best: &mut Option<Vec<u8>>, candidate: &[u8]| {
        if best.as_deref().is_none_or(|cur| candidate < cur) {
            *best = Some(candidate.to_vec());
        }
    };

    // Case 1(a): a planned entry is an ancestor of another planned entry.
    for (i, &anc) in present_plans.iter().enumerate() {
        if present_plans
            .get(i.saturating_add(1)..)
            .unwrap_or_default()
            .iter()
            .any(|&desc| is_descendant(desc, anc))
        {
            consider(&mut best, anc);
        }
    }

    // Case 1(b): a planned entry (not covered by an owns_subtree conflict) has
    // an unremoved descendant in current_tree.
    for &plan_path in &present_plans {
        if best.as_deref().is_some_and(|cur| cur <= plan_path) {
            continue;
        }
        if covered_by_owns_subtree(plan_path) {
            continue;
        }
        if tree_cache.has_descendant_not_in(current_tree, plan_path, &removed_plans)? {
            consider(&mut best, plan_path);
        }
    }

    // Case 2: a strict ancestor of a planned entry exists as a leaf in
    // current_tree and was not removed by any plan or owns_subtree conflict.
    for &plan_path in &present_plans {
        for (idx, &byte) in plan_path.iter().enumerate() {
            if byte != b'/' {
                continue;
            }
            let ancestor = plan_path.get(..idx).unwrap_or_default();
            if best.as_deref().is_some_and(|cur| cur <= ancestor) {
                break;
            }
            if removed_plans.contains(ancestor) || covered_by_owns_subtree(ancestor) {
                continue;
            }
            if tree_cache.flat_entry_at(current_tree, ancestor)?.is_some() {
                consider(&mut best, ancestor);
                break;
            }
        }
    }

    Ok(best)
}

fn load_flat(store: &dyn ObjectStore, tree: &ObjectId) -> Result<FlatTree, CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

/// The preview: one line per path and totals, with every path escaped
/// (Requirement 18.3).
pub fn render_preview(plans: &[Plan]) -> String {
    let mut out = String::new();
    for plan in plans {
        if plan.action == Action::Refuse {
            out.push_str("refusing ");
            out.push_str(&escape(&plan.path));
            out.push_str(
                ": current entry is already a conflict; resolve it, then run 'ord save'\n",
            );
            continue;
        }
        out.push_str(plan.action.name());
        out.push(' ');
        out.push_str(&escape(&plan.path));
        out.push('\n');
    }
    if plans.iter().any(|plan| plan.action == Action::Refuse) {
        out.push_str("undo refused; no changes will be applied\n");
        return out;
    }
    let count = |action| plans.iter().filter(|plan| plan.action == action).count();
    let total = plans.len();
    let merge_count = count(Action::Merge);
    let path_word = if total == 1 { "path" } else { "paths" };
    if merge_count == 0 {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    } else {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {merge_count} merge, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    }
    out
}

/// The confirmation rule (Requirement 14.2). On a terminal the answer must be
/// `y` or `yes`; anything else is a safe decline. Off a terminal only `--yes`
/// authorizes the change.
pub fn confirm(yes: bool) -> Result<bool, CliError> {
    let terminal = io::stdin().is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    confirm_in(&mut input, &mut output, terminal, yes)
}

/// Prompts for interactive confirmation using the provided reader and writer.
pub fn confirm_in(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    terminal: bool,
    yes: bool,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if !terminal {
        return Err(CliError::NeedsYes);
    }
    output
        .write_all(b"Undo these changes? [y/N] ")
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    let accepted = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !accepted {
        output
            .write_all(b"not undoing; no changes applied\n")
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
    }
    Ok(accepted)
}

/// Builds the result Tree and the new Working_Copy Revision. This runs only
/// after confirmation; before that the preview writes no objects and never
/// flattens `current_change.tree`.
pub fn build_target(repo: &Repo, prepared: &Prepared) -> Result<Target, CliError> {
    repo.with_store_batch(|batch| {
        let mut target_flat = load_flat(batch, &prepared.current_change.tree)?;
        let mut has_non_text_conflict = false;
        for plan in &prepared.plans {
            match plan.action {
                Action::Conflict => {
                    let conflict = Conflict {
                        origin: ConflictOrigin::UndoRun,
                        base: conflict_side(plan.after.as_ref())?,
                        current: conflict_side(plan.current.as_ref())?,
                        other: conflict_side(plan.before.as_ref())?,
                    };
                    if !crate::wc::conflict::classify(batch, &conflict)?.is_text() {
                        has_non_text_conflict = true;
                    }
                    let id = batch.put(&conflict.encode()?)?;
                    apply_shape(
                        &mut target_flat,
                        &plan.path,
                        Some(Entry {
                            kind: EntryKind::Conflict,
                            target: id,
                        }),
                    );
                }
                Action::Merge => {
                    let bytes = plan.merged.as_deref().ok_or(CliError::Kernel(
                        KernelError::InvalidParams("merge plan is missing merged content"),
                    ))?;
                    let kind = plan
                        .current
                        .as_ref()
                        .map(|entry| entry.kind)
                        .unwrap_or(EntryKind::File);
                    let id =
                        store_file(batch, repo.config().hash, bytes, &ChunkerParams::default())?;
                    apply_shape(
                        &mut target_flat,
                        &plan.path,
                        Some(Entry { kind, target: id }),
                    );
                }
                Action::Revert | Action::Remove | Action::Restore => {
                    apply_shape(&mut target_flat, &plan.path, plan.before.clone());
                }
                Action::Refuse => {
                    return Err(CliError::UndoRunExistingConflict {
                        path: escape(&plan.path),
                    });
                }
            }
        }
        let tree = build_tree(batch, &target_flat)?;
        let revision_change = Change {
            id: prepared.current_change.id,
            parents: prepared.current_change.parents.clone(),
            predecessors: vec![prepared.current_view.working_copy.clone()],
            tree: tree.clone(),
            description: prepared.current_change.description.clone(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&revision_change.encode()?)?;
        let view = View::new_with_tags(
            revision.clone(),
            prepared.current_view.branches().to_vec(),
            prepared.current_view.tags().to_vec(),
        )?;
        batch.put(&view.encode()?)?;
        Ok(Target {
            tree,
            revision,
            view,
            has_non_text_conflict,
        })
    })
}

/// A Conflict side for an entry. The format forbids nested kind-conflict
/// sides, so meeting an existing conflict is a clean error rather than a
/// lossy encoding.
fn conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
    match entry {
        None => Ok(ConflictSide::absent()),
        Some(entry) if entry.kind != EntryKind::Conflict => {
            Ok(ConflictSide::entry(entry.kind, entry.target.clone()))
        }
        Some(_) => Err(CliError::Kernel(KernelError::InvalidParams(
            "can't make a conflict side from an existing conflict entry",
        ))),
    }
}

/// What happened, including Checkout's recovery and follow-up information.
pub fn render_done(
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
) -> String {
    render_done_with_header(
        &format!("undid agent run {}\n", prepared.run_hex),
        prepared,
        target,
        report,
    )
}

/// Renders a completed undo summary with a custom header line.
pub fn render_done_with_header(
    header: &str,
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
) -> String {
    let mut out = header.to_owned();
    if prepared
        .plans
        .iter()
        .any(|plan| plan.action == Action::Conflict)
    {
        if target.has_non_text_conflict {
            out.push_str(
                "conflicts recorded; inspect with 'ord resolve --list' and resolve with 'ord resolve --take <side> <path>' or 'ord resolve --mark-resolved <path>', then run 'ord save'\n",
            );
        } else {
            out.push_str(
                "conflict files written; edit them and run 'ord resolve --mark-resolved <path>' (or 'ord save'), or choose a side with 'ord resolve --take <side> <path>'\n",
            );
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

/// Writes `text` to standard output and flushes it.
pub fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}
