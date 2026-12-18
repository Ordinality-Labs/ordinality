//! `ord abandon [--force] [REV]`.

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;

use super::save::{id_prefix, print_snapshot_warnings, write_stdout};

/// Arguments of `ord abandon`.
#[derive(Debug, Args)]
pub struct AbandonArgs {
    /// Allow abandon during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// The revision to abandon (default `@`, the working copy).
    pub rev: Option<String>,
}

/// Drops a revision from the active linear history chain.
pub fn abandon(args: &AbandonArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "abandon needs the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let target_rev = revset::resolve(&repo, &idx, args.rev.as_deref().unwrap_or("@"))?;

    let chain = linear_chain_to(&repo, &view.working_copy, &target_rev)?;
    let chain_set: HashSet<ObjectId> = chain.iter().map(|(id, _)| id.clone()).collect();
    ensure_no_external_branch_descends(&repo, &view, &chain_set, &target_rev)?;

    let (_, current_wc) = chain.first().ok_or(KernelError::InvalidParams(
        "abandon requires a working-copy revision",
    ))?;
    let (_, target_change) = chain.last().ok_or(KernelError::InvalidParams(
        "abandon requires a target revision",
    ))?;
    let target_parent = target_change.parents.first().cloned();
    let now = SystemClock.now();

    let mut created = Vec::new();
    let mut remap: HashMap<ObjectId, Option<ObjectId>> = HashMap::new();
    remap.insert(target_rev.clone(), target_parent.clone());

    let (new_wc_id, new_wc_tree) = if target_rev == view.working_copy {
        let new_tree = match &target_parent {
            Some(parent_id) => load_change(&repo, parent_id)?.tree,
            None => empty_tree_id(&repo)?,
        };
        let replacement = Change {
            id: ChangeId::random()?,
            parents: target_parent.iter().cloned().collect(),
            predecessors: Vec::new(),
            tree: new_tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let replacement_id = repo.store().put(&replacement.encode()?)?;
        created.push(replacement_id.clone());
        (replacement_id, new_tree)
    } else {
        // Descendants of `target_rev` in parent-to-child order, ending at `@`.
        let descendants = chain.get(..chain.len().saturating_sub(1)).unwrap_or(&[]);
        let mut parent_id = target_parent.clone();
        let mut last_id = view.working_copy.clone();
        let mut last_tree = current_wc.tree.clone();
        for (old_id, old_change) in descendants.iter().rev() {
            let rebased = Change {
                id: old_change.id,
                parents: parent_id.iter().cloned().collect(),
                predecessors: vec![old_id.clone()],
                tree: old_change.tree.clone(),
                description: old_change.description.clone(),
                time: now,
            };
            let new_id = repo.store().put(&rebased.encode()?)?;
            created.push(new_id.clone());
            remap.insert(old_id.clone(), Some(new_id.clone()));
            parent_id = Some(new_id.clone());
            last_id = new_id;
            last_tree = old_change.tree.clone();
        }
        (last_id, last_tree)
    };

    let mut branches = Vec::with_capacity(view.branches().len());
    for (name, tip) in view.branches() {
        match remap.get(tip) {
            Some(Some(mapped)) => branches.push((name.clone(), mapped.clone())),
            Some(None) => {}
            None => branches.push((name.clone(), tip.clone())),
        }
    }
    let next_view = View::new(new_wc_id, branches)?;

    let needs_checkout = current_wc.tree != new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &current_wc.tree, &new_wc_tree)?;
    }
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::ABANDON,
        &next_view,
        &created,
        None,
    )?;
    if needs_checkout {
        if let Err(source) =
            checkout::checkout(&repo, &mut idx, &signer, &current_wc.tree, &new_wc_tree)
        {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            });
        }
    }
    let text = format!("abandoned {}\n", target_change.id.render());
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Walks the linear first-parent ancestry chain from `wc` back to `target`
/// (inclusive). Rejects merge commits along the chain and revisions outside
/// the active linear history chain.
pub(super) fn linear_chain_to(
    repo: &Repo,
    wc: &ObjectId,
    target: &ObjectId,
) -> Result<Vec<(ObjectId, Change)>, CliError> {
    let mut cur = wc.clone();
    let mut seen = HashSet::new();
    let mut chain = Vec::new();
    loop {
        if !seen.insert(cur.clone()) {
            return Err(CliError::HistoryRewrite("history contains a cycle"));
        }
        let change = load_change(repo, &cur)?;
        if change.parents.len() > 1 {
            return Err(CliError::HistoryRewrite(
                "cannot rewrite history across a merge commit",
            ));
        }
        let found = cur == *target;
        let parent = change.parents.first().cloned();
        chain.push((cur, change));
        if found {
            return Ok(chain);
        }
        match parent {
            Some(p) => cur = p,
            None => {
                return Err(CliError::HistoryRewrite(
                    "target revision is not in the active linear history chain",
                ));
            }
        }
    }
}

/// Rejects history rewrites when another branch outside `@`'s linear chain
/// has `target` as an ancestor (non-linear multi-branch topology).
pub(super) fn ensure_no_external_branch_descends(
    repo: &Repo,
    view: &View,
    chain_set: &HashSet<ObjectId>,
    target: &ObjectId,
) -> Result<(), CliError> {
    let mut visited = HashSet::new();
    let mut stack = Vec::new();
    for (_, tip) in view.branches() {
        if !chain_set.contains(tip) {
            stack.push(tip.clone());
        }
    }
    while let Some(rev) = stack.pop() {
        if rev == *target {
            return Err(CliError::HistoryRewrite(
                "cannot rewrite revision with descendants on another branch",
            ));
        }
        if !visited.insert(rev.clone()) {
            continue;
        }
        let change = load_change(repo, &rev)?;
        for parent in change.parents {
            stack.push(parent);
        }
    }
    Ok(())
}

pub(super) fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub(super) fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn empty_tree_id(repo: &Repo) -> Result<ObjectId, CliError> {
    let empty = Tree::empty().encode()?;
    Ok(repo.store().put(&empty)?)
}
