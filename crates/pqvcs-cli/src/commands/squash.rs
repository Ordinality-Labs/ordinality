//! `ord squash [-m M] [--from R] [--into R] [--force] [PATHS...]`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

use super::abandon::{ensure_no_external_branch_descends, linear_chain_to, load_view};
use super::restore::{load_flat, replace_path, resolve_restore_path};
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};

/// Arguments of `ord squash`.
#[derive(Debug, Args)]
pub struct SquashArgs {
    /// Set the description of the destination revision instead of combining descriptions.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// The source revision to take changes from (default `@`).
    #[arg(long)]
    pub from: Option<String>,
    /// The destination revision to fold changes into (default `@-`).
    #[arg(long)]
    pub into: Option<String>,
    /// Allow squash during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// Squash only changes under these paths (default: all changes).
    pub paths: Vec<PathBuf>,
}

/// Folds changes from `--from` (default `@`) into `--into` (default `@-`).
pub fn squash(args: &SquashArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, &cwd, &args.paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "squash needs the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let from_rev = revset::resolve(&repo, &idx, args.from.as_deref().unwrap_or("@"))?;
    let into_rev = revset::resolve(&repo, &idx, args.into.as_deref().unwrap_or("@-"))?;
    if from_rev == into_rev {
        return Err(CliError::HistoryRewrite(
            "cannot squash a revision into itself",
        ));
    }

    let chain = linear_chain_to(&repo, &view.working_copy, &into_rev)?;
    let chain_set: HashSet<ObjectId> = chain.iter().map(|(id, _)| id.clone()).collect();
    ensure_no_external_branch_descends(&repo, &view, &chain_set, &into_rev)?;

    let from_idx =
        chain
            .iter()
            .position(|(id, _)| *id == from_rev)
            .ok_or(CliError::HistoryRewrite(
                "--into revision must be an ancestor of --from revision in the active chain",
            ))?;
    let into_idx = chain.len().saturating_sub(1);
    if from_idx >= into_idx {
        return Err(CliError::HistoryRewrite(
            "--into revision must be a strict ancestor of --from revision",
        ));
    }

    let (_, from_change) = chain.get(from_idx).ok_or(KernelError::InvalidParams(
        "squash source revision missing from chain",
    ))?;
    let (_, into_change) = chain.get(into_idx).ok_or(KernelError::InvalidParams(
        "squash target revision missing from chain",
    ))?;
    let (_, from_parent_change) =
        chain
            .get(from_idx.saturating_add(1))
            .ok_or(KernelError::InvalidParams(
                "squash source parent missing from chain",
            ))?;

    let from_parent_flat = load_flat(&repo, &from_parent_change.tree)?;
    let from_flat = load_flat(&repo, &from_change.tree)?;
    let into_flat = load_flat(&repo, &into_change.tree)?;

    let selected_flat = if paths.is_empty() {
        from_flat.clone()
    } else {
        let case_insensitive = repo.config().case_insensitive;
        let mut resolved_paths = Vec::with_capacity(paths.len());
        for path in &paths {
            resolved_paths.push(resolve_restore_path(
                &from_parent_flat,
                &from_flat,
                path,
                case_insensitive,
            )?);
        }
        let mut selected = from_parent_flat.clone();
        for path in &resolved_paths {
            replace_path(&mut selected, &from_flat, path);
        }
        selected
    };

    let delta = compute_delta(&from_parent_flat, &selected_flat);
    if !paths.is_empty() && delta.is_empty() {
        return Err(CliError::NothingToSquash);
    }
    if paths.is_empty()
        && from_rev == view.working_copy
        && delta.is_empty()
        && from_change.description.is_empty()
        && args.message.is_none()
    {
        return Err(CliError::NothingToSquash);
    }

    let intermediates_slice = chain
        .get(from_idx.saturating_add(1)..into_idx)
        .unwrap_or(&[]);
    let descendants_slice = chain.get(..from_idx).unwrap_or(&[]);

    if !intermediates_slice.is_empty() {
        ensure_no_intermediate_conflict(&into_flat, &from_parent_flat, &delta)?;
    }

    let from_emptied = paths.is_empty() || selected_flat == from_flat;
    let now = SystemClock.now();
    let mut created = Vec::new();
    let mut remap: HashMap<ObjectId, ObjectId> = HashMap::new();

    // 1. Rewritten destination revision (`--into`).
    let new_into_tree = if intermediates_slice.is_empty() && paths.is_empty() {
        from_change.tree.clone()
    } else if intermediates_slice.is_empty() {
        build_tree(repo.store(), &selected_flat)?
    } else {
        let mut updated_into = into_flat;
        apply_delta(&mut updated_into, &delta);
        build_tree(repo.store(), &updated_into)?
    };
    let new_into_description = match &args.message {
        Some(msg) => msg.as_bytes().to_vec(),
        None if from_emptied => {
            combine_descriptions(&into_change.description, &from_change.description)
        }
        None => into_change.description.clone(),
    };
    let new_into_change = Change {
        id: into_change.id,
        parents: into_change.parents.clone(),
        predecessors: vec![into_rev.clone()],
        tree: new_into_tree,
        description: new_into_description,
        time: now,
    };
    let new_into_id = repo.store().put(&new_into_change.encode()?)?;
    created.push(new_into_id.clone());
    remap.insert(into_rev, new_into_id.clone());
    let mut prev_id = new_into_id;

    // 2. Rebase intermediate revisions between `into` and `from` (parent-to-child).
    for (mid_id, mid_change) in intermediates_slice.iter().rev() {
        let mut mid_flat = load_flat(&repo, &mid_change.tree)?;
        apply_delta(&mut mid_flat, &delta);
        let new_mid_tree = build_tree(repo.store(), &mid_flat)?;
        let new_mid_change = Change {
            id: mid_change.id,
            parents: vec![prev_id],
            predecessors: vec![mid_id.clone()],
            tree: new_mid_tree,
            description: mid_change.description.clone(),
            time: now,
        };
        let new_mid_id = repo.store().put(&new_mid_change.encode()?)?;
        created.push(new_mid_id.clone());
        remap.insert(mid_id.clone(), new_mid_id.clone());
        prev_id = new_mid_id;
    }

    // 3. Handle `--from` revision.
    if from_emptied {
        if from_rev == view.working_copy {
            // Fresh clean working-copy change on top of `prev_id`.
            let next_wc = Change {
                id: ChangeId::random()?,
                parents: vec![prev_id.clone()],
                predecessors: Vec::new(),
                tree: from_change.tree.clone(),
                description: Vec::new(),
                time: now,
            };
            let next_wc_id = repo.store().put(&next_wc.encode()?)?;
            created.push(next_wc_id.clone());
            remap.insert(from_rev, prev_id);
            prev_id = next_wc_id;
        } else {
            // Drop emptied non-working-copy `--from`; point any branch on it to `prev_id`.
            remap.insert(from_rev, prev_id.clone());
        }
    } else {
        // Keep remaining edits in `--from`, reparented onto `prev_id`.
        let new_from_change = Change {
            id: from_change.id,
            parents: vec![prev_id],
            predecessors: vec![from_rev.clone()],
            tree: from_change.tree.clone(),
            description: from_change.description.clone(),
            time: now,
        };
        let new_from_id = repo.store().put(&new_from_change.encode()?)?;
        created.push(new_from_id.clone());
        remap.insert(from_rev, new_from_id.clone());
        prev_id = new_from_id;
    }

    // 4. Rebase linear descendants above `from` up to `@` (parent-to-child).
    for (desc_id, desc_change) in descendants_slice.iter().rev() {
        let new_desc_change = Change {
            id: desc_change.id,
            parents: vec![prev_id],
            predecessors: vec![desc_id.clone()],
            tree: desc_change.tree.clone(),
            description: desc_change.description.clone(),
            time: now,
        };
        let new_desc_id = repo.store().put(&new_desc_change.encode()?)?;
        created.push(new_desc_id.clone());
        remap.insert(desc_id.clone(), new_desc_id.clone());
        prev_id = new_desc_id;
    }

    let mut branches = Vec::with_capacity(view.branches().len());
    for (name, tip) in view.branches() {
        let target = remap.get(tip).unwrap_or(tip);
        branches.push((name.clone(), target.clone()));
    }
    let next_view = View::new(prev_id, branches)?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::SQUASH,
        &next_view,
        &created,
        None,
    )?;

    let text = format!("squashed into {}\n", into_change.id.render());
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn compute_delta(
    base: &BTreeMap<Vec<u8>, Entry>,
    selected: &BTreeMap<Vec<u8>, Entry>,
) -> Vec<(Vec<u8>, Option<Entry>)> {
    let mut delta = Vec::new();
    for (path, entry) in selected {
        if base.get(path) != Some(entry) {
            delta.push((path.clone(), Some(entry.clone())));
        }
    }
    for path in base.keys() {
        if !selected.contains_key(path) {
            delta.push((path.clone(), None));
        }
    }
    delta
}

fn ensure_no_intermediate_conflict(
    into_flat: &BTreeMap<Vec<u8>, Entry>,
    from_parent_flat: &BTreeMap<Vec<u8>, Entry>,
    delta: &[(Vec<u8>, Option<Entry>)],
) -> Result<(), CliError> {
    for (path, _) in delta {
        if into_flat.get(path) != from_parent_flat.get(path) {
            return Err(CliError::HistoryRewrite(
                "cannot squash across conflicting intermediate changes",
            ));
        }
        for key in into_flat.keys().chain(from_parent_flat.keys()) {
            if (is_strict_ancestor(key, path) || is_strict_ancestor(path, key))
                && into_flat.get(key) != from_parent_flat.get(key)
            {
                return Err(CliError::HistoryRewrite(
                    "cannot squash across conflicting intermediate changes",
                ));
            }
        }
    }
    Ok(())
}

fn is_strict_ancestor(prefix: &[u8], path: &[u8]) -> bool {
    path.len() > prefix.len() && path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/')
}

fn apply_delta(target: &mut BTreeMap<Vec<u8>, Entry>, delta: &[(Vec<u8>, Option<Entry>)]) {
    for (path, entry) in delta {
        if entry.is_none() {
            target.remove(path);
        }
    }
    for (path, entry) in delta {
        if let Some(entry) = entry {
            target.insert(path.clone(), entry.clone());
        }
    }
}

fn combine_descriptions(into: &[u8], from: &[u8]) -> Vec<u8> {
    if into.is_empty() {
        from.to_vec()
    } else if from.is_empty() {
        into.to_vec()
    } else {
        let mut combined =
            Vec::with_capacity(into.len().saturating_add(from.len()).saturating_add(2));
        combined.extend_from_slice(into);
        combined.extend_from_slice(b"\n\n");
        combined.extend_from_slice(from);
        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_descriptions_handles_empty_and_non_empty() {
        assert_eq!(combine_descriptions(b"", b"from"), b"from");
        assert_eq!(combine_descriptions(b"into", b""), b"into");
        assert_eq!(combine_descriptions(b"", b""), b"");
        assert_eq!(combine_descriptions(b"into", b"from"), b"into\n\nfrom");
    }
}
