//! `ord describe [-r REV] [-m M | -F PATH] [--allow-empty-message]`.

use std::env;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::save::{id_prefix, print_snapshot_warnings, write_stdout};
use crate::display::{escape, first_line};
use crate::error::CliError;
use crate::keys::current_signer;
use crate::message;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;

/// Arguments of `ord describe`.
#[derive(Debug, Args)]
pub struct DescribeArgs {
    /// The revision to describe (only `@` and `@-` are supported).
    #[arg(short = 'r', long = "revision", default_value = "@")]
    pub revision: String,
    /// The new description for the revision.
    #[arg(short = 'm', long = "message", conflicts_with = "file")]
    pub message: Option<String>,
    /// Read the description from a file (use `-` for standard input).
    #[arg(short = 'F', long = "file", conflicts_with = "message")]
    pub file: Option<PathBuf>,
    /// Allow recording an empty description.
    #[arg(long)]
    pub allow_empty_message: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    WorkingCopy,
    Parent,
}

#[derive(Debug)]
struct ExpectedTargets {
    wc: ObjectId,
    target: ObjectId,
}

/// Updates the description of `@` or `@-` in place.
pub fn describe(args: &DescribeArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;

    // Resolve the message first. If an interactive editor is needed, read the
    // target under a shared read lock, drop the lock before spawning the
    // editor, and re-verify the target under an exclusive write lock after.
    let (description, expected_before_editor) = resolve_description(&cwd, args)?;

    let repo = Repo::open(&cwd, LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    if let Some(expected) = expected_before_editor {
        let view = current_view(&repo, &idx)?;
        let resolved = revset::resolve(&repo, &idx, &args.revision)?;
        if view.working_copy != expected.wc || resolved != expected.target {
            return Err(CliError::DescribeTargetChanged);
        }
    }

    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view = current_view(&repo, &idx)?;
    let wc_rev = view.working_copy.clone();
    let wc_change = load_change(&repo, &wc_rev)?;
    let resolved = revset::resolve(&repo, &idx, &args.revision)?;
    let kind = classify_target(&args.revision, &resolved, &wc_rev, &wc_change)?;

    let now = SystemClock.now();
    let (described_id, next_view, created) = match kind {
        TargetKind::WorkingCopy => {
            let updated_wc = Change {
                id: wc_change.id,
                parents: wc_change.parents.clone(),
                predecessors: vec![wc_rev.clone()],
                tree: wc_change.tree.clone(),
                description: description.clone(),
                time: now,
            };
            let new_wc = repo.store().put(&updated_wc.encode()?)?;
            let branches = remap_branches(&view, &wc_rev, &new_wc);
            let next_view = View::new(new_wc.clone(), branches)?;
            (wc_change.id, next_view, vec![new_wc])
        }
        TargetKind::Parent => {
            let parent_rev = resolved;
            let parent_change = load_change(&repo, &parent_rev)?;
            let updated_parent = Change {
                id: parent_change.id,
                parents: parent_change.parents.clone(),
                predecessors: vec![parent_rev.clone()],
                tree: parent_change.tree.clone(),
                description: description.clone(),
                time: now,
            };
            let new_parent = repo.store().put(&updated_parent.encode()?)?;
            let reparented_parents = wc_change
                .parents
                .iter()
                .map(|p| {
                    if *p == parent_rev {
                        new_parent.clone()
                    } else {
                        p.clone()
                    }
                })
                .collect();
            let updated_wc = Change {
                id: wc_change.id,
                parents: reparented_parents,
                predecessors: vec![wc_rev.clone()],
                tree: wc_change.tree.clone(),
                description: wc_change.description.clone(),
                time: now,
            };
            let new_wc = repo.store().put(&updated_wc.encode()?)?;
            let branches = remap_branches(&view, &parent_rev, &new_parent);
            let next_view = View::new(new_wc.clone(), branches)?;
            (parent_change.id, next_view, vec![new_parent, new_wc])
        }
    };

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::DESCRIBE,
        &next_view,
        &created,
        None,
    )?;

    let mut text = format!("described {}", described_id.render());
    let summary = first_line(&description);
    if !summary.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(summary));
    }
    text.push('\n');
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn resolve_description(
    cwd: &std::path::Path,
    args: &DescribeArgs,
) -> Result<(Vec<u8>, Option<ExpectedTargets>), CliError> {
    // Gather target metadata under a read lock, then release the lock before
    // spawning the interactive editor.
    let (expected_wc, expected_target, target_change, hints) = {
        let repo = Repo::open(cwd, LockMode::Read)?;
        if let Some(explicit) = message::read_explicit(
            args.message.as_deref(),
            args.file.as_deref(),
            args.allow_empty_message,
        )? {
            return Ok((explicit, None));
        }

        if !message::is_interactive() {
            if args.allow_empty_message {
                return Ok((Vec::new(), None));
            }
            return Err(CliError::EmptyMessage);
        }

        let (idx, _) = OpIndex::open_read_only(&repo)?;
        let view = current_view(&repo, &idx)?;
        let wc_rev = view.working_copy.clone();
        let wc_change = load_change(&repo, &wc_rev)?;
        let resolved = revset::resolve(&repo, &idx, &args.revision)?;
        let kind = classify_target(&args.revision, &resolved, &wc_rev, &wc_change)?;
        let target_change = match kind {
            TargetKind::WorkingCopy => wc_change,
            TargetKind::Parent => load_change(&repo, &resolved)?,
        };
        let parent_tree = match target_change.parents.first() {
            Some(parent) => Some(load_change(&repo, parent)?.tree),
            None => None,
        };
        let hints =
            message::changed_path_hints(repo.store(), parent_tree.as_ref(), &target_change.tree)?;
        (wc_rev, resolved, target_change, hints)
    };

    let description = message::edit_message(
        &target_change.description,
        &target_change.id,
        &hints,
        args.allow_empty_message,
    )?;
    Ok((
        description,
        Some(ExpectedTargets {
            wc: expected_wc,
            target: expected_target,
        }),
    ))
}

fn classify_target(
    expr: &str,
    resolved: &ObjectId,
    wc_rev: &ObjectId,
    wc_change: &Change,
) -> Result<TargetKind, CliError> {
    if resolved == wc_rev {
        Ok(TargetKind::WorkingCopy)
    } else if wc_change.parents.first() == Some(resolved) {
        Ok(TargetKind::Parent)
    } else {
        Err(CliError::UnsupportedDescribeTarget(expr.to_owned()))
    }
}

fn remap_branches(view: &View, from: &ObjectId, to: &ObjectId) -> Vec<(Vec<u8>, ObjectId)> {
    view.branches()
        .iter()
        .map(|(name, tip)| {
            if tip == from {
                (name.clone(), to.clone())
            } else {
                (name.clone(), tip.clone())
            }
        })
        .collect()
}

fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "describe needs the init operation first",
    ))?;
    Ok(View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}
