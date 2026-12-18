//! `ord new [rev...] [-m M] [--force]`: create a new working-copy change
//! parented on one or more revisions (default `@`) and check out its tree.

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
use crate::wc::checkout;

use super::log::{hex_prefix, prefix};
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::{after_snapshot, refuse_git_in_progress};

const CHANGE_PREFIX: usize = 8;
const HEX_PREFIX: usize = 12;

/// Arguments of `ord new`.
#[derive(Debug, Args)]
pub struct NewArgs {
    /// Parent revision(s) for the new working-copy change (default `@`).
    pub revs: Vec<String>,
    /// Optional description for the new change.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Allow switching during a Git operation.
    #[arg(long)]
    pub force: bool,
}

/// Creates a new working-copy `Change` parented on the resolved revision(s),
/// updates `View.working_copy`, and materializes the target tree safely.
pub fn new(args: &NewArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let (next_view, new_change_id, new_rev, from_tree, target_tree) =
        (|| -> Result<_, CliError> {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "new needs the init operation first",
                ))?;
            let view = load_view(&repo, &view_id)?;
            let current = load_change(&repo, &view.working_copy)?;

            let mut parents = Vec::new();
            if args.revs.is_empty() {
                parents.push(revset::resolve(&repo, &idx, "@")?);
            } else {
                for expr in &args.revs {
                    let rev = revset::resolve(&repo, &idx, expr)?;
                    if !parents.contains(&rev) {
                        parents.push(rev);
                    }
                }
            }
            let first_parent_id = parents.first().ok_or(KernelError::InvalidParams(
                "new requires at least one parent",
            ))?;
            let first_parent = load_change(&repo, first_parent_id)?;
            let target_tree = first_parent.tree;

            let new_change_id = ChangeId::random()?;
            let new_change = Change {
                id: new_change_id,
                parents,
                predecessors: Vec::new(),
                tree: target_tree.clone(),
                description: args.message.as_deref().unwrap_or("").as_bytes().to_vec(),
                time: SystemClock.now(),
            };
            let new_rev = repo.store().put(&new_change.encode()?)?;
            let next_view = View::new(new_rev.clone(), view.branches().to_vec())?;
            checkout::begin(&repo, &current.tree, &target_tree)?;
            Ok((next_view, new_change_id, new_rev, current.tree, target_tree))
        })()
        .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::NEW,
        &next_view,
        std::slice::from_ref(&new_rev),
        None,
    )?;
    let checkout_report =
        match checkout::checkout(&repo, &mut idx, &signer, &from_tree, &target_tree) {
            Ok(report) => report,
            Err(source) => {
                return Err(CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                });
            }
        };
    let text = render_checkout_summary(new_change_id, &new_rev, &checkout_report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

pub(super) fn render_checkout_summary(
    change_id: ChangeId,
    revision: &ObjectId,
    report: &checkout::CheckoutReport,
) -> String {
    let mut text = format!(
        "working copy now at {} {}\n",
        prefix(&change_id.render(), CHANGE_PREFIX),
        hex_prefix(revision.digest(), HEX_PREFIX),
    );
    for rescue in &report.rescues {
        text.push_str(&format!(
            "rescued {} unrecorded path(s) in {}\n",
            rescue.paths.len(),
            rescue.change.render(),
        ));
    }
    if !report.unmaterialized.is_empty() {
        text.push_str(&format!(
            "left {} path(s) unmaterialized (run 'ord status' for details)\n",
            report.unmaterialized.len(),
        ));
    }
    if !report.pending.is_empty() {
        text.push_str(&format!(
            "left {} path(s) pending (run 'ord status' for details)\n",
            report.pending.len(),
        ));
    }
    text
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}
