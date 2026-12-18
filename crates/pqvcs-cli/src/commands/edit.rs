//! `ord edit <rev> [--force]`: switch `View.working_copy` to an existing
//! revision and materialize its tree safely.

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

use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;

use super::new::render_checkout_summary;
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::undo::{after_snapshot, refuse_git_in_progress};

/// Arguments of `ord edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// The existing revision to edit.
    pub rev: String,
    /// Allow switching during a Git operation.
    #[arg(long)]
    pub force: bool,
}

/// Switches `View.working_copy` to an existing resolved revision and checks
/// out its tree safely through `wc::checkout`.
pub fn edit(args: &EditArgs) -> Result<(), CliError> {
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

    let (next_view, target_change, target_rev, from_tree) = (|| -> Result<_, CliError> {
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "edit needs the init operation first",
            ))?;
        let view = load_view(&repo, &view_id)?;
        let current = load_change(&repo, &view.working_copy)?;
        let target_rev = revset::resolve(&repo, &idx, &args.rev)?;
        let target_change = load_change(&repo, &target_rev)?;
        let next_view = View::new(target_rev.clone(), view.branches().to_vec())?;
        checkout::begin(&repo, &current.tree, &target_change.tree)?;
        Ok((next_view, target_change, target_rev, current.tree))
    })()
    .map_err(|error| after_snapshot(report.op.as_ref(), error))?;

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::EDIT,
        &next_view,
        &[],
        None,
    )?;
    let checkout_report =
        match checkout::checkout(&repo, &mut idx, &signer, &from_tree, &target_change.tree) {
            Ok(report) => report,
            Err(source) => {
                return Err(CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                });
            }
        };
    let text = render_checkout_summary(target_change.id, &target_rev, &checkout_report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}
