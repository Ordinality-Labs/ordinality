//! `ord diff [-r REV | --from REV --to REV] [--stat | --name-status] [-U N] [--color=...] [PATH...]`.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::log;
use crate::commands::save::{id_prefix, paths_for_repo, print_snapshot_warnings};
use crate::diff::{diff_trees, ColorChoice, DiffFormat, DiffOptions};
use crate::error::CliError;
use crate::keys::{current_signer, ensure_key_store_outside_repo};
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};

/// Arguments of `ord diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Show the changes introduced by this revision (against its first parent).
    #[arg(short = 'r', long = "rev", value_name = "REV", conflicts_with_all = ["from", "to"])]
    pub rev: Option<String>,
    /// Compare starting from this revision.
    #[arg(long = "from", value_name = "REV")]
    pub from: Option<String>,
    /// Compare ending at this revision (defaults to `@` when `--from` is given).
    #[arg(long = "to", value_name = "REV")]
    pub to: Option<String>,
    /// Show a diffstat summary instead of unified hunks.
    #[arg(long, conflicts_with = "name_status")]
    pub stat: bool,
    /// Show only changed path names and status letters.
    #[arg(long = "name-status", conflicts_with = "stat")]
    pub name_status: bool,
    /// Number of context lines around each hunk.
    #[arg(short = 'U', long = "unified", value_name = "N", default_value_t = 3)]
    pub unified: usize,
    /// When to emit ANSI color escape codes.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
    /// Optional paths (files or directories) to restrict the diff to.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

impl DiffArgs {
    fn options(&self) -> DiffOptions {
        let format = if self.stat {
            DiffFormat::Stat
        } else if self.name_status {
            DiffFormat::NameStatus
        } else {
            DiffFormat::Unified
        };
        DiffOptions {
            format,
            context: self.unified,
            color: self.color.should_color(),
        }
    }

    fn is_read_only(&self) -> bool {
        self.rev.is_some() || self.from.is_some() || self.to.is_some()
    }
}

/// Shows changes in the working copy or between revisions.
pub fn diff(args: &DiffArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    if args.is_read_only() {
        diff_read_only(&cwd, args)
    } else {
        diff_working_copy(&cwd, args)
    }
}

fn diff_read_only(cwd: &std::path::Path, args: &DiffArgs) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Read)?;
    let idx = log::open_index(&repo)?;
    let path_filters = paths_for_repo(&repo, cwd, &args.paths)?;

    let (old_flat, new_flat) = if let Some(rev_expr) = &args.rev {
        let rev_id = revset::resolve(&repo, &idx, rev_expr)?;
        let change = load_change(&repo, &rev_id)?;
        let old = load_parent_flat(&repo, &change)?;
        let new = load_flat(&repo, &change.tree)?;
        (old, new)
    } else {
        let to_expr = args.to.as_deref().unwrap_or("@");
        let to_id = revset::resolve(&repo, &idx, to_expr)?;
        let to_change = load_change(&repo, &to_id)?;
        let old = match &args.from {
            Some(from_expr) => {
                let from_id = revset::resolve(&repo, &idx, from_expr)?;
                let from_change = load_change(&repo, &from_id)?;
                load_flat(&repo, &from_change.tree)?
            }
            None => load_parent_flat(&repo, &to_change)?,
        };
        let new = load_flat(&repo, &to_change.tree)?;
        (old, new)
    };

    let opts = args.options();
    let text = diff_trees(repo.store(), &old_flat, &new_flat, &path_filters, &opts)?;
    log::print(&text)
}

fn diff_working_copy(cwd: &std::path::Path, args: &DiffArgs) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Write)?;
    let (mut idx, open_report) = OpIndex::open(&repo)?;
    if open_report.discarded_tail_bytes != 0 {
        eprintln!(
            "ord: warning: discarded an unacknowledged operation log tail into a sidecar file"
        );
    }
    let key_store = KeyStore::device_default()?;
    ensure_key_store_outside_repo(repo.root(), &key_store)?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let path_filters = paths_for_repo(&repo, cwd, &args.paths)?;

    let ops_before = idx.ops().len();
    let snapshot = super::prepare(&repo, &mut idx, &signer, &key_store, &[]);
    let snapshot_op = if idx.ops().len() == ops_before {
        None
    } else {
        idx.ops().last().map(|op| op.op_id.clone())
    };
    let report = match snapshot {
        Ok(report) => report,
        Err(source) => {
            return Err(after_snapshot(snapshot_op.as_ref(), source));
        }
    };
    print_snapshot_warnings(&report);

    let result = (|| -> Result<(), CliError> {
        let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
            "diff needs the init operation first",
        ))?;
        let view = load_view(&repo, view_id)?;
        let change = load_change(&repo, &view.working_copy)?;
        let old_flat = load_parent_flat(&repo, &change)?;
        let new_flat = load_flat(&repo, &change.tree)?;
        let opts = args.options();
        let text = diff_trees(repo.store(), &old_flat, &new_flat, &path_filters, &opts)?;
        log::print(&text)?;
        super::finish(&repo, &mut idx, &signer)
    })();

    result.map_err(|source| after_snapshot(snapshot_op.as_ref(), source))
}

fn after_snapshot(snapshot: Option<&ObjectId>, source: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(source),
        },
        None => source,
    }
}

pub(crate) fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub(crate) fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub(crate) fn load_flat(
    repo: &Repo,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root = Tree::decode(&repo.store().get(tree_id)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Omit)?;
    Ok(flat)
}

pub(crate) fn load_parent_flat(
    repo: &Repo,
    change: &Change,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    match change.parents.first() {
        Some(parent_id) => {
            let parent_change = load_change(repo, parent_id)?;
            load_flat(repo, &parent_change.tree)
        }
        None => Ok(BTreeMap::new()),
    }
}
