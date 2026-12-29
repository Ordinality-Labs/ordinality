//! Branch and trunk reference resolution helpers for `ord pr check`.

use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_remote_trunk};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::git::binary::Git;
use crate::repo::Repo;

pub(crate) fn resolve_default_trunk(
    explicit_base: Option<&str>,
    git: Option<&Git>,
    remote: &str,
    view: Option<&View>,
) -> String {
    if let Some(base) = explicit_base {
        return base.to_owned();
    }
    if let Some(g) = git
        && let Some(trunk) = resolve_remote_trunk(g, remote)
    {
        return trunk;
    }
    if let Some(v) = view {
        let has_main = v
            .branches()
            .iter()
            .any(|(name, _)| name.as_slice() == b"main");
        if has_main {
            return "main".to_owned();
        }
        let has_master = v
            .branches()
            .iter()
            .any(|(name, _)| name.as_slice() == b"master");
        if has_master {
            return "master".to_owned();
        }
    }
    "main".to_owned()
}

pub(crate) fn resolve_head_branch(
    explicit_head: Option<&str>,
    git: Option<&Git>,
    view: Option<&View>,
    repo: &Repo,
    trunk: &str,
) -> Result<Option<String>, CliError> {
    if let Some(head) = explicit_head {
        return Ok(Some(head.to_owned()));
    }
    if let Some(g) = git
        && let Some(attached) = current_attached_branch(g)
    {
        return Ok(Some(attached));
    }
    let Some(view) = view else {
        return Ok(None);
    };
    let wc_id = repo.workspace_working_copy(view)?;
    let wc_change = Change::decode(&repo.store().get(wc_id)?).map_err(KernelError::from)?;
    let mut candidate_revs = vec![wc_id.clone()];
    candidate_revs.extend(wc_change.parents);

    for target_rev in &candidate_revs {
        let mut matched: Vec<String> = view
            .branches()
            .iter()
            .filter(|(name, rev)| {
                *rev == *target_rev
                    && crate::git::drift::base_for_parked_branch(name).is_none()
                    && name.as_slice() != trunk.as_bytes()
            })
            .filter_map(|(name, _)| std::str::from_utf8(name).ok().map(str::to_owned))
            .collect();
        matched.sort();
        if let Some(first) = matched.into_iter().next() {
            return Ok(Some(first));
        }
    }
    Ok(None)
}
