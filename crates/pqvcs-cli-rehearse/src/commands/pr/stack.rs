//! Stack topology ordering and Git/Ordinality branch metadata helpers for `ord pr`.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::forge::{ChangeRequestSummary, EditChangeRequest};
use crate::git::binary::Git;
use crate::ops::OpIndex;
use crate::repo::Repo;
use pqvcs_cli_engine::commands::integrate::{
    discover_stack_branches_with_cache, load_change_cached, DiscoveredStack,
};
use pqvcs_cli_engine::revset::ancestors_of_bounded_cached;
use pqvcs_cli_git::git::remotes::{
    collect_branch_ref_oids, collect_trunk_revs, is_excluded_trunk, resolve_remote_trunk,
};

/// One branch in a topologically ordered local branch stack.
#[derive(Debug, Clone)]
pub struct StackEntry {
    /// Head branch name.
    pub head_ref: String,
    /// Immediate base branch name (trunk for the bottom of the stack).
    pub base_ref: String,
    /// Canonical Ordinality revision ID at the branch tip.
    pub revision: ObjectId,
    /// Revision description text.
    pub description: String,
    /// Resolved colocated Git commit OID hex, if available.
    pub git_head: Option<String>,
}

/// Collects all local stack branches reachable from the working copy (both
/// ancestors above trunk and descendants of the working-copy parents) and
/// orders them topologically from bottom (targeting `trunk`) to top (each
/// targeting its immediate parent branch in the stack).
pub fn collect_ordered_stack(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    trunk: &str,
) -> Result<Vec<StackEntry>, CliError> {
    let remote_trunk = resolve_remote_trunk(git, remote);
    collect_ordered_stack_inner(
        repo,
        idx,
        Some(git),
        Some(remote),
        remote_trunk.as_deref(),
        trunk,
    )
}

/// Collects all local stack branches reachable from the working copy without
/// requiring a colocated Git repository.
pub fn collect_ordered_stack_without_git(
    repo: &Repo,
    idx: &OpIndex,
    trunk: &str,
) -> Result<Vec<StackEntry>, CliError> {
    collect_ordered_stack_inner(repo, idx, None, None, None, trunk)
}

fn collect_ordered_stack_inner(
    repo: &Repo,
    idx: &OpIndex,
    git: Option<&Git>,
    remote: Option<&str>,
    remote_trunk: Option<&str>,
    trunk: &str,
) -> Result<Vec<StackEntry>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let active_wc = repo.workspace_working_copy(&view)?;
    let mut trunk_revs = if let Some(remote) = remote {
        let mapping = crate::git::mapping::load_read_only(repo, idx)?;
        let mut revs = collect_trunk_revs(&view, &mapping, remote, remote_trunk);
        let remote_trunk_ref = format!("{remote}/{trunk}");
        if let Some(rev) = mapping.remote_branches().get(remote_trunk_ref.as_bytes())
            && !revs.contains(rev)
        {
            revs.push(rev.clone());
        }
        revs
    } else {
        Vec::new()
    };
    if let Some(rev) = view.branch(trunk.as_bytes())
        && !trunk_revs.contains(rev)
    {
        trunk_revs.push(rev.clone());
    }

    collect_ordered_stack_from_view(
        repo.store(),
        &view,
        active_wc,
        &trunk_revs,
        remote_trunk,
        trunk,
        git,
    )
}

pub(super) fn collect_ordered_stack_from_view(
    store: &dyn ObjectStore,
    view: &View,
    active_wc: &ObjectId,
    trunk_revs: &[ObjectId],
    remote_trunk: Option<&str>,
    trunk: &str,
    git: Option<&Git>,
) -> Result<Vec<StackEntry>, CliError> {
    let mut discovered: DiscoveredStack = discover_stack_branches_with_cache(
        store,
        view,
        active_wc,
        trunk_revs,
        false,
        |name_bytes| {
            if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                return true;
            }
            let Ok(branch) = std::str::from_utf8(name_bytes) else {
                return true;
            };
            branch == trunk || is_excluded_trunk(branch, remote_trunk)
        },
    )?;

    if discovered.branches.is_empty() {
        return Ok(Vec::new());
    }

    // Compute each branch's bounded ancestor set above trunk using the shared
    // Change cache so we can topologically sort bottom-to-top and wire each
    // branch's `base_ref` to its closest ancestor branch in the stack.
    let mut ancestors_by_branch: Vec<(String, ObjectId, HashSet<ObjectId>)> =
        Vec::with_capacity(discovered.branches.len());
    for (name, rev) in discovered.branches {
        let ancestors = ancestors_of_bounded_cached(
            store,
            [rev.clone()],
            &discovered.excluded_revs,
            &mut discovered.changes,
        )?;
        ancestors_by_branch.push((name, rev, ancestors));
    }

    let ordered_pairs = order_stack_topologically(&ancestors_by_branch, trunk);
    let ref_oids = git.map(|g| collect_branch_ref_oids(g, None));
    let mut entries = Vec::with_capacity(ordered_pairs.len());
    for (head_ref, base_ref, revision) in ordered_pairs {
        let change = load_change_cached(store, &revision, &mut discovered.changes)?;
        let description = String::from_utf8_lossy(&change.description).into_owned();
        let git_head = ref_oids
            .as_ref()
            .and_then(|oids| oids.local_oid(&head_ref).map(str::to_owned));
        entries.push(StackEntry {
            head_ref,
            base_ref,
            revision,
            description,
            git_head,
        });
    }
    Ok(entries)
}

/// Pure topological ordering helper: given `(branch_name, revision, ancestor_set)`
/// items and `trunk`, returns `(head_ref, base_ref, revision)` in bottom-to-top order.
pub(super) fn order_stack_topologically(
    items: &[(String, ObjectId, HashSet<ObjectId>)],
    trunk: &str,
) -> Vec<(String, String, ObjectId)> {
    // Count how many *other* stack branch revisions are strict ancestors of each branch.
    let mut scored: Vec<(usize, usize)> = items
        .iter()
        .enumerate()
        .map(|(idx, (_, rev, anc))| {
            let depth = items
                .iter()
                .enumerate()
                .filter(|(other_idx, (_, other_rev, _))| {
                    *other_idx != idx && other_rev != rev && anc.contains(other_rev)
                })
                .count();
            (depth, idx)
        })
        .collect();

    scored.sort_by(|(d1, i1), (d2, i2)| {
        let n1 = items.get(*i1).map(|x| x.0.as_str()).unwrap_or_default();
        let n2 = items.get(*i2).map(|x| x.0.as_str()).unwrap_or_default();
        d1.cmp(d2).then_with(|| n1.cmp(n2))
    });

    let mut out = Vec::with_capacity(scored.len());
    for (depth, idx) in &scored {
        let Some((head_ref, rev, anc)) = items.get(*idx) else {
            continue;
        };
        // Find the deepest earlier stack branch whose revision is a strict ancestor of `rev`.
        let parent_branch = scored
            .iter()
            .filter(|(other_depth, other_idx)| {
                if other_depth >= depth || other_idx == idx {
                    return false;
                }
                items
                    .get(*other_idx)
                    .is_some_and(|(_, other_rev, _)| other_rev != rev && anc.contains(other_rev))
            })
            .max_by_key(|(other_depth, _)| *other_depth)
            .and_then(|(_, other_idx)| items.get(*other_idx).map(|x| x.0.as_str()));

        let base_ref = parent_branch.unwrap_or(trunk).to_owned();
        out.push((head_ref.clone(), base_ref, rev.clone()));
    }
    out
}

/// Looks up a local Ordinality branch's tip revision and description.
pub fn branch_revision_and_description(
    repo: &Repo,
    idx: &OpIndex,
    branch: &str,
) -> Result<(Option<ObjectId>, String), CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok((None, String::new()));
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let rev = view
        .branches()
        .iter()
        .find(|(name, _)| name.as_slice() == branch.as_bytes())
        .map(|(_, rev)| rev.clone());
    let Some(rev) = rev else {
        return Ok((None, String::new()));
    };
    let change = Change::decode(&repo.store().get(&rev)?).map_err(KernelError::from)?;
    let desc = String::from_utf8_lossy(&change.description).into_owned();
    Ok((Some(rev), desc))
}

/// Resolves `refs/heads/<branch>` in the colocated Git repository, if present.
pub fn git_rev_parse_head(git: &Git, branch: &str) -> Option<String> {
    let local_ref = format!("refs/heads/{branch}");
    let out = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(local_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    std::str::from_utf8(&out)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

pub(super) fn split_description(description: &str, fallback_title: &str) -> (String, String) {
    let trimmed = description.trim();
    if trimmed.is_empty() {
        return (fallback_title.to_owned(), String::new());
    }
    let mut lines = trimmed.lines();
    let title = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(fallback_title)
        .to_owned();
    let rest: Vec<&str> = lines.collect();
    let body = rest.join("\n").trim().to_owned();
    (title, body)
}

const STACK_BEGIN_MARKER: &str = "<!-- ord-stack:begin -->";
const STACK_END_MARKER: &str = "<!-- ord-stack:end -->";

/// One entry in a rendered PR/MR stack navigation section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StackLink {
    pub(super) number: u64,
    pub(super) head_ref: String,
    pub(super) base_ref: String,
    pub(super) url: String,
}

/// Renders a deterministic Markdown stack navigation block delimited by HTML comments.
pub(super) fn format_stack_section(links: &[StackLink], current_head: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{STACK_BEGIN_MARKER}");
    let _ = writeln!(out, "### Stack");
    for (idx, link) in links.iter().enumerate() {
        let pos = idx.saturating_add(1);
        let label = if link.number > 0 && !link.url.is_empty() {
            format!("[#{}]({})", link.number, link.url)
        } else if link.number > 0 {
            format!("#{}", link.number)
        } else {
            format!("`{}`", link.head_ref)
        };
        if link.head_ref == current_head {
            let _ = writeln!(
                out,
                "{pos}. **{label} `{}`** <- `{}` (this PR)",
                link.head_ref, link.base_ref
            );
        } else {
            let _ = writeln!(
                out,
                "{pos}. {label} `{}` <- `{}`",
                link.head_ref, link.base_ref
            );
        }
    }
    let _ = write!(out, "{STACK_END_MARKER}");
    out
}

/// Idempotently inserts or replaces the `<!-- ord-stack:begin -->` ... `<!-- ord-stack:end -->`
/// section inside `body`.
pub(super) fn upsert_stack_section(body: &mut String, links: &[StackLink], current_head: &str) {
    let section = format_stack_section(links, current_head);
    if let Some(start) = body.find(STACK_BEGIN_MARKER)
        && let Some(end_rel) = body.get(start..).and_then(|s| s.find(STACK_END_MARKER))
    {
        let end = start
            .saturating_add(end_rel)
            .saturating_add(STACK_END_MARKER.len());
        body.replace_range(start..end, &section);
        return;
    }
    if !body.trim().is_empty() {
        let trimmed = body.trim_end().to_owned();
        *body = trimmed;
        body.push_str("\n\n");
    }
    body.push_str(&section);
}

/// Removes the `<!-- ord-stack:begin -->` ... `<!-- ord-stack:end -->` section
/// from `body` if present, preserving surrounding user text without leaving
/// dangling blank lines.
pub(super) fn remove_stack_section(body: &mut String) {
    let Some(start) = body.find(STACK_BEGIN_MARKER) else {
        return;
    };
    let Some(end_rel) = body.get(start..).and_then(|s| s.find(STACK_END_MARKER)) else {
        return;
    };
    let end = start
        .saturating_add(end_rel)
        .saturating_add(STACK_END_MARKER.len());
    let before = body.get(..start).unwrap_or_default().trim_end();
    let after = body.get(end..).unwrap_or_default().trim_start();
    let rebuilt = match (before.is_empty(), after.is_empty()) {
        (true, true) => String::new(),
        (false, true) => before.to_owned(),
        (true, false) => after.to_owned(),
        (false, false) => format!("{before}\n\n{after}"),
    };
    *body = rebuilt;
}

/// Synchronizes the stack navigation block in `body`: upserts when `links.len() > 1`,
/// or removes any existing stack block when `links.len() <= 1`.
pub(super) fn sync_stack_section(body: &mut String, links: &[StackLink], current_head: &str) {
    if links.len() > 1 {
        upsert_stack_section(body, links, current_head);
    } else {
        remove_stack_section(body);
    }
}

/// Selects the most relevant PR/MR from `find_by_head` results:
/// prefers `OPEN`, then `MERGED`, then highest request number.
pub(super) fn select_best_pr(items: &[ChangeRequestSummary]) -> Option<&ChangeRequestSummary> {
    items
        .iter()
        .filter(|item| item.state.eq_ignore_ascii_case("OPEN"))
        .max_by_key(|item| item.number)
        .or_else(|| {
            items
                .iter()
                .filter(|item| item.state.eq_ignore_ascii_case("MERGED"))
                .max_by_key(|item| item.number)
        })
        .or_else(|| items.iter().max_by_key(|item| item.number))
}

/// Snapshot of one surviving open PR/MR in a stack used to compute combined
/// base-branch retargeting and stack navigation body edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StackPrSnapshot {
    pub(super) number: u64,
    pub(super) head_ref: String,
    /// Desired target/base branch after reparenting.
    pub(super) base_ref: String,
    /// Current target/base branch recorded on the forge.
    pub(super) current_base_ref: String,
    pub(super) url: String,
    /// Current PR/MR body fetched from the forge (`None` if unavailable).
    pub(super) body: Option<String>,
}

/// Planned combined `adapter.edit` operation for one surviving stack PR/MR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StackPrEdit {
    pub(super) number: u64,
    pub(super) head_ref: String,
    pub(super) base_ref: String,
    pub(super) base_changed: bool,
    pub(super) body_changed: bool,
    pub(super) nav_removed: bool,
    pub(super) request: EditChangeRequest,
}

/// Builds deterministic bottom-to-top [`StackLink`] entries from `(number, head_ref, base_ref, url)` tuples.
pub(super) fn build_stack_links<'a, I>(items: I) -> Vec<StackLink>
where
    I: IntoIterator<Item = (u64, &'a str, &'a str, &'a str)>,
{
    items
        .into_iter()
        .map(|(number, head_ref, base_ref, url)| StackLink {
            number,
            head_ref: head_ref.to_owned(),
            base_ref: base_ref.to_owned(),
            url: url.to_owned(),
        })
        .collect()
}

/// Plans combined base-retarget and stack-navigation body edits for surviving
/// open stack PRs/MRs. Skips any PR whose `base_ref` and rendered body are both unchanged.
pub(super) fn plan_stack_nav_edits(items: &[StackPrSnapshot]) -> Vec<StackPrEdit> {
    let links = build_stack_links(items.iter().map(|item| {
        (
            item.number,
            item.head_ref.as_str(),
            item.base_ref.as_str(),
            item.url.as_str(),
        )
    }));
    let nav_removed = links.len() <= 1;

    let mut edits = Vec::new();
    for item in items {
        if item.number == 0 {
            continue;
        }
        let base_changed = item.current_base_ref != item.base_ref;
        let updated_body = item.body.as_deref().and_then(|current_body| {
            let mut desired = current_body.to_owned();
            sync_stack_section(&mut desired, &links, &item.head_ref);
            (desired != current_body).then_some(desired)
        });
        let body_changed = updated_body.is_some();
        if base_changed || body_changed {
            edits.push(StackPrEdit {
                number: item.number,
                head_ref: item.head_ref.clone(),
                base_ref: item.base_ref.clone(),
                base_changed,
                body_changed,
                nav_removed: body_changed && nav_removed,
                request: EditChangeRequest {
                    number: item.number,
                    base_ref: base_changed.then(|| item.base_ref.clone()),
                    body: updated_body,
                    ..EditChangeRequest::default()
                },
            });
        }
    }
    edits
}

/// Planned sync disposition for one branch in a local stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SyncBranchPlan {
    pub(super) head_ref: String,
    pub(super) old_base_ref: String,
    pub(super) new_base_ref: String,
    pub(super) merged: bool,
    pub(super) pr_number: Option<u64>,
    pub(super) pr_base_ref: Option<String>,
}

/// Computes merged/surviving classification and reparented base branches for
/// each branch in a bottom-to-top `stack`.
pub(super) fn compute_sync_plan(
    stack: &[(String, String)],
    forge_state_by_head: &BTreeMap<String, (u64, String, String)>,
    trunk: &str,
) -> Vec<SyncBranchPlan> {
    let mut merged_branches: HashSet<&str> = HashSet::new();
    let mut parent_by_head: BTreeMap<&str, &str> = BTreeMap::new();
    for (head, base) in stack {
        parent_by_head.insert(head.as_str(), base.as_str());
        if let Some((_, state, _)) = forge_state_by_head.get(head)
            && state.eq_ignore_ascii_case("MERGED")
        {
            merged_branches.insert(head.as_str());
        }
    }

    let mut plans = Vec::with_capacity(stack.len());
    for (head, old_base) in stack {
        let merged = merged_branches.contains(head.as_str());
        let mut cursor = old_base.as_str();
        let mut hops = 0usize;
        while merged_branches.contains(cursor) && hops <= stack.len() {
            hops = hops.saturating_add(1);
            cursor = parent_by_head.get(cursor).copied().unwrap_or(trunk);
        }
        let new_base = if merged_branches.contains(cursor) {
            trunk.to_owned()
        } else {
            cursor.to_owned()
        };
        let (pr_number, pr_base_ref) = match forge_state_by_head.get(head) {
            Some((num, _, pr_base)) => (Some(*num), Some(pr_base.clone())),
            None => (None, None),
        };
        plans.push(SyncBranchPlan {
            head_ref: head.clone(),
            old_base_ref: old_base.clone(),
            new_base_ref: new_base,
            merged,
            pr_number,
            pr_base_ref,
        });
    }
    plans
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn fake_id(byte: u8) -> ObjectId {
        ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).unwrap()
    }

    #[test]
    fn orders_three_branch_stack_topologically_with_parent_bases() {
        let r1 = fake_id(1);
        let r2 = fake_id(2);
        let r3 = fake_id(3);

        // Provide branches out of alphabetical & topological order: top, bottom, middle.
        let items = vec![
            (
                "z-top".to_owned(),
                r3.clone(),
                HashSet::from([r1.clone(), r2.clone(), r3.clone()]),
            ),
            (
                "m-mid".to_owned(),
                r2.clone(),
                HashSet::from([r1.clone(), r2.clone()]),
            ),
            ("a-base".to_owned(), r1.clone(), HashSet::from([r1.clone()])),
        ];
        let ordered = order_stack_topologically(&items, "main");
        assert_eq!(ordered.len(), 3);
        assert_eq!(ordered[0].0, "a-base");
        assert_eq!(ordered[0].1, "main");
        assert_eq!(ordered[1].0, "m-mid");
        assert_eq!(ordered[1].1, "a-base");
        assert_eq!(ordered[2].0, "z-top");
        assert_eq!(ordered[2].1, "m-mid");
    }

    #[test]
    fn splits_description_into_title_and_body() {
        assert_eq!(
            split_description("First line\n\nBody paragraph", "feat/x"),
            ("First line".to_owned(), "Body paragraph".to_owned())
        );
        assert_eq!(
            split_description("   ", "feat/x"),
            ("feat/x".to_owned(), String::new())
        );
    }

    #[test]
    fn upserts_stack_navigation_section_idempotently() {
        let links = vec![
            StackLink {
                number: 10,
                head_ref: "feat/base".to_owned(),
                base_ref: "main".to_owned(),
                url: "https://github.com/acme/widgets/pull/10".to_owned(),
            },
            StackLink {
                number: 11,
                head_ref: "feat/top".to_owned(),
                base_ref: "feat/base".to_owned(),
                url: "https://github.com/acme/widgets/pull/11".to_owned(),
            },
        ];
        let mut body = "User description".to_owned();
        upsert_stack_section(&mut body, &links, "feat/top");
        assert!(body.contains("User description"));
        assert!(body.contains("[#10](https://github.com/acme/widgets/pull/10)"));
        assert!(body.contains("**[#11](https://github.com/acme/widgets/pull/11) `feat/top`**"));
        let once = body.clone();
        upsert_stack_section(&mut body, &links, "feat/top");
        assert_eq!(body, once, "second upsert must be idempotent");
    }

    #[test]
    fn computes_sync_plan_reparenting_children_past_merged_ancestors() {
        let stack = vec![
            ("feat/one".to_owned(), "main".to_owned()),
            ("feat/two".to_owned(), "feat/one".to_owned()),
            ("feat/three".to_owned(), "feat/two".to_owned()),
        ];
        let mut states = BTreeMap::new();
        states.insert(
            "feat/one".to_owned(),
            (10, "MERGED".to_owned(), "main".to_owned()),
        );
        states.insert(
            "feat/two".to_owned(),
            (11, "OPEN".to_owned(), "feat/one".to_owned()),
        );
        states.insert(
            "feat/three".to_owned(),
            (12, "OPEN".to_owned(), "feat/two".to_owned()),
        );
        let plan = compute_sync_plan(&stack, &states, "main");
        assert!(plan[0].merged);
        assert!(!plan[1].merged);
        assert_eq!(plan[1].new_base_ref, "main");
        assert!(!plan[2].merged);
        assert_eq!(plan[2].new_base_ref, "feat/two");
    }
}
