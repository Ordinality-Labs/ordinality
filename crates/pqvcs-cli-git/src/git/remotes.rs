//! Shared Git remote, upstream-tracking, and stack-branch discovery helpers
//! used by `ord git`, `ord branch`, `ord status`, `ord pr`, and multi-forge
//! remote detection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::git::binary::Git;
use crate::git::mapping::Mapping;

mod local_read;
mod tracking;
mod tracking_history;
mod upstream;
pub use self::tracking::{
    clear_branch_upstream, read_branch_tracking_config, rename_branch_tracking_config,
    restore_branch_tracking_config, set_branch_upstream, validate_upstream, BranchTrackingConfig,
    ResolvedUpstream,
};
pub use self::tracking_history::{
    history_path as tracking_history_path, lookup_tracking_transitions,
    record_tracking_transitions, set_and_record_branch_upstream, BranchTrackingTransition,
};
pub use self::upstream::{observe_all_upstreams_in_process, observe_branch_upstream};

/// Upstream tracking status for a local Git branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchUpstream {
    /// Upstream ref name with `refs/remotes/` or `refs/heads/` stripped.
    pub name: Vec<u8>,
    /// Full upstream ref name as reported by Git (e.g. `refs/remotes/origin/main`).
    pub full_ref: Vec<u8>,
    /// Commits reachable from the local branch but not upstream.
    pub ahead: u64,
    /// Commits reachable from upstream but not the local branch.
    pub behind: u64,
    /// Whether the configured upstream remote-tracking ref no longer exists locally (`[gone]`).
    pub gone: bool,
}

/// Returns `true` when `<git_dir>/config` may contain branch upstream tracking
/// configuration (`[branch ...]` and `merge`).
///
/// When `<git_dir>/config` is readable and lacks either marker, returns `false`
/// so callers (`ord status`, `ord branch list`) can preserve their
/// zero-child-process fast path. Returns `true` when the config file is absent
/// or unreadable so linked worktrees and unusual layouts fall through to Git.
pub fn has_configured_branch_upstream(git_dir: &Path) -> bool {
    if let Ok(BoundedFile::Bytes(cfg)) =
        read_bounded(&git_dir.join("config"), crate::git::MAX_GIT_CONFIG_BYTES)
    {
        let lower = cfg.to_ascii_lowercase();
        let has_branch_section = lower.windows(b"[branch ".len()).any(|w| w == b"[branch ");
        let has_merge_key = lower.windows(b"merge".len()).any(|w| w == b"merge");
        if !has_branch_section || !has_merge_key {
            return false;
        }
    }
    true
}

/// Parses Git's `%(upstream:track,nobracket)` field (under `LC_ALL=C`) into
/// `(ahead, behind, gone)`.
pub fn parse_upstream_track(track: &str) -> (u64, u64, bool) {
    let trimmed = track.trim();
    if trimmed.is_empty() {
        return (0, 0, false);
    }
    if trimmed == "gone" {
        return (0, 0, true);
    }
    let mut ahead = 0u64;
    let mut behind = 0u64;
    for part in trimmed.split(',') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("ahead ") {
            if let Ok(n) = rest.trim().parse::<u64>() {
                ahead = n;
            }
        } else if let Some(rest) = part.strip_prefix("behind ")
            && let Ok(n) = rest.trim().parse::<u64>()
        {
            behind = n;
        }
    }
    (ahead, behind, false)
}

/// Queries upstream tracking information for all local Git branches in a single
/// `git for-each-ref` call.
///
/// Preserves the zero-child-process fast path when `.git/config` has no
/// `[branch ...]` tracking sections configured.
///
/// Returns a map keyed by local branch name (`refs/heads/` stripped).
pub fn observe_all_upstreams(git: &Git) -> HashMap<Vec<u8>, BranchUpstream> {
    if !has_configured_branch_upstream(git.common_dir()) {
        return HashMap::new();
    }
    let Ok(out) = git.run(
        &[
            OsStr::new("for-each-ref"),
            OsStr::new("--format=%(refname)%00%(upstream)%00%(upstream:track,nobracket)"),
            OsStr::new("refs/heads"),
        ],
        b"",
    ) else {
        return HashMap::new();
    };
    parse_for_each_ref_upstreams(&out)
}

pub(super) fn parse_for_each_ref_upstreams(out: &[u8]) -> HashMap<Vec<u8>, BranchUpstream> {
    let mut result = HashMap::new();
    for line in out.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut fields = line.splitn(3, |&b| b == 0);
        let Some(full_local) = fields.next() else {
            continue;
        };
        let Some(upstream_ref) = fields.next() else {
            continue;
        };
        let track_bytes = fields.next().unwrap_or_default();
        if upstream_ref.is_empty() {
            continue;
        }
        let Some(branch_name) = full_local.strip_prefix(b"refs/heads/") else {
            continue;
        };
        if branch_name.is_empty() {
            continue;
        }
        let display_name = upstream_ref
            .strip_prefix(b"refs/remotes/")
            .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
            .unwrap_or(upstream_ref)
            .to_vec();
        let track_str = std::str::from_utf8(track_bytes).unwrap_or("");
        let (ahead, behind, gone) = parse_upstream_track(track_str);
        result.insert(
            branch_name.to_vec(),
            BranchUpstream {
                name: display_name,
                full_ref: upstream_ref.to_vec(),
                ahead,
                behind,
                gone,
            },
        );
    }
    result
}

fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    cache: &'a mut HashMap<ObjectId, Change>,
) -> Result<&'a Change, CliError> {
    use std::collections::hash_map::Entry;
    match cache.entry(id.clone()) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let change = Change::decode(&store.get(id)?).map_err(KernelError::from)?;
            Ok(entry.insert(change))
        }
    }
}

fn ancestors_of_parents(
    store: &dyn ObjectStore,
    roots: Vec<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut work = roots;
    while let Some(id) = work.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let parents = load_change_cached(store, &id, cache)?.parents.clone();
        for parent in parents {
            if !visited.contains(&parent) {
                work.push(parent);
            }
        }
    }
    Ok(visited)
}

fn ancestors_in_subgraph(
    store: &dyn ObjectStore,
    roots: Vec<ObjectId>,
    allowed: &HashSet<ObjectId>,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut work = roots;
    while let Some(id) = work.pop() {
        if !allowed.contains(&id) || !visited.insert(id.clone()) {
            continue;
        }
        let parents = load_change_cached(store, &id, cache)?.parents.clone();
        for parent in parents {
            if allowed.contains(&parent) && !visited.contains(&parent) {
                work.push(parent);
            }
        }
    }
    Ok(visited)
}

fn reachable_children_from_view(
    store: &dyn ObjectStore,
    view: &View,
    cache: &mut HashMap<ObjectId, Change>,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let mut seeds: Vec<ObjectId> = Vec::new();
    seeds.extend(view.all_working_copies().map(|(_, id)| id.clone()));
    seeds.extend(view.branches().iter().map(|(_, id)| id.clone()));
    seeds.extend(view.tags().iter().map(|(_, id)| id.clone()));
    let all = ancestors_of_parents(store, seeds, cache)?;
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &all {
        if let Some(change) = cache.get(rev) {
            for parent in &change.parents {
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(rev.clone());
            }
        } else {
            let parents = load_change_cached(store, rev, cache)?.parents.clone();
            for parent in parents {
                children.entry(parent).or_default().push(rev.clone());
            }
        }
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| a.digest().cmp(b.digest()));
        list.dedup();
    }
    Ok(children)
}

fn descendants_from_children(
    seeds: impl IntoIterator<Item = ObjectId>,
    children: &HashMap<ObjectId, Vec<ObjectId>>,
) -> HashSet<ObjectId> {
    let mut out = HashSet::new();
    let mut queue: VecDeque<ObjectId> = seeds.into_iter().collect();
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children.get(&cur) {
            for kid in kids {
                if out.insert(kid.clone()) {
                    queue.push_back(kid.clone());
                }
            }
        }
    }
    out
}

/// Collects trunk revision IDs (both local trunk branches and remote-tracking
/// trunk refs) so stack discovery can stop cleanly at trunk.
pub fn collect_trunk_revs(
    view: &View,
    mapping: &Mapping,
    remote: &str,
    remote_trunk: Option<&str>,
) -> Vec<ObjectId> {
    let mut revs = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if let Ok(name) = std::str::from_utf8(name_bytes)
            && is_excluded_trunk(name, remote_trunk)
            && !revs.contains(rev)
        {
            revs.push(rev.clone());
        }
    }
    let trunk_candidates: Vec<&str> = match remote_trunk {
        Some(trunk) => vec![trunk],
        None => vec!["main", "master"],
    };
    for trunk in trunk_candidates {
        let remote_ref = format!("{remote}/{trunk}");
        if let Some(rev) = mapping.remote_branches().get(remote_ref.as_bytes())
            && !revs.contains(rev)
        {
            revs.push(rev.clone());
        }
    }
    revs
}

/// Resolved local (`refs/heads/<branch>`) and optional remote-tracking
/// (`refs/remotes/<remote>/<branch>`) commit OIDs collected in a single
/// `git for-each-ref` invocation.
#[derive(Debug, Default, Clone)]
pub struct BranchRefOids {
    local: HashMap<String, String>,
    remote: HashMap<String, String>,
}

impl BranchRefOids {
    /// Returns the lowercase hex commit OID of `refs/heads/<branch>`, if present.
    pub fn local_oid(&self, branch: &str) -> Option<&str> {
        self.local.get(branch).map(String::as_str)
    }

    /// Returns the lowercase hex commit OID of `refs/remotes/<remote>/<branch>`, if present.
    pub(crate) fn remote_oid(&self, branch: &str) -> Option<&str> {
        self.remote.get(branch).map(String::as_str)
    }
}

/// Resolves all `refs/heads/*` (and, when `remote` is `Some`,
/// `refs/remotes/<remote>/*`) commit OIDs, reading `RefStorage::Files` refs
/// in-process and falling back to `git for-each-ref` on reftable or unreadable refs.
pub fn collect_branch_ref_oids(git: &Git, remote: Option<&str>) -> BranchRefOids {
    if let Some(fast) = local_read::collect_branch_ref_oids_in_process(git, remote) {
        return fast;
    }
    collect_branch_ref_oids_via_git(git, remote)
}

fn collect_branch_ref_oids_via_git(git: &Git, remote: Option<&str>) -> BranchRefOids {
    let remote_ref_dir = remote.map(|r| format!("refs/remotes/{r}"));
    let mut args: Vec<&OsStr> = vec![
        OsStr::new("for-each-ref"),
        OsStr::new("--format=%(refname)%00%(objectname)"),
        OsStr::new("refs/heads"),
    ];
    if let Some(dir) = remote_ref_dir.as_deref() {
        args.push(OsStr::new(dir));
    }
    let Ok(out) = git.run(&args, b"") else {
        return BranchRefOids::default();
    };
    let remote_prefix = remote.map(|r| format!("refs/remotes/{r}/"));
    let mut result = BranchRefOids::default();
    for line in out.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut fields = line.splitn(2, |&b| b == 0);
        let Some(refname_bytes) = fields.next() else {
            continue;
        };
        let Some(oid_bytes) = fields.next() else {
            continue;
        };
        let Ok(refname) = std::str::from_utf8(refname_bytes) else {
            continue;
        };
        let Ok(oid_raw) = std::str::from_utf8(oid_bytes) else {
            continue;
        };
        let oid = oid_raw.trim().to_ascii_lowercase();
        if oid.is_empty() {
            continue;
        }
        if let Some(branch) = refname.strip_prefix("refs/heads/") {
            if !branch.is_empty() {
                result.local.insert(branch.to_owned(), oid);
            }
        } else if let Some(prefix) = remote_prefix.as_deref()
            && let Some(branch) = refname.strip_prefix(prefix)
            && !branch.is_empty()
        {
            result.remote.insert(branch.to_owned(), oid);
        }
    }
    result
}

/// Filters an already bottom-up-ordered list of `(branch_name, revision)` stack
/// entries down to those that need export or push to `remote`, preserving the
/// input topological order.
pub fn filter_pushable_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    ordered_branches: &[(String, ObjectId)],
) -> Result<Vec<String>, CliError> {
    if ordered_branches.is_empty() {
        return Ok(Vec::new());
    }
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let ref_oids = collect_branch_ref_oids(git, Some(remote));
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let mut branches = Vec::new();
    for (branch, rev) in ordered_branches {
        let exported_hex = mapping
            .git_for_revision(rev)
            .map(|git_id| hex::encode(git_id.bytes()));
        let local_head_hex = ref_oids.local_oid(branch);
        let needs_export = match (exported_hex.as_deref(), local_head_hex) {
            (Some(expected), Some(actual)) => expected != actual,
            _ => true,
        };
        if !needs_export && let Some(remote_head_hex) = ref_oids.remote_oid(branch) {
            // Skip branches that already match their remote-tracking ref without spawning git.
            if local_head_hex == Some(remote_head_hex) {
                continue;
            }
            // Check ancestor relation in-process through the Ordinality commit graph
            // when both local and remote OIDs exist in `Mapping`.
            let in_process_ancestor = local_head_hex
                .and_then(local_read::parse_git_id_hex)
                .and_then(|local_git| mapping.revision_for_git(&local_git))
                .zip(
                    local_read::parse_git_id_hex(remote_head_hex)
                        .and_then(|remote_git| mapping.revision_for_git(&remote_git)),
                )
                .and_then(|(local_rev, remote_rev)| {
                    local_read::is_ancestor_in_ordinality_graph(
                        repo.store(),
                        &mapping,
                        local_rev,
                        remote_rev,
                        &mut change_cache,
                    )
                });
            match in_process_ancestor {
                Some(true) => continue,
                Some(false) => {}
                None => {
                    let local_ref = format!("refs/heads/{branch}");
                    let remote_ref = format!("refs/remotes/{remote}/{branch}");
                    // Skip branches that are strictly behind their remote-tracking ref.
                    if git
                        .run(
                            &[
                                OsStr::new("merge-base"),
                                OsStr::new("--is-ancestor"),
                                OsStr::new(local_ref.as_str()),
                                OsStr::new(remote_ref.as_str()),
                            ],
                            b"",
                        )
                        .is_ok()
                    {
                        continue;
                    }
                }
            }
        }
        branches.push(branch.clone());
    }
    Ok(branches)
}

/// Returns the currently attached local Git branch name (`refs/heads/<name>`), if any.
pub fn current_attached_branch(git: &Git) -> Option<String> {
    if let Some(branch) = local_read::read_current_attached_branch_in_process(git) {
        return branch;
    }
    current_attached_branch_via_git(git)
}

fn current_attached_branch_via_git(git: &Git) -> Option<String> {
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new("HEAD"),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    full.strip_prefix("refs/heads/").map(str::to_owned)
}

/// Resolves the target Git remote for pushing or forge detection.
pub fn resolve_push_remote(
    git: &Git,
    explicit: Option<&str>,
    current_branch: Option<&str>,
) -> Result<String, CliError> {
    if let Some(remote) = explicit {
        return Ok(remote.to_owned());
    }
    if let Some(remote) = local_read::resolve_push_remote_in_process(git, current_branch) {
        return Ok(remote);
    }
    resolve_push_remote_via_git(git, current_branch)
}

fn resolve_push_remote_via_git(
    git: &Git,
    current_branch: Option<&str>,
) -> Result<String, CliError> {
    if let Some(branch) = current_branch {
        let key = format!("branch.{branch}.remote");
        if let Ok(out) = git.run(
            &[
                OsStr::new("config"),
                OsStr::new("--get"),
                OsStr::new(key.as_str()),
            ],
            b"",
        ) && let Ok(text) = std::str::from_utf8(&out)
        {
            let remote = text.trim();
            if !remote.is_empty() {
                return Ok(remote.to_owned());
            }
        }
    }
    let out = git.run(&[OsStr::new("remote")], b"")?;
    let remotes: Vec<&str> = std::str::from_utf8(&out)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if remotes.contains(&"origin") {
        return Ok("origin".to_owned());
    }
    if let [only] = remotes.as_slice() {
        return Ok((*only).to_owned());
    }
    Err(CliError::Git {
        command: "push".to_owned(),
        status: None,
        stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
    })
}

/// Resolves the default trunk branch name for `remote` via `refs/remotes/<remote>/HEAD`.
pub fn resolve_remote_trunk(git: &Git, remote: &str) -> Option<String> {
    if let Some(trunk) = local_read::read_remote_trunk_in_process(git, remote) {
        return trunk;
    }
    resolve_remote_trunk_via_git(git, remote)
}

fn resolve_remote_trunk_via_git(git: &Git, remote: &str) -> Option<String> {
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    let out = git
        .run(
            &[
                OsStr::new("symbolic-ref"),
                OsStr::new("--quiet"),
                OsStr::new(head_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    let full = std::str::from_utf8(&out).ok()?.trim();
    let prefix = format!("refs/remotes/{remote}/");
    full.strip_prefix(&prefix)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Returns `true` when `branch` is the excluded trunk branch (`remote_trunk`, or `main`/`master`).
pub fn is_excluded_trunk(branch: &str, remote_trunk: Option<&str>) -> bool {
    match remote_trunk {
        Some(trunk) => branch == trunk,
        None => matches!(branch, "main" | "master"),
    }
}

/// Collects local stack branches reachable from the working copy (both
/// ancestors above trunk and descendants of the working-copy parents) that
/// need export or push, ordered bottom-up from trunk to tips.
pub fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let active_wc = repo.workspace_working_copy(&view)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = resolve_remote_trunk(git, remote);
    let trunk_revs = collect_trunk_revs(&view, &mapping, remote, remote_trunk.as_deref());
    let ordered = discover_ordered_stack_branches_from_store(
        repo.store(),
        &view,
        active_wc,
        &trunk_revs,
        remote_trunk.as_deref(),
        include_trunk,
    )?;
    if ordered.is_empty() {
        return Ok(Vec::new());
    }

    filter_pushable_stack_branches(repo, idx, git, remote, &ordered)
}

fn discover_ordered_stack_branches_from_store(
    store: &dyn ObjectStore,
    view: &View,
    active_wc: &ObjectId,
    trunk_revs: &[ObjectId],
    remote_trunk: Option<&str>,
    include_trunk: bool,
) -> Result<Vec<(String, ObjectId)>, CliError> {
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let wc_parents = load_change_cached(store, active_wc, &mut change_cache)?
        .parents
        .clone();

    let wc_ancestors = ancestors_of_parents(store, wc_parents.clone(), &mut change_cache)?;
    let trunk_ancestors = if trunk_revs.is_empty() {
        HashSet::new()
    } else {
        ancestors_of_parents(store, trunk_revs.to_vec(), &mut change_cache)?
    };
    let children = reachable_children_from_view(store, view, &mut change_cache)?;
    let descendants = descendants_from_children(wc_parents, &children);

    let excluded_revs: HashSet<ObjectId> = if include_trunk {
        let trunk_tips: HashSet<&ObjectId> = trunk_revs.iter().collect();
        trunk_ancestors
            .into_iter()
            .filter(|id| !trunk_tips.contains(id))
            .collect()
    } else {
        trunk_ancestors
    };

    let mut stack_revs: HashSet<ObjectId> = wc_ancestors
        .into_iter()
        .chain(descendants)
        .filter(|id| !excluded_revs.contains(id))
        .collect();
    stack_revs.remove(active_wc);

    let mut raw_branches: Vec<(String, ObjectId)> = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        if !stack_revs.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if !include_trunk && is_excluded_trunk(branch, remote_trunk) {
            continue;
        }
        raw_branches.push((branch.to_owned(), rev.clone()));
    }
    if raw_branches.is_empty() {
        return Ok(Vec::new());
    }

    // Order bottom-up from trunk to tips by counting strict ancestor stack
    // branches for each candidate within `stack_revs`, with alphabetical tie-breaking.
    let mut ancestors_by_branch: Vec<(String, ObjectId, HashSet<ObjectId>)> =
        Vec::with_capacity(raw_branches.len());
    for (name, rev) in raw_branches {
        let anc = ancestors_in_subgraph(store, vec![rev.clone()], &stack_revs, &mut change_cache)?;
        ancestors_by_branch.push((name, rev, anc));
    }
    let mut scored: Vec<(usize, usize)> = ancestors_by_branch
        .iter()
        .enumerate()
        .map(|(i, (_, rev, anc))| {
            let depth = ancestors_by_branch
                .iter()
                .enumerate()
                .filter(|(j, (_, other_rev, _))| {
                    *j != i && other_rev != rev && anc.contains(other_rev)
                })
                .count();
            (depth, i)
        })
        .collect();
    scored.sort_by(|(d1, i1), (d2, i2)| {
        let n1 = ancestors_by_branch
            .get(*i1)
            .map(|(n, _, _)| n.as_str())
            .unwrap_or_default();
        let n2 = ancestors_by_branch
            .get(*i2)
            .map(|(n, _, _)| n.as_str())
            .unwrap_or_default();
        d1.cmp(d2).then_with(|| n1.cmp(n2))
    });
    let ordered: Vec<(String, ObjectId)> = scored
        .into_iter()
        .filter_map(|(_, i)| {
            ancestors_by_branch
                .get(i)
                .map(|(name, rev, _)| (name.clone(), rev.clone()))
        })
        .collect();
    Ok(ordered)
}

/// Returns the subset of `branches` whose Ordinality `View` revision has not
/// yet been exported to the corresponding local Git `refs/heads/<branch>`.
pub fn branches_needing_export(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    branches: &[String],
) -> Result<Vec<String>, CliError> {
    if branches.is_empty() {
        return Ok(Vec::new());
    }
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let ref_oids = collect_branch_ref_oids(git, None);
    let mut stale = Vec::new();
    for branch in branches {
        if let Some(rev) = view.branch(branch.as_bytes()) {
            let exported_hex = mapping
                .git_for_revision(rev)
                .map(|git_id| hex::encode(git_id.bytes()));
            let local_head_hex = ref_oids.local_oid(branch);
            let needs_export = match (exported_hex.as_deref(), local_head_hex) {
                (Some(expected), Some(actual)) => expected != actual,
                _ => true,
            };
            if needs_export {
                stale.push(branch.clone());
            }
        }
    }
    Ok(stale)
}

#[cfg(test)]
mod tests;
