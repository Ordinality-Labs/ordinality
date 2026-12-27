//! Shared Git remote, upstream-tracking, and stack-branch discovery helpers
//! used by `ord git`, `ord branch`, `ord status`, `ord pr`, and multi-forge
//! remote detection.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig, RefStorage};
use crate::git::mapping::Mapping;
use crate::git::objects::CatFile;
use crate::git::refs::{self, GitState, HeadLink};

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

/// Maximum number of commits visited during an in-process ancestry walk before
/// falling back to `git merge-base --is-ancestor`.
const MAX_ANCESTRY_WALK_NODES: usize = 4096;

/// Request-scoped cache of Git configuration, `HEAD`, managed refs, remote
/// trunk refs, and in-process commit reader for remote and stack discovery.
#[derive(Debug)]
pub struct RemoteContext {
    git: Git,
    config: GitConfig,
    head_link: OnceCell<Option<HeadLink>>,
    git_state: OnceCell<GitState>,
    remote_trunks: RefCell<BTreeMap<String, Option<String>>>,
    cat_file: RefCell<Option<CatFile>>,
}

impl RemoteContext {
    /// Loads a [`RemoteContext`] for `repo`, respecting its lock mode so
    /// [`LockMode::Read`] callers never write `.ord/git/config-cache`.
    pub fn load(repo: &Repo, command: &str) -> Result<Self, CliError> {
        let found = if repo.lock_mode() == LockMode::Read {
            config::find_and_read_read_only(repo)?
        } else {
            config::find_and_read(repo)?
        };
        match found {
            FoundGitConfig::Ready(git, cfg) => Ok(Self::from_git_and_config(git, *cfg)),
            FoundGitConfig::Unavailable(reason) => Err(CliError::Git {
                command: command.to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            }),
        }
    }

    /// Constructs a [`RemoteContext`] from an already-resolved [`Git`] handle
    /// and [`GitConfig`].
    pub fn from_git_and_config(git: Git, config: GitConfig) -> Self {
        Self {
            git,
            config,
            head_link: OnceCell::new(),
            git_state: OnceCell::new(),
            remote_trunks: RefCell::new(BTreeMap::new()),
            cat_file: RefCell::new(None),
        }
    }

    /// Returns the underlying [`Git`] binary handle.
    pub fn git(&self) -> &Git {
        &self.git
    }

    /// Returns the currently attached local Git branch name (`refs/heads/<name>`), if any.
    pub fn current_attached_branch(&self) -> Option<String> {
        let link = self.head_link.get_or_init(|| {
            refs::head::read_head_link(self.git.git_dir(), &self.config, &self.git).ok()
        });
        let HeadLink::Symbolic(target) = link.as_ref()? else {
            return None;
        };
        let full = std::str::from_utf8(target).ok()?.trim();
        full.strip_prefix("refs/heads/").map(str::to_owned)
    }

    /// Resolves the target Git remote for pushing, pulling, or forge detection.
    pub fn resolve_push_remote(
        &self,
        explicit: Option<&str>,
        current_branch: Option<&str>,
    ) -> Result<String, CliError> {
        if let Some(remote) = explicit {
            return Ok(remote.to_owned());
        }
        if let Some(branch) = current_branch
            && let Some(raw) = self.config.branch_remotes.get(branch.as_bytes())
            && let Ok(text) = std::str::from_utf8(raw)
        {
            let remote = text.trim();
            if !remote.is_empty() {
                return Ok(remote.to_owned());
            }
        }
        if self.config.remote_urls.contains_key(b"origin".as_slice()) {
            return Ok("origin".to_owned());
        }
        if self.config.remote_urls.len() == 1
            && let Some(only) = self.config.remote_urls.keys().next()
            && let Ok(name) = std::str::from_utf8(only)
            && !name.is_empty()
        {
            return Ok(name.to_owned());
        }
        Err(CliError::Git {
            command: "push".to_owned(),
            status: None,
            stderr: "no default Git remote found; pass a remote name explicitly".to_owned(),
        })
    }

    /// Resolves the upstream branch name for `current_branch` from
    /// `branch.<name>.merge` (stripping `refs/heads/`), falling back to
    /// `current_branch`.
    pub fn resolve_upstream_branch(&self, current_branch: &str, explicit: Option<&str>) -> String {
        if let Some(branch) = explicit {
            return branch.to_owned();
        }
        if let Some(raw) = self.config.branch_merges.get(current_branch.as_bytes())
            && let Ok(text) = std::str::from_utf8(raw)
        {
            let trimmed = text.trim();
            if let Some(branch) = trimmed.strip_prefix("refs/heads/") {
                if !branch.is_empty() {
                    return branch.to_owned();
                }
            } else if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        current_branch.to_owned()
    }

    /// Resolves the URL of `remote`, reusing cached `remote.<name>.url` when
    /// no `url.<base>.insteadOf` rules are configured and falling back to
    /// `git remote get-url` otherwise.
    pub fn remote_url(&self, remote: &str) -> Result<String, CliError> {
        if !self.config.has_url_instead_of
            && let Some(raw) = self.config.remote_urls.get(remote.as_bytes())
        {
            let url = std::str::from_utf8(raw)
                .map_err(|_| CliError::Forge(format!("remote '{remote}' URL is not valid UTF-8")))?
                .trim();
            return Ok(url.to_owned());
        }
        let url_bytes = self.git.run(
            &[
                OsStr::new("remote"),
                OsStr::new("get-url"),
                OsStr::new(remote),
            ],
            b"",
        )?;
        let url = std::str::from_utf8(&url_bytes)
            .map_err(|_| CliError::Forge(format!("remote '{remote}' URL is not valid UTF-8")))?
            .trim();
        Ok(url.to_owned())
    }

    /// Resolves the default trunk branch name for `remote` via
    /// `refs/remotes/<remote>/HEAD`, caching the result for this context.
    pub fn resolve_remote_trunk(&self, remote: &str) -> Option<String> {
        if let Some(cached) = self.remote_trunks.borrow().get(remote) {
            return cached.clone();
        }
        let resolved = match self.config.ref_storage {
            RefStorage::Files => read_files_remote_trunk(self.git.common_dir(), remote),
            RefStorage::Reftable => read_reftable_remote_trunk(&self.git, remote),
        };
        self.remote_trunks
            .borrow_mut()
            .insert(remote.to_owned(), resolved.clone());
        resolved
    }

    /// Loads managed Git refs at most once for this context via
    /// [`refs::read_state_with_mapping`].
    fn git_state(&self, mapping: Option<&Mapping>) -> Result<&GitState, CliError> {
        if let Some(state) = self.git_state.get() {
            return Ok(state);
        }
        let state =
            refs::read_state_with_mapping(self.git.git_dir(), &self.config, &self.git, mapping)?;
        let _ = self.git_state.set(state);
        self.git_state
            .get()
            .ok_or(CliError::GitData("Git ref state unavailable"))
    }

    /// Returns the lowercase hex commit OID of `refs/heads/<branch>` from the
    /// cached ref snapshot, if present.
    pub fn branch_head_hex(
        &self,
        branch: &str,
        mapping: Option<&Mapping>,
    ) -> Result<Option<String>, CliError> {
        let state = self.git_state(mapping)?;
        let local_ref = format!("refs/heads/{branch}");
        Ok(state
            .refs
            .get(local_ref.as_bytes())
            .map(|id| hex::encode(id.bytes())))
    }

    /// Returns `true` when `ref_name` exists in the cached managed Git ref
    /// snapshot.
    pub fn has_ref(&self, ref_name: &str) -> bool {
        self.git_state(None)
            .is_ok_and(|state| state.refs.contains_key(ref_name.as_bytes()))
    }

    fn is_ancestor(
        &self,
        ancestor: &GitId,
        descendant: &GitId,
        local_ref: &str,
        remote_ref: &str,
    ) -> bool {
        if ancestor == descendant {
            return true;
        }
        match self.check_ancestor_in_process(ancestor, descendant) {
            AncestryCheck::IsAncestor => true,
            AncestryCheck::NotAncestor => false,
            AncestryCheck::Fallback => self
                .git
                .run(
                    &[
                        OsStr::new("merge-base"),
                        OsStr::new("--is-ancestor"),
                        OsStr::new(local_ref),
                        OsStr::new(remote_ref),
                    ],
                    b"",
                )
                .is_ok(),
        }
    }

    fn check_ancestor_in_process(&self, ancestor: &GitId, descendant: &GitId) -> AncestryCheck {
        // Shallow clones truncate history at boundary commits listed in
        // `.git/shallow`; fall back to Git so graft semantics stay exact.
        let shallow_path = self.git.common_dir().join("shallow");
        if fs::metadata(&shallow_path).is_ok_and(|meta| meta.len() > 0) {
            return AncestryCheck::Fallback;
        }

        let mut cat_file_slot = self.cat_file.borrow_mut();
        let cat_file = match cat_file_slot.as_mut() {
            Some(reader) => reader,
            None => match CatFile::start_with_config(&self.git, &self.config) {
                Ok(reader) => cat_file_slot.insert(reader),
                Err(_) => return AncestryCheck::Fallback,
            },
        };
        if !cat_file.allow_in_process() {
            return AncestryCheck::Fallback;
        }

        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(descendant.clone());

        while let Some(current) = queue.pop_front() {
            if !visited.insert(current.clone()) {
                continue;
            }
            if visited.len() > MAX_ANCESTRY_WALK_NODES {
                return AncestryCheck::Fallback;
            }
            let Some((GitObjectType::Commit, body)) = cat_file.read_in_process(&current) else {
                return AncestryCheck::Fallback;
            };
            let Ok(parsed) = parse_commit_body(current.format(), &body) else {
                return AncestryCheck::Fallback;
            };
            for parent in parsed.parents {
                if &parent == ancestor {
                    return AncestryCheck::IsAncestor;
                }
                if !visited.contains(&parent) {
                    queue.push_back(parent);
                }
            }
        }
        AncestryCheck::NotAncestor
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AncestryCheck {
    IsAncestor,
    NotAncestor,
    Fallback,
}

fn read_files_remote_trunk(common_dir: &Path, remote: &str) -> Option<String> {
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    if !refs::valid_ref_name(head_ref.as_bytes()) {
        return None;
    }
    let mut path = common_dir.to_path_buf();
    for component in head_ref.split('/') {
        path.push(component);
    }
    match read_bounded(&path, refs::MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            let HeadLink::Symbolic(target) = refs::head::parse_head_file(&data).ok()? else {
                return None;
            };
            let full = std::str::from_utf8(&target).ok()?.trim();
            let prefix = format!("refs/remotes/{remote}/");
            full.strip_prefix(&prefix)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        }
        Ok(BoundedFile::NotFound) => {
            // `packed-refs` only stores direct OIDs (never symbolic refs), so
            // an absent loose file means `refs/remotes/<remote>/HEAD` is not a
            // symbolic ref.
            None
        }
        _ => None,
    }
}

fn read_reftable_remote_trunk(git: &Git, remote: &str) -> Option<String> {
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

fn ancestors_of_parents(repo: &Repo, roots: Vec<ObjectId>) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut work = roots;
    while let Some(id) = work.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let change = Change::decode(&repo.store().get(&id)?).map_err(KernelError::from)?;
        work.extend(change.parents);
    }
    Ok(visited)
}

fn reachable_children_from_view(
    repo: &Repo,
    view: &View,
) -> Result<HashMap<ObjectId, Vec<ObjectId>>, CliError> {
    let mut seeds: Vec<ObjectId> = Vec::new();
    seeds.push(view.working_copy.clone());
    seeds.extend(view.branches().iter().map(|(_, id)| id.clone()));
    seeds.extend(view.tags().iter().map(|(_, id)| id.clone()));
    seeds.extend(view.workspaces().iter().map(|(_, id)| id.clone()));
    let all = ancestors_of_parents(repo, seeds)?;
    let mut children: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for rev in &all {
        let change = Change::decode(&repo.store().get(rev)?).map_err(KernelError::from)?;
        for parent in change.parents {
            children.entry(parent).or_default().push(rev.clone());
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

/// Filters an already bottom-up-ordered list of `(branch_name, revision)` stack
/// entries down to those that need export or push to `remote`, preserving the
/// input topological order.
pub fn filter_pushable_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    remote_ctx: &RemoteContext,
    remote: &str,
    ordered_branches: &[(String, ObjectId)],
) -> Result<Vec<String>, CliError> {
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let git_state = remote_ctx.git_state(Some(&mapping))?;
    let mut branches = Vec::new();
    for (branch, rev) in ordered_branches {
        let local_ref = format!("refs/heads/{branch}");
        let exported_id = mapping.git_for_revision(rev);
        let local_head_id = git_state.refs.get(local_ref.as_bytes());
        let needs_export = match (exported_id, local_head_id) {
            (Some(expected), Some(actual)) => expected != actual,
            _ => true,
        };
        if !needs_export && let Some(local_id) = local_head_id {
            let remote_ref = format!("refs/remotes/{remote}/{branch}");
            // Skip branches that are already equal to or behind their remote-tracking ref.
            if let Some(remote_id) = git_state.refs.get(remote_ref.as_bytes())
                && remote_ctx.is_ancestor(local_id, remote_id, &local_ref, &remote_ref)
            {
                continue;
            }
        }
        branches.push(branch.clone());
    }
    Ok(branches)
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
    remote_ctx: &RemoteContext,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let active_wc = repo.workspace_working_copy(&view)?;
    let wc = Change::decode(&repo.store().get(active_wc)?).map_err(KernelError::from)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let remote_trunk = remote_ctx.resolve_remote_trunk(remote);
    let trunk_revs = collect_trunk_revs(&view, &mapping, remote, remote_trunk.as_deref());

    let wc_ancestors = ancestors_of_parents(repo, wc.parents.clone())?;
    let trunk_ancestors = if trunk_revs.is_empty() {
        HashSet::new()
    } else {
        ancestors_of_parents(repo, trunk_revs.clone())?
    };
    let children = reachable_children_from_view(repo, &view)?;
    let descendants = descendants_from_children(wc.parents.iter().cloned(), &children);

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
        if !include_trunk && is_excluded_trunk(branch, remote_trunk.as_deref()) {
            continue;
        }
        raw_branches.push((branch.to_owned(), rev.clone()));
    }
    if raw_branches.is_empty() {
        return Ok(Vec::new());
    }

    // Order bottom-up from trunk to tips by counting strict ancestor stack
    // branches for each candidate, with alphabetical tie-breaking.
    let mut ancestors_by_branch: Vec<(String, ObjectId, HashSet<ObjectId>)> =
        Vec::with_capacity(raw_branches.len());
    for (name, rev) in raw_branches {
        let anc = ancestors_of_parents(repo, vec![rev.clone()])?;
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

    filter_pushable_stack_branches(repo, idx, remote_ctx, remote, &ordered)
}

fn branch_needs_export(
    mapping: &crate::git::mapping::Mapping,
    git_state: &GitState,
    branch: &str,
    rev: &ObjectId,
) -> bool {
    let local_ref = format!("refs/heads/{branch}");
    let exported_id = mapping.git_for_revision(rev);
    let local_head_id = git_state.refs.get(local_ref.as_bytes());
    match (exported_id, local_head_id) {
        (Some(expected), Some(actual)) => expected != actual,
        _ => true,
    }
}

/// Returns the subset of `branches` whose Ordinality `View` revision has not
/// yet been exported to the corresponding local Git `refs/heads/<branch>`.
pub fn branches_needing_export(
    repo: &Repo,
    idx: &OpIndex,
    remote_ctx: &RemoteContext,
    branches: &[String],
) -> Result<Vec<String>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let mapping = crate::git::mapping::load_read_only(repo, idx)?;
    let git_state = remote_ctx.git_state(Some(&mapping))?;
    let mut stale = Vec::new();
    for branch in branches {
        if let Some(rev) = view.branch(branch.as_bytes())
            && branch_needs_export(&mapping, git_state, branch, rev)
        {
            stale.push(branch.clone());
        }
    }
    Ok(stale)
}
