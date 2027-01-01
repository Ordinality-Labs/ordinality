//! In-process upstream tracking resolution (single-branch and batch) with
//! bounded commit graph traversal and batched `git for-each-ref` fallback.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType};

use crate::git::binary::Git;
use crate::git::config::{GitConfig, RefStorage};
use crate::git::objects::CatFile;
use crate::git::refs;
use crate::git::refs::{is_managed_ref_name, GitState};

use super::{parse_for_each_ref_upstreams, parse_upstream_track, BranchUpstream};

const FLAG_LOCAL: u8 = 1;
const FLAG_UPSTREAM: u8 = 2;
const FLAG_COMMON: u8 = FLAG_LOCAL | FLAG_UPSTREAM;
const MAX_COMMIT_VISITS: usize = 1024;
const COMMON_SLOP: usize = 5;
const MAX_FALLBACK_REF_ARGS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitHeapEntry {
    time: u64,
    id: GitId,
}

impl Ord for CommitHeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.id.bytes().cmp(other.id.bytes()))
    }
}

impl PartialOrd for CommitHeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Resolves upstream tracking status for a single local Git branch (`branch`
/// without `refs/heads/`) using cached Git config, loaded refs, and in-process
/// commit reads.
///
/// Returns `None` immediately without spawning Git when `branch` lacks a
/// configured `remote` or `merge` in `config`. Falls back to a single-branch
/// `git for-each-ref` query for unsupported layouts, exotic refspecs,
/// replacement refs, missing objects, or deep commit divergences.
pub fn observe_branch_upstream(
    git: &Git,
    config: &GitConfig,
    state: &GitState,
    branch: &[u8],
) -> Option<BranchUpstream> {
    let remote = config.branch_remotes.get(branch)?;
    let merge = config.branch_merges.get(branch)?;

    if matches!(config.ref_storage, RefStorage::Reftable) {
        return observe_branch_upstream_via_git(git, branch);
    }

    let Some(upstream_ref) = resolve_upstream_ref(remote, merge, config) else {
        return observe_branch_upstream_via_git(git, branch);
    };
    if !is_managed_ref_name(&upstream_ref) {
        return observe_branch_upstream_via_git(git, branch);
    }

    let mut local_ref = Vec::with_capacity(b"refs/heads/".len().saturating_add(branch.len()));
    local_ref.extend_from_slice(b"refs/heads/");
    local_ref.extend_from_slice(branch);

    let folding = refs::files_name_folding(config);
    let Some(local_oid) = lookup_ref_oid(state, &local_ref, folding) else {
        return observe_branch_upstream_via_git(git, branch);
    };

    let display_name = strip_upstream_prefix(&upstream_ref);
    let Some(upstream_oid) = lookup_ref_oid(state, &upstream_ref, folding) else {
        return Some(BranchUpstream {
            name: display_name,
            full_ref: upstream_ref,
            ahead: 0,
            behind: 0,
            gone: true,
        });
    };

    if local_oid == upstream_oid {
        return Some(BranchUpstream {
            name: display_name,
            full_ref: upstream_ref,
            ahead: 0,
            behind: 0,
            gone: false,
        });
    }

    match compute_ahead_behind_in_process(git, config, local_oid, upstream_oid) {
        Some((ahead, behind)) => Some(BranchUpstream {
            name: display_name,
            full_ref: upstream_ref,
            ahead,
            behind,
            gone: false,
        }),
        None => observe_branch_upstream_via_git(git, branch),
    }
}

enum BatchCatFile {
    Uninitialized,
    Ready(Box<CatFile>),
    Unavailable,
}

impl BatchCatFile {
    fn get_or_init(&mut self, git: &Git, config: &GitConfig) -> Option<&mut CatFile> {
        if matches!(self, Self::Uninitialized) {
            *self = match CatFile::start_with_config(git, config) {
                Ok(cf) if cf.allow_in_process() => Self::Ready(Box::new(cf)),
                _ => Self::Unavailable,
            };
        }
        match self {
            Self::Ready(cf) => Some(cf),
            Self::Uninitialized | Self::Unavailable => None,
        }
    }
}

/// Resolves upstream tracking status for all local Git branches using cached
/// [`GitConfig`], loaded [`GitState`], and in-process commit reads.
///
/// Returns an empty map immediately without spawning Git when
/// `config.branch_remotes` or `config.branch_merges` is empty. Reuses a single
/// lazily initialized [`CatFile`] reader and shared commit-node cache across
/// all diverged branches in the batch, and resolves any branches that fail
/// in-process resolution (`RefStorage::Reftable`, exotic refspecs, replacement
/// refs, clock skew, or deep divergence) in at most one batched
/// `git for-each-ref` call.
///
/// Returns a map keyed by local branch name (`refs/heads/` stripped).
pub fn observe_all_upstreams_in_process(
    git: &Git,
    config: &GitConfig,
    state: &GitState,
) -> HashMap<Vec<u8>, BranchUpstream> {
    if config.branch_remotes.is_empty() || config.branch_merges.is_empty() {
        return HashMap::new();
    }

    let tracked: Vec<(&[u8], &[u8], &[u8])> = config
        .branch_remotes
        .iter()
        .filter_map(|(branch, remote)| {
            let merge = config.branch_merges.get(branch)?;
            Some((branch.as_slice(), remote.as_slice(), merge.as_slice()))
        })
        .collect();
    if tracked.is_empty() {
        return HashMap::new();
    }

    if matches!(config.ref_storage, RefStorage::Reftable) {
        return observe_branches_upstream_via_git(git, &[]);
    }

    let folding = refs::files_name_folding(config);
    let mut result = HashMap::with_capacity(tracked.len());
    let mut fallback_branches: Vec<&[u8]> = Vec::new();
    let mut cat_file = BatchCatFile::Uninitialized;
    let mut nodes: HashMap<GitId, CommitNode> = HashMap::new();
    let mut local_ref = Vec::new();

    for (branch, remote, merge) in tracked {
        let Some(upstream_ref) = resolve_upstream_ref(remote, merge, config) else {
            fallback_branches.push(branch);
            continue;
        };
        if !is_managed_ref_name(&upstream_ref) {
            fallback_branches.push(branch);
            continue;
        }

        local_ref.clear();
        local_ref.extend_from_slice(b"refs/heads/");
        local_ref.extend_from_slice(branch);

        let Some(local_oid) = lookup_ref_oid(state, &local_ref, folding) else {
            // Skip stale `[branch "..."]` config sections whose local ref does
            // not exist, matching `git for-each-ref refs/heads` without spawning Git.
            continue;
        };

        let display_name = strip_upstream_prefix(&upstream_ref);
        let Some(upstream_oid) = lookup_ref_oid(state, &upstream_ref, folding) else {
            result.insert(
                branch.to_vec(),
                BranchUpstream {
                    name: display_name,
                    full_ref: upstream_ref,
                    ahead: 0,
                    behind: 0,
                    gone: true,
                },
            );
            continue;
        };

        if local_oid == upstream_oid {
            result.insert(
                branch.to_vec(),
                BranchUpstream {
                    name: display_name,
                    full_ref: upstream_ref,
                    ahead: 0,
                    behind: 0,
                    gone: false,
                },
            );
            continue;
        }

        let ahead_behind = cat_file.get_or_init(git, config).and_then(|cf| {
            compute_ahead_behind_with_cache(cf, config, &mut nodes, local_oid, upstream_oid)
        });
        match ahead_behind {
            Some((ahead, behind)) => {
                result.insert(
                    branch.to_vec(),
                    BranchUpstream {
                        name: display_name,
                        full_ref: upstream_ref,
                        ahead,
                        behind,
                        gone: false,
                    },
                );
            }
            None => {
                fallback_branches.push(branch);
            }
        }
    }

    if !fallback_branches.is_empty() {
        result.extend(observe_branches_upstream_via_git(git, &fallback_branches));
    }

    result
}

fn strip_upstream_prefix(upstream_ref: &[u8]) -> Vec<u8> {
    upstream_ref
        .strip_prefix(b"refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
        .unwrap_or(upstream_ref)
        .to_vec()
}

fn normalize_merge_ref(merge: &[u8]) -> Vec<u8> {
    if merge.starts_with(b"refs/") {
        merge.to_vec()
    } else {
        let mut out = Vec::with_capacity(b"refs/heads/".len().saturating_add(merge.len()));
        out.extend_from_slice(b"refs/heads/");
        out.extend_from_slice(merge);
        out
    }
}

fn resolve_upstream_ref(remote: &[u8], merge: &[u8], config: &GitConfig) -> Option<Vec<u8>> {
    let normalized_merge = normalize_merge_ref(merge);
    if remote == b"." {
        return Some(normalized_merge);
    }
    let refspecs = config.remote_fetches.get(remote)?;
    if refspecs.is_empty() {
        return None;
    }
    // Negative refspecs (e.g. `^refs/heads/excluded`) are exotic: fall back to Git.
    if refspecs.iter().any(|spec| spec.starts_with(b"^")) {
        return None;
    }
    for spec in refspecs {
        match apply_fetch_refspec(spec, &normalized_merge) {
            RefspecMatch::Matched(mapped) => return Some(mapped),
            RefspecMatch::NoMatch => continue,
            RefspecMatch::Exotic => return None,
        }
    }
    None
}

enum RefspecMatch {
    Matched(Vec<u8>),
    NoMatch,
    Exotic,
}

fn apply_fetch_refspec(spec: &[u8], merge_ref: &[u8]) -> RefspecMatch {
    let body = spec.strip_prefix(b"+").unwrap_or(spec);
    let mut parts = body.split(|&b| b == b':');
    let Some(src) = parts.next() else {
        return RefspecMatch::Exotic;
    };
    let Some(dst) = parts.next() else {
        return RefspecMatch::Exotic;
    };
    if parts.next().is_some() || src.is_empty() || dst.is_empty() {
        return RefspecMatch::Exotic;
    }

    let src_stars = src.iter().filter(|&&b| b == b'*').count();
    let dst_stars = dst.iter().filter(|&&b| b == b'*').count();
    match (src_stars, dst_stars) {
        (0, 0) => {
            if src == merge_ref {
                RefspecMatch::Matched(dst.to_vec())
            } else {
                RefspecMatch::NoMatch
            }
        }
        (1, 1) => {
            let Some(src_star) = src.iter().position(|&b| b == b'*') else {
                return RefspecMatch::Exotic;
            };
            let Some(dst_star) = dst.iter().position(|&b| b == b'*') else {
                return RefspecMatch::Exotic;
            };
            let Some((src_prefix, src_rest)) = src.split_at_checked(src_star) else {
                return RefspecMatch::Exotic;
            };
            let Some(src_suffix) = src_rest.strip_prefix(b"*") else {
                return RefspecMatch::Exotic;
            };
            let Some((dst_prefix, dst_rest)) = dst.split_at_checked(dst_star) else {
                return RefspecMatch::Exotic;
            };
            let Some(dst_suffix) = dst_rest.strip_prefix(b"*") else {
                return RefspecMatch::Exotic;
            };
            let Some(after_prefix) = merge_ref.strip_prefix(src_prefix) else {
                return RefspecMatch::NoMatch;
            };
            let Some(matched) = after_prefix.strip_suffix(src_suffix) else {
                return RefspecMatch::NoMatch;
            };
            let mut out = Vec::with_capacity(
                dst_prefix
                    .len()
                    .saturating_add(matched.len())
                    .saturating_add(dst_suffix.len()),
            );
            out.extend_from_slice(dst_prefix);
            out.extend_from_slice(matched);
            out.extend_from_slice(dst_suffix);
            RefspecMatch::Matched(out)
        }
        _ => RefspecMatch::Exotic,
    }
}

fn lookup_ref_oid<'a>(
    state: &'a GitState,
    ref_name: &[u8],
    folding: NameFolding,
) -> Option<&'a GitId> {
    if let Some(oid) = state.refs.get(ref_name) {
        return Some(oid);
    }
    if folding.any() {
        let target = refs::fold_ref_key(folding, ref_name);
        for (name, oid) in &state.refs {
            if refs::fold_ref_key(folding, name) == target {
                return Some(oid);
            }
        }
    }
    None
}

struct CommitNode {
    time: u64,
    parents: Vec<GitId>,
}

fn load_commit_node(
    cat_file: &mut CatFile,
    config: &GitConfig,
    nodes: &mut HashMap<GitId, CommitNode>,
    id: &GitId,
) -> Option<u64> {
    if let Some(node) = nodes.get(id) {
        return Some(node.time);
    }
    let (kind, body) = cat_file.read_in_process(id)?;
    if kind != GitObjectType::Commit {
        return None;
    }
    let parsed = parse_commit_body(config.object_format, &body).ok()?;
    let time = parsed.committer_time?;
    nodes.insert(
        id.clone(),
        CommitNode {
            time,
            parents: parsed.parents,
        },
    );
    Some(time)
}

fn compute_ahead_behind_in_process(
    git: &Git,
    config: &GitConfig,
    local_oid: &GitId,
    upstream_oid: &GitId,
) -> Option<(u64, u64)> {
    let mut cat_file = CatFile::start_with_config(git, config).ok()?;
    if !cat_file.allow_in_process() {
        return None;
    }
    let mut nodes: HashMap<GitId, CommitNode> = HashMap::new();
    compute_ahead_behind_with_cache(&mut cat_file, config, &mut nodes, local_oid, upstream_oid)
}

fn compute_ahead_behind_with_cache(
    cat_file: &mut CatFile,
    config: &GitConfig,
    nodes: &mut HashMap<GitId, CommitNode>,
    local_oid: &GitId,
    upstream_oid: &GitId,
) -> Option<(u64, u64)> {
    let mut flags: HashMap<GitId, u8> = HashMap::new();
    let mut in_queue: HashSet<GitId> = HashSet::new();
    let mut heap: BinaryHeap<CommitHeapEntry> = BinaryHeap::new();

    for (tip, flag) in [(local_oid, FLAG_LOCAL), (upstream_oid, FLAG_UPSTREAM)] {
        if !flags.contains_key(tip) && flags.len() >= MAX_COMMIT_VISITS {
            return None;
        }
        let time = load_commit_node(cat_file, config, nodes, tip)?;
        let entry = flags.entry(tip.clone()).or_insert(0);
        *entry |= flag;
        if in_queue.insert(tip.clone()) {
            heap.push(CommitHeapEntry {
                time,
                id: tip.clone(),
            });
        }
    }

    let mut common_slop: usize = 0;

    while let Some(CommitHeapEntry { time, id }) = heap.pop() {
        if !in_queue.remove(&id) {
            continue;
        }
        let cur_flags = flags.get(&id).copied().unwrap_or(0);
        let parents = nodes.get(&id)?.parents.clone();
        for parent in parents {
            if !flags.contains_key(&parent) && flags.len() >= MAX_COMMIT_VISITS {
                return None;
            }
            let parent_time = load_commit_node(cat_file, config, nodes, &parent)?;
            // Bail out to Git on commit clock skew so timestamp-ordered early
            // stopping can never miss an ancestor relationship.
            if parent_time > time {
                return None;
            }
            let old = flags.get(&parent).copied().unwrap_or(0);
            let new = old | cur_flags;
            if new != old {
                flags.insert(parent.clone(), new);
                if in_queue.insert(parent.clone()) {
                    heap.push(CommitHeapEntry {
                        time: parent_time,
                        id: parent,
                    });
                }
            }
        }

        let has_uncommon_in_queue = in_queue
            .iter()
            .any(|queued_id| flags.get(queued_id).copied().unwrap_or(0) != FLAG_COMMON);
        if has_uncommon_in_queue {
            common_slop = 0;
            continue;
        }
        if in_queue.is_empty() {
            break;
        }
        let min_uncommon_time = flags
            .iter()
            .filter(|(_, flag)| **flag != FLAG_COMMON)
            .filter_map(|(cid, _)| nodes.get(cid).map(|node| node.time))
            .min();
        let Some(min_time) = min_uncommon_time else {
            break;
        };
        if heap.peek().is_some_and(|top| top.time < min_time) {
            common_slop = common_slop.saturating_add(1);
            if common_slop >= COMMON_SLOP {
                break;
            }
        }
    }

    let mut ahead = 0u64;
    let mut behind = 0u64;
    for &flag in flags.values() {
        if flag == FLAG_LOCAL {
            ahead = ahead.saturating_add(1);
        } else if flag == FLAG_UPSTREAM {
            behind = behind.saturating_add(1);
        }
    }
    Some((ahead, behind))
}

fn bytes_to_os_string(bytes: Vec<u8>) -> Option<OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(OsString::from_vec(bytes))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes).ok().map(OsString::from)
    }
}

fn observe_branches_upstream_via_git(
    git: &Git,
    branches: &[&[u8]],
) -> HashMap<Vec<u8>, BranchUpstream> {
    let mut full_refs: Vec<OsString> = Vec::new();
    let use_all_heads = if branches.is_empty() || branches.len() > MAX_FALLBACK_REF_ARGS {
        true
    } else {
        full_refs.reserve(branches.len());
        let mut unrepresentable = false;
        for branch in branches {
            let mut full_local =
                Vec::with_capacity(b"refs/heads/".len().saturating_add(branch.len()));
            full_local.extend_from_slice(b"refs/heads/");
            full_local.extend_from_slice(branch);
            match bytes_to_os_string(full_local) {
                Some(os) => full_refs.push(os),
                None => {
                    unrepresentable = true;
                    break;
                }
            }
        }
        unrepresentable
    };

    let mut args: Vec<&OsStr> = Vec::with_capacity(if use_all_heads {
        4
    } else {
        3usize.saturating_add(full_refs.len())
    });
    args.push(OsStr::new("for-each-ref"));
    args.push(OsStr::new(
        "--format=%(refname)%00%(upstream)%00%(upstream:track,nobracket)",
    ));
    args.push(OsStr::new("--"));
    if use_all_heads {
        args.push(OsStr::new("refs/heads"));
    } else {
        for r in &full_refs {
            args.push(r.as_os_str());
        }
    }

    let Ok(out) = git.run(&args, b"") else {
        return HashMap::new();
    };
    parse_for_each_ref_upstreams(&out)
}

fn observe_branch_upstream_via_git(git: &Git, branch: &[u8]) -> Option<BranchUpstream> {
    let mut full_local = Vec::with_capacity(b"refs/heads/".len().saturating_add(branch.len()));
    full_local.extend_from_slice(b"refs/heads/");
    full_local.extend_from_slice(branch);
    let local_ref_os = bytes_to_os_string(full_local)?;

    let out = git
        .run(
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(upstream)%00%(upstream:track,nobracket)"),
                OsStr::new("--"),
                local_ref_os.as_os_str(),
            ],
            b"",
        )
        .ok()?;

    let line = out.split(|&b| b == b'\n').find(|line| !line.is_empty())?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut fields = line.splitn(2, |&b| b == 0);
    let upstream_ref = fields.next()?;
    if upstream_ref.is_empty() {
        return None;
    }
    let track_bytes = fields.next().unwrap_or_default();
    let track_str = std::str::from_utf8(track_bytes).unwrap_or("");
    let (ahead, behind, gone) = parse_upstream_track(track_str);
    Some(BranchUpstream {
        name: strip_upstream_prefix(upstream_ref),
        full_ref: upstream_ref.to_vec(),
        ahead,
        behind,
        gone,
    })
}
