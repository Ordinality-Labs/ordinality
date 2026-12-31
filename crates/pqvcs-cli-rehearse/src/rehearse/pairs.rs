//! Pairwise rehearsal in a disposable store (`docs/m9/design.md` 2.2).
//!
//! One in-memory overlay holds every object the rehearsal creates. Nothing
//! is persisted, no ref, operation, remote or working file is touched, and
//! the only lock is the shared read lock the caller holds.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use pqvcs_kernel::history::ConflictOrigin;

use super::candidate_tree::Loader;
use super::capped::CappedStore;
use super::git_probe::{GitAccess, Resolved};
use super::inventory::{self, render_id, Request};
use super::pairs_types::{
    BasePin, BranchRehearsalReport, CandidateRow, CandidateState, Completion, ConflictInfo,
    PairClass, PairRow, Rehearsal, SiblingRehearsalRow,
};
use super::paths::{changed_paths, conflict_kind};
use super::types::{Inventory, State};
use crate::commands::open_index_read_only;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees_deterministic;

/// What to rehearse.
#[derive(Debug, Clone)]
pub(crate) struct PairsRequest {
    /// The candidate listing to rehearse.
    pub candidates: Request,
    /// `--base`: an ord revision or Git commit. When absent, the one base
    /// every available candidate declares.
    pub base: Option<String>,
    /// Cap on new object bytes held in memory.
    pub cap_bytes: u64,
}

fn resolve_base(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    spec: &str,
) -> Result<String, CliError> {
    if let Ok(id) = revset::resolve(repo, idx, spec) {
        return Ok(render_id(&id));
    }
    let shown = escape(spec.as_bytes());
    match git {
        GitAccess::Ready(ctx) => match ctx.resolve(spec) {
            Resolved::Oid(oid) => Ok(oid),
            Resolved::FormatMismatch(_) => Err(CliError::Rehearse(format!(
                "base '{shown}' uses another Git object format than this repository"
            ))),
            Resolved::NotFound => Err(CliError::Rehearse(format!(
                "base '{shown}' does not name an ord revision or a Git commit"
            ))),
            Resolved::Failed(error) => Err(CliError::Rehearse(error)),
        },
        _ => Err(CliError::Rehearse(format!(
            "base '{shown}' does not name an ord revision"
        ))),
    }
}

fn declared_base(inventory: &Inventory) -> Result<String, CliError> {
    let bases: BTreeSet<&str> = inventory
        .candidates
        .iter()
        .filter(|candidate| candidate.probe.state == State::Available)
        .filter_map(|candidate| candidate.probe.base.as_deref())
        .collect();
    let mut bases = bases.into_iter();
    match (bases.next(), bases.next()) {
        (Some(only), None) => Ok(only.to_owned()),
        (None, _) => Err(CliError::Rehearse(
            "no available candidate declares a base; pass --base".to_owned(),
        )),
        _ => Err(CliError::Rehearse(
            "the candidates declare different bases; pass --base to pin one".to_owned(),
        )),
    }
}

pub(super) fn infos(
    store: &dyn pqvcs_kernel::store::ObjectStore,
    tree: &pqvcs_kernel::hash::ObjectId,
    paths: &[Vec<u8>],
) -> Result<Vec<ConflictInfo>, CliError> {
    paths
        .iter()
        .map(|path| {
            Ok(ConflictInfo {
                path: escape(path),
                kind: conflict_kind(store, tree, path)?,
            })
        })
        .collect()
}

pub(super) struct Rehearsed {
    pub(super) index: usize,
    pub(super) tree: pqvcs_kernel::hash::ObjectId,
    pub(super) changed: BTreeSet<Vec<u8>>,
}

pub(super) struct PairsSession {
    pub(super) rehearsal: Rehearsal,
    pub(super) base_tree: pqvcs_kernel::hash::ObjectId,
    pub(super) ready: Vec<Rehearsed>,
}

/// Rehearses a single target branch against `base_spec` and optional sibling
/// candidates (`against_specs`) in a disposable in-memory overlay under the
/// caller's read lock. Writes nothing.
pub fn rehearse_branch_against(
    repo: &Repo,
    idx: &OpIndex,
    base_spec: &str,
    head_spec: &str,
    against_specs: &[String],
    cap_bytes: u64,
) -> Result<BranchRehearsalReport, CliError> {
    let git = GitAccess::open(repo);
    let backing = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let store = CappedStore::new(&backing, cap_bytes);

    let base_head = match resolve_base(repo, idx, &git, base_spec) {
        Ok(head) => head,
        Err(err) => {
            return Ok(BranchRehearsalReport {
                base: None,
                head: None,
                completion: Completion::Incomplete(err.to_string()),
                head_state: CandidateState::Unavailable,
                head_reason: Some(err.to_string()),
                base_conflicts: Vec::new(),
                siblings: Vec::new(),
            });
        }
    };

    let mut loader = match Loader::new(repo, &store, &git, &base_head) {
        Ok(loader) => loader,
        Err(err) => {
            let reason = if store.cap_reached() {
                cap_message(cap_bytes)
            } else {
                err.to_string()
            };
            return Ok(BranchRehearsalReport {
                base: None,
                head: None,
                completion: Completion::Incomplete(reason.clone()),
                head_state: CandidateState::Unavailable,
                head_reason: Some(reason),
                base_conflicts: Vec::new(),
                siblings: Vec::new(),
            });
        }
    };
    let base_tree = loader.base_tree().clone();
    let base_pin = BasePin {
        head: base_head,
        tree: render_id(&base_tree),
    };

    let mut cache = TreeCache::new(&store);
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);
    let mut stopped: Option<String> = None;
    let head_probe = inventory::probe_explicit(head_spec, repo, idx, &git);
    let head_id = head_probe.head.clone();
    let mut head_state = CandidateState::Unavailable;
    let mut head_reason = head_probe.reason.clone();
    let mut base_conflicts = Vec::new();
    let mut target_rehearsed: Option<Rehearsed> = None;

    if head_probe.state == State::Available {
        if let Some(ref head) = head_probe.head {
            match loader.integrate(&mut cache, head) {
                Ok(integrated) if integrated.conflicts.is_empty() => {
                    match changed_paths(&store, &base_tree, &integrated.tree) {
                        Ok(changed) => {
                            head_state = CandidateState::Rehearsed;
                            head_reason = None;
                            target_rehearsed = Some(Rehearsed {
                                index: 0,
                                tree: integrated.tree,
                                changed,
                            });
                        }
                        Err(err) => {
                            let msg = if store.cap_reached() {
                                cap_message(cap_bytes)
                            } else {
                                err.to_string()
                            };
                            stopped = Some(msg.clone());
                            head_reason = Some(msg);
                        }
                    }
                }
                Ok(integrated) => {
                    head_state = CandidateState::ConflictsWithBase;
                    head_reason = Some("integrating it onto the base conflicts".to_owned());
                    base_conflicts = infos(&store, &integrated.tree, &integrated.conflicts)?;
                }
                Err(_) if store.cap_reached() => {
                    let msg = cap_message(cap_bytes);
                    stopped = Some(msg.clone());
                    head_reason = Some(msg);
                }
                Err(err) => {
                    let msg = err.to_string();
                    stopped = Some(msg.clone());
                    head_reason = Some(msg);
                }
            }
        }
    } else {
        stopped = Some(
            head_probe
                .reason
                .unwrap_or_else(|| format!("target '{head_spec}' is unavailable")),
        );
    }

    let mut siblings = Vec::with_capacity(against_specs.len());
    for (idx_pos, spec) in against_specs.iter().enumerate() {
        let probe = inventory::probe_explicit(spec, repo, idx, &git);
        let mut row = SiblingRehearsalRow {
            spec: spec.clone(),
            head: probe.head.clone(),
            state: CandidateState::Unavailable,
            pair_class: None,
            shared_paths: Vec::new(),
            conflicts: Vec::new(),
            reason: probe.reason.clone(),
        };
        if let Some(ref reason) = stopped {
            if probe.state == State::Available {
                row.reason = Some(reason.clone());
            }
            siblings.push(row);
            continue;
        }
        if probe.state != State::Available {
            let msg = probe
                .reason
                .unwrap_or_else(|| format!("sibling candidate '{spec}' is unavailable"));
            stopped = Some(msg.clone());
            row.reason = Some(msg);
            siblings.push(row);
            continue;
        }
        let Some(ref sib_head) = probe.head else {
            let msg = format!("sibling candidate '{spec}' has no resolvable head");
            stopped = Some(msg.clone());
            row.reason = Some(msg);
            siblings.push(row);
            continue;
        };
        match loader.integrate(&mut cache, sib_head) {
            Ok(integrated) if integrated.conflicts.is_empty() => {
                match changed_paths(&store, &base_tree, &integrated.tree) {
                    Ok(changed) => {
                        row.state = CandidateState::Rehearsed;
                        row.reason = None;
                        if let Some(ref target) = target_rehearsed {
                            let sib_rehearsed = Rehearsed {
                                index: idx_pos.saturating_add(1),
                                tree: integrated.tree,
                                changed,
                            };
                            match rehearse_pair(
                                &store,
                                &mut cache,
                                repo,
                                &base_tree,
                                target,
                                &sib_rehearsed,
                            ) {
                                Ok(pair) => {
                                    row.pair_class = Some(pair.class);
                                    row.shared_paths = pair.shared_paths;
                                    row.conflicts = pair.conflicts;
                                    row.reason = pair.error;
                                }
                                Err(_) if store.cap_reached() => {
                                    let msg = cap_message(cap_bytes);
                                    stopped = Some(msg.clone());
                                    row.reason = Some(msg);
                                }
                                Err(err) => {
                                    row.pair_class = Some(PairClass::Error);
                                    row.reason = Some(err.to_string());
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let msg = if store.cap_reached() {
                            cap_message(cap_bytes)
                        } else {
                            err.to_string()
                        };
                        stopped = Some(msg.clone());
                        row.reason = Some(msg);
                    }
                }
            }
            Ok(integrated) => {
                row.state = CandidateState::ConflictsWithBase;
                row.reason = Some("integrating sibling onto the base conflicts".to_owned());
                row.conflicts = infos(&store, &integrated.tree, &integrated.conflicts)?;
            }
            Err(_) if store.cap_reached() => {
                let msg = cap_message(cap_bytes);
                stopped = Some(msg.clone());
                row.reason = Some(msg);
            }
            Err(err) => {
                let msg = err.to_string();
                stopped = Some(msg.clone());
                row.reason = Some(msg);
            }
        }
        siblings.push(row);
    }

    Ok(BranchRehearsalReport {
        base: Some(base_pin),
        head: head_id,
        completion: stopped.map_or(Completion::Complete, Completion::Incomplete),
        head_state,
        head_reason,
        base_conflicts,
        siblings,
    })
}

/// Rehearses every available candidate alone, then every pair. Writes nothing.
pub(crate) fn rehearse(repo: &Repo, request: &PairsRequest) -> Result<Rehearsal, CliError> {
    let idx = open_index_read_only(repo)?;
    let git = GitAccess::open(repo);
    let backing = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let store = CappedStore::new(&backing, request.cap_bytes);
    let mut cache = TreeCache::new(&store);
    cache.load_local_stats(repo);
    cache.load_commit_graph(repo);
    let session = run_pairs_in_session(repo, &idx, &git, &store, &mut cache, request)?;
    Ok(session.rehearsal)
}

/// Runs candidate integration and pairwise rehearsal inside a caller-owned
/// `CappedStore` and shared read-only `OpIndex`/`GitAccess` so later stages
/// (`groups`, wave verification, `package`) reuse the exact same overlay and
/// Git session.
pub(super) fn run_pairs_in_session(
    repo: &Repo,
    idx: &OpIndex,
    git: &GitAccess,
    store: &CappedStore<'_>,
    cache: &mut TreeCache<'_>,
    request: &PairsRequest,
) -> Result<PairsSession, CliError> {
    let listing = inventory::collect_with(repo, idx, git, &request.candidates)?;
    let base_head = match &request.base {
        Some(spec) => resolve_base(repo, idx, git, spec)?,
        None => declared_base(&listing)?,
    };
    let mut loader = Loader::new(repo, store, git, &base_head)?;
    let base_tree = loader.base_tree().clone();

    let mut rows = Vec::with_capacity(listing.candidates.len());
    let mut ready: Vec<Rehearsed> = Vec::new();
    let mut stopped: Option<String> = None;
    for (index, candidate) in listing.candidates.iter().enumerate() {
        let probe = &candidate.probe;
        let mut row = CandidateRow {
            source: candidate.source,
            name: candidate.name.clone(),
            head: probe.head.clone(),
            availability: probe.state,
            state: CandidateState::Unavailable,
            reason: probe.reason.clone(),
            conflicts: Vec::new(),
        };
        let head = probe
            .head
            .as_deref()
            .filter(|_| probe.state == State::Available);
        if let (Some(head), None) = (head, &stopped) {
            match loader.integrate(cache, head) {
                Ok(integrated) if integrated.conflicts.is_empty() => {
                    match changed_paths(store, &base_tree, &integrated.tree) {
                        Ok(changed) => {
                            row.state = CandidateState::Rehearsed;
                            ready.push(Rehearsed {
                                index,
                                tree: integrated.tree,
                                changed,
                            });
                        }
                        Err(error) => row.reason = Some(error.to_string()),
                    }
                }
                Ok(integrated) => {
                    row.state = CandidateState::ConflictsWithBase;
                    row.reason = Some("integrating it onto the base conflicts".to_owned());
                    row.conflicts = infos(store, &integrated.tree, &integrated.conflicts)?;
                }
                Err(error) if store.cap_reached() => {
                    stopped = Some(cap_message(request.cap_bytes));
                    row.reason = Some(error.to_string());
                }
                Err(error) => row.reason = Some(error.to_string()),
            }
        } else if head.is_some() {
            row.reason = stopped.clone();
        }
        rows.push(row);
    }
    if listing.omitted() > 0 && stopped.is_none() {
        stopped = Some(format!(
            "{} candidate(s) past the limit of {} were not rehearsed",
            listing.omitted(),
            listing.limit
        ));
    }

    let mut pairs = Vec::new();
    'pairs: for (position, first) in ready.iter().enumerate() {
        for second in ready.iter().skip(position.saturating_add(1)) {
            if store.cap_reached() {
                if stopped.is_none() {
                    stopped = Some(cap_message(request.cap_bytes));
                }
                break 'pairs;
            }
            match rehearse_pair(store, cache, repo, &base_tree, first, second) {
                Ok(pair) => pairs.push(pair),
                Err(_) if store.cap_reached() => {
                    stopped = Some(cap_message(request.cap_bytes));
                    break 'pairs;
                }
                Err(error) => pairs.push(PairRow {
                    a: first.index,
                    b: second.index,
                    class: PairClass::Error,
                    shared_paths: Vec::new(),
                    conflicts: Vec::new(),
                    error: Some(error.to_string()),
                }),
            }
        }
    }
    Ok(PairsSession {
        rehearsal: Rehearsal {
            base: BasePin {
                head: base_head,
                tree: render_id(&base_tree),
            },
            completion: stopped.map_or(Completion::Complete, Completion::Incomplete),
            cap_bytes: request.cap_bytes,
            candidates: rows,
            pairs,
            groups: None,
            graph: None,
            waves: None,
        },
        base_tree,
        ready,
    })
}

pub(super) fn cap_message(cap: u64) -> String {
    format!("the overlay reached its cap of {cap} bytes")
}

fn is_dir_prefix(prefix: &[u8], path: &[u8]) -> bool {
    !prefix.is_empty()
        && path.len() > prefix.len()
        && path.starts_with(prefix)
        && path.get(prefix.len()) == Some(&b'/')
}

fn is_potential_dir_prefix(prefix: &[u8], path: &[u8]) -> bool {
    !prefix.is_empty()
        && path.len() > prefix.len()
        && path.starts_with(prefix)
        && path.get(prefix.len()).is_some_and(|&byte| byte < b'/')
}

/// Checks `path` against live prefixes from the opposite set, pruning any
/// prefix that `path` has already moved past (`path > prefix + "/..."`).
/// Returns `true` if `path` triggers a directory prefix collision.
fn check_live_prefixes(live: &mut Vec<&[u8]>, path: &[u8]) -> bool {
    while let Some(&prefix) = live.last() {
        if is_dir_prefix(prefix, path) {
            return true;
        }
        if is_potential_dir_prefix(prefix, path) {
            return false;
        }
        live.pop();
    }
    false
}

/// Scans two sorted changed-path sets in a single linear pass, collecting
/// escaped exact overlaps and detecting whether any path in one set is a
/// directory prefix (`prefix + "/"`) of a path in the other set.
pub(super) fn scan_pair_paths(
    first: &BTreeSet<Vec<u8>>,
    second: &BTreeSet<Vec<u8>>,
) -> (Vec<String>, bool) {
    let mut shared = Vec::new();
    let mut has_prefix_collision = false;
    let mut live_first: Vec<&[u8]> = Vec::new();
    let mut live_second: Vec<&[u8]> = Vec::new();

    let mut iter_first = first.iter();
    let mut iter_second = second.iter();
    let mut cur_first = iter_first.next().map(Vec::as_slice);
    let mut cur_second = iter_second.next().map(Vec::as_slice);

    while let (Some(a), Some(b)) = (cur_first, cur_second) {
        if !has_prefix_collision
            && shared.is_empty()
            && (check_live_prefixes(&mut live_first, b) || check_live_prefixes(&mut live_second, a))
        {
            has_prefix_collision = true;
            live_first.clear();
            live_second.clear();
        }
        match a.cmp(b) {
            Ordering::Equal => {
                shared.push(escape(a));
                live_first.clear();
                live_second.clear();
                cur_first = iter_first.next().map(Vec::as_slice);
                cur_second = iter_second.next().map(Vec::as_slice);
            }
            Ordering::Less => {
                if !has_prefix_collision && shared.is_empty() {
                    if is_dir_prefix(a, b) {
                        has_prefix_collision = true;
                        live_first.clear();
                        live_second.clear();
                    } else if is_potential_dir_prefix(a, b) {
                        live_first.push(a);
                    }
                }
                cur_first = iter_first.next().map(Vec::as_slice);
            }
            Ordering::Greater => {
                if !has_prefix_collision && shared.is_empty() {
                    if is_dir_prefix(b, a) {
                        has_prefix_collision = true;
                        live_first.clear();
                        live_second.clear();
                    } else if is_potential_dir_prefix(b, a) {
                        live_second.push(b);
                    }
                }
                cur_second = iter_second.next().map(Vec::as_slice);
            }
        }
    }

    if !has_prefix_collision && shared.is_empty() {
        if !live_first.is_empty() {
            for b in cur_second.into_iter().chain(iter_second.map(Vec::as_slice)) {
                if check_live_prefixes(&mut live_first, b) {
                    has_prefix_collision = true;
                    break;
                }
                if live_first.is_empty() {
                    break;
                }
            }
        }
        if !has_prefix_collision && !live_second.is_empty() {
            for a in cur_first.into_iter().chain(iter_first.map(Vec::as_slice)) {
                if check_live_prefixes(&mut live_second, a) {
                    has_prefix_collision = true;
                    break;
                }
                if live_second.is_empty() {
                    break;
                }
            }
        }
    }

    (shared, has_prefix_collision)
}

pub(super) fn rehearse_pair(
    store: &CappedStore<'_>,
    cache: &mut TreeCache<'_>,
    repo: &Repo,
    base_tree: &pqvcs_kernel::hash::ObjectId,
    first: &Rehearsed,
    second: &Rehearsed,
) -> Result<PairRow, CliError> {
    let (shared, has_prefix_collision) = scan_pair_paths(&first.changed, &second.changed);
    if shared.is_empty() && !has_prefix_collision {
        return Ok(PairRow {
            a: first.index,
            b: second.index,
            class: PairClass::CleanDisjoint,
            shared_paths: Vec::new(),
            conflicts: Vec::new(),
            error: None,
        });
    }
    let merged = merge_trees_deterministic(
        cache,
        repo.config().hash,
        base_tree,
        &first.tree,
        &second.tree,
        ConflictOrigin::Merge,
    )?;
    let (class, conflicts) = if merged.conflicts.is_empty() {
        let class = if shared.is_empty() {
            PairClass::CleanDisjoint
        } else {
            PairClass::CleanOverlap
        };
        (class, Vec::new())
    } else {
        (
            PairClass::Conflict,
            infos(store, &merged.tree, &merged.conflicts)?,
        )
    };
    Ok(PairRow {
        a: first.index,
        b: second.index,
        class,
        shared_paths: shared,
        conflicts,
        error: None,
    })
}
