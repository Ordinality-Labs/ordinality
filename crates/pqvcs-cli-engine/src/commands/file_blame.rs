//! Lazy revision-DAG line attribution shared by `ord blame` / `ord file annotate`
//! and `ord absorb`.

pub mod blob_cache;

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;

use crate::commands::diff_core::rename::resolve_rename_source;
use crate::commands::file_search::is_binary_content;
use crate::commands::integrate::load_change;
use crate::error::CliError;
use crate::tree_path::{self, TreeEntry};
use crate::wc::myers::collect_matches;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

pub use blob_cache::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};

/// Splits `bytes` into line slices with trailing `\n` and optional `\r` stripped,
/// matching the line indexing used by [`blame_dag`].
pub fn split_blame_lines(bytes: &[u8]) -> Vec<&[u8]> {
    iter_blame_lines(bytes).collect()
}

/// Counts lines in `bytes` using the exact same splitting rules as
/// [`split_blame_lines`] without allocating a `Vec`.
pub fn count_blame_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        .saturating_add(1)
}

/// Zero-allocation iterator over line slices of `bytes` with trailing `\n` and
/// optional `\r` stripped, matching [`split_blame_lines`].
pub fn iter_blame_lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let inner = if bytes.is_empty() {
        None
    } else {
        let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        Some(
            trimmed
                .split(|&b| b == b'\n')
                .map(|line| line.strip_suffix(b"\r").unwrap_or(line)),
        )
    };
    inner.into_iter().flatten()
}

/// A contiguous run of attributed target lines sharing one originating revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlameRun {
    /// 0-based start offset within the requested `target_range`.
    pub start: usize,
    /// Number of consecutive lines in this run.
    pub len: usize,
    /// Index into [`BlameRuns::revs`].
    pub rev_idx: usize,
}

/// Compact run-length-encoded blame result for a `target_range`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameRuns {
    total_len: usize,
    revs: Vec<ObjectId>,
    origin_paths: Vec<Vec<u8>>,
    runs: Vec<BlameRun>,
}

impl BlameRuns {
    /// Returns the deduplicated list of originating revisions referenced by [`Self::runs`].
    pub fn revs(&self) -> &[ObjectId] {
        &self.revs
    }

    /// Returns the repository-relative path at which lines attributed to
    /// `rev_idx` originated, if `rev_idx` is in bounds.
    pub fn origin_path(&self, rev_idx: usize) -> Option<&[u8]> {
        self.origin_paths.get(rev_idx).map(Vec::as_slice)
    }

    /// Returns sorted, non-overlapping, coalesced attribution runs covering `0..total_len`.
    pub fn runs(&self) -> &[BlameRun] {
        &self.runs
    }

    /// Expands the run-based attribution into a per-line `Vec<Option<ObjectId>>`.
    fn into_vec(self) -> Vec<Option<ObjectId>> {
        let mut out = vec![None; self.total_len];
        for run in self.runs {
            if let Some(rev) = self.revs.get(run.rev_idx) {
                for offset in 0..run.len {
                    if let Some(slot) = out.get_mut(run.start.saturating_add(offset)) {
                        *slot = Some(rev.clone());
                    }
                }
            }
        }
        out
    }
}

/// Contiguous mapping `line_start + k -> target_start + k` for `0 <= k < len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LineRun {
    line_start: usize,
    target_start: usize,
    len: usize,
}

#[derive(Debug, Default)]
struct PendingLines {
    runs: Vec<LineRun>,
}

impl PendingLines {
    fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    fn push_run(&mut self, line_start: usize, target_start: usize, len: usize) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.runs.last_mut()
            && last.line_start.saturating_add(last.len) == line_start
            && last.target_start.saturating_add(last.len) == target_start
        {
            last.len = last.len.saturating_add(len);
            return;
        }
        self.runs.push(LineRun {
            line_start,
            target_start,
            len,
        });
    }

    fn extend_from(&mut self, other: PendingLines) {
        for run in other.runs {
            self.push_run(run.line_start, run.target_start, run.len);
        }
    }

    fn normalize(&mut self) {
        if self.runs.len() <= 1 {
            return;
        }
        self.runs
            .sort_unstable_by_key(|r| (r.line_start, r.target_start));
        let mut write = 0usize;
        for read in 1..self.runs.len() {
            let Some(&next) = self.runs.get(read) else {
                continue;
            };
            if let Some(curr) = self.runs.get_mut(write)
                && curr.line_start.saturating_add(curr.len) == next.line_start
                && curr.target_start.saturating_add(curr.len) == next.target_start
            {
                curr.len = curr.len.saturating_add(next.len);
                continue;
            }
            write = write.saturating_add(1);
            if let Some(slot) = self.runs.get_mut(write) {
                *slot = next;
            }
        }
        self.runs.truncate(write.saturating_add(1));
    }

    /// Splits `self` against sorted, disjoint `(parent_start, child_start, len)`
    /// match runs. Unmatched segments stay in `self`; matched segments are
    /// appended to `forwarded` (if `Some`) with `line_start` remapped to parent
    /// coordinates. Returns `true` if at least one line was forwarded.
    fn split_by_matches(
        &mut self,
        matches: &[(usize, usize, usize)],
        mut forwarded: Option<&mut PendingLines>,
    ) -> bool {
        if self.runs.is_empty() || matches.is_empty() {
            return false;
        }
        self.normalize();

        let prev_runs = std::mem::take(&mut self.runs);
        let mut any_forwarded = false;
        let mut m_base = 0usize;

        for run in prev_runs {
            let run_end = run.line_start.saturating_add(run.len);
            while let Some(&(_, c_start, m_len)) = matches.get(m_base) {
                if c_start.saturating_add(m_len) <= run.line_start {
                    m_base = m_base.saturating_add(1);
                } else {
                    break;
                }
            }

            let mut cursor = run.line_start;
            let mut m_idx = m_base;
            while cursor < run_end {
                let Some(&(p_start, c_start, m_len)) = matches.get(m_idx) else {
                    break;
                };
                if c_start >= run_end {
                    break;
                }
                let c_end = c_start.saturating_add(m_len);
                if c_end <= cursor {
                    m_idx = m_idx.saturating_add(1);
                    continue;
                }

                // Unmatched prefix before this match run.
                if cursor < c_start {
                    let gap_len = c_start.saturating_sub(cursor);
                    let target_off = cursor.saturating_sub(run.line_start);
                    self.push_run(cursor, run.target_start.saturating_add(target_off), gap_len);
                    cursor = c_start;
                }

                // Matched overlap `[cursor..ov_end)`.
                let ov_end = run_end.min(c_end);
                let ov_len = ov_end.saturating_sub(cursor);
                if ov_len > 0 {
                    if let Some(dest) = forwarded.as_deref_mut() {
                        let target_off = cursor.saturating_sub(run.line_start);
                        let match_off = cursor.saturating_sub(c_start);
                        dest.push_run(
                            p_start.saturating_add(match_off),
                            run.target_start.saturating_add(target_off),
                            ov_len,
                        );
                        any_forwarded = true;
                    }
                    cursor = ov_end;
                }
                if ov_end == c_end {
                    m_idx = m_idx.saturating_add(1);
                }
            }

            if cursor < run_end {
                let tail_len = run_end.saturating_sub(cursor);
                let target_off = cursor.saturating_sub(run.line_start);
                self.push_run(
                    cursor,
                    run.target_start.saturating_add(target_off),
                    tail_len,
                );
            }
        }

        any_forwarded
    }
}

/// Computes `(parent_start, child_start, len)` line match runs between
/// `parent_bytes` and `child_bytes` using byte-level prefix/suffix trimming
/// before calling [`split_blame_lines`] and [`collect_matches`].
fn match_blame_runs(parent_bytes: &[u8], child_bytes: &[u8]) -> Vec<(usize, usize, usize)> {
    if parent_bytes.is_empty() || child_bytes.is_empty() {
        return Vec::new();
    }
    let p_trimmed = parent_bytes.strip_suffix(b"\n").unwrap_or(parent_bytes);
    let c_trimmed = child_bytes.strip_suffix(b"\n").unwrap_or(child_bytes);
    if p_trimmed == c_trimmed {
        let total = p_trimmed
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1);
        return vec![(0, 0, total)];
    }

    // Trim byte-identical leading lines.
    let common_prefix = p_trimmed
        .iter()
        .zip(c_trimmed.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let prefix_byte_end = p_trimmed
        .get(..common_prefix)
        .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
        .map_or(0, |pos| pos.saturating_add(1));

    let prefix_lines = p_trimmed
        .get(..prefix_byte_end)
        .map_or(0, |s| s.iter().filter(|&&b| b == b'\n').count());
    let p_rem = p_trimmed.get(prefix_byte_end..).unwrap_or(&[]);
    let c_rem = c_trimmed.get(prefix_byte_end..).unwrap_or(&[]);

    // Trim byte-identical trailing lines aligned to `\n` boundaries.
    let common_suffix = p_rem
        .iter()
        .rev()
        .zip(c_rem.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mut p_suf = p_rem.len().saturating_sub(common_suffix);
    let mut c_suf = c_rem.len().saturating_sub(common_suffix);
    let p_is_boundary = p_suf == 0 || p_rem.get(p_suf.saturating_sub(1)) == Some(&b'\n');
    let c_is_boundary = c_suf == 0 || c_rem.get(c_suf.saturating_sub(1)) == Some(&b'\n');
    if !(p_is_boundary && c_is_boundary) {
        if let Some(rel) = p_rem
            .get(p_suf..)
            .and_then(|s| s.iter().position(|&b| b == b'\n'))
        {
            let adv = rel.saturating_add(1);
            p_suf = p_suf.saturating_add(adv);
            c_suf = c_suf.saturating_add(adv);
        } else {
            p_suf = p_rem.len();
            c_suf = c_rem.len();
        }
    }

    let suffix_slice = p_rem.get(p_suf..).unwrap_or(&[]);
    let suffix_lines = if suffix_slice.is_empty() {
        0
    } else {
        suffix_slice
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1)
    };

    let p_mid_bytes = p_rem.get(..p_suf).unwrap_or(&[]);
    let c_mid_bytes = c_rem.get(..c_suf).unwrap_or(&[]);
    let p_mid_lines = if p_mid_bytes.is_empty() {
        Vec::new()
    } else if suffix_lines > 0 {
        // `p_mid_bytes` ends with `\n`, so `split_blame_lines` strips that separator cleanly.
        split_blame_lines(p_mid_bytes)
    } else {
        p_mid_bytes
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect()
    };
    let c_mid_lines = if c_mid_bytes.is_empty() {
        Vec::new()
    } else if suffix_lines > 0 {
        split_blame_lines(c_mid_bytes)
    } else {
        c_mid_bytes
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect()
    };

    let mut runs: Vec<(usize, usize, usize)> = Vec::new();
    if prefix_lines > 0 {
        runs.push((0, 0, prefix_lines));
    }

    if !p_mid_lines.is_empty() && !c_mid_lines.is_empty() {
        let mut mid_runs = Vec::new();
        collect_matches(
            &p_mid_lines,
            0,
            p_mid_lines.len(),
            &c_mid_lines,
            0,
            c_mid_lines.len(),
            &mut mid_runs,
        );
        for (pa, cb, len) in mid_runs {
            push_match_run(
                &mut runs,
                prefix_lines.saturating_add(pa),
                prefix_lines.saturating_add(cb),
                len,
            );
        }
    }

    if suffix_lines > 0 {
        push_match_run(
            &mut runs,
            prefix_lines.saturating_add(p_mid_lines.len()),
            prefix_lines.saturating_add(c_mid_lines.len()),
            suffix_lines,
        );
    }

    runs
}

fn push_match_run(out: &mut Vec<(usize, usize, usize)>, a: usize, b: usize, len: usize) {
    if len == 0 {
        return;
    }
    if let Some((last_a, last_b, last_len)) = out.last_mut()
        && last_a.saturating_add(*last_len) == a
        && last_b.saturating_add(*last_len) == b
    {
        *last_len = last_len.saturating_add(len);
        return;
    }
    out.push((a, b, len));
}

type BlameKey = (ObjectId, Vec<u8>);

struct BlameNode {
    parents: Vec<BlameKey>,
    blob_id: ObjectId,
}

#[derive(Eq, PartialEq)]
struct QueueItem {
    time: u64,
    rev_id: ObjectId,
    path: Vec<u8>,
}

impl Ord for QueueItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.rev_id.digest().cmp(other.rev_id.digest()))
            .then_with(|| self.rev_id.alg().name().cmp(other.rev_id.alg().name()))
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for QueueItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Path lookup parameters threaded through the blame DAG walk.
#[derive(Debug, Clone, Copy)]
pub struct BlamePath<'a> {
    /// Repository-relative path segments.
    pub names: &'a [Vec<u8>],
    /// Name folding rule from repository config.
    pub folding: NameFolding,
}

/// Options controlling rename following during [`blame_dag_runs_with_options`]
/// and [`blame_dag_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlameOptions {
    /// Optional rename similarity threshold (`0..=100`). When `Some`, parent
    /// trees missing the active path are queried via the shared rename resolver.
    /// Defaults to `None` (static-path blame) so non-annotate callers such as
    /// `ord absorb` preserve existing behavior.
    pub find_renames: Option<u8>,
}

/// Walks the revision DAG lazily in descending `(change.time, rev_id)` order
/// to attribute every line in `target_range` of `path` at `target_rev` to the
/// revision that introduced it, returning a compact run-length-encoded
/// [`BlameRuns`] without allocating one `ObjectId` per line.
pub fn blame_dag_runs(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    blob_cache: &mut BlobCache,
    target_rev: &ObjectId,
    path: BlamePath<'_>,
    target_range: Range<usize>,
) -> Result<BlameRuns, CliError> {
    blame_dag_runs_with_options(
        store,
        change_cache,
        tree_cache,
        blob_cache,
        target_rev,
        path,
        target_range,
        BlameOptions::default(),
    )
}

/// Like [`blame_dag_runs`], with explicit [`BlameOptions`] controlling whether
/// file renames are followed across parent edges.
#[allow(clippy::too_many_arguments)]
pub fn blame_dag_runs_with_options(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    blob_cache: &mut BlobCache,
    target_rev: &ObjectId,
    path: BlamePath<'_>,
    target_range: Range<usize>,
    options: BlameOptions,
) -> Result<BlameRuns, CliError> {
    let blame_len = target_range.end.saturating_sub(target_range.start);
    if blame_len == 0 {
        return Ok(BlameRuns {
            total_len: 0,
            revs: Vec::new(),
            origin_paths: Vec::new(),
            runs: Vec::new(),
        });
    }

    let target_change = get_or_load_change(store, change_cache, target_rev)?;
    let target_path = join_path_segments(path.names);
    let target_key: BlameKey = (target_rev.clone(), target_path);

    let mut entry_cache: HashMap<BlameKey, TreeEntry> = HashMap::new();
    let mut nodes: HashMap<BlameKey, BlameNode> = HashMap::new();
    let mut popped: HashSet<BlameKey> = HashSet::new();

    let mut active: HashMap<BlameKey, PendingLines> = HashMap::new();
    let mut initial_lines = PendingLines::default();
    initial_lines.push_run(target_range.start, 0, blame_len);
    active.insert(target_key.clone(), initial_lines);

    let mut rev_indices: HashMap<BlameKey, usize> = HashMap::new();
    let mut revs: Vec<ObjectId> = Vec::new();
    let mut origin_paths: Vec<Vec<u8>> = Vec::new();
    let mut raw_runs: Vec<BlameRun> = Vec::new();

    let intern_origin = |rev_indices: &mut HashMap<BlameKey, usize>,
                         revs: &mut Vec<ObjectId>,
                         origin_paths: &mut Vec<Vec<u8>>,
                         key: &BlameKey|
     -> usize {
        if let Some(&idx) = rev_indices.get(key) {
            return idx;
        }
        let idx = revs.len();
        revs.push(key.0.clone());
        origin_paths.push(key.1.clone());
        rev_indices.insert(key.clone(), idx);
        idx
    };

    let mut heap: BinaryHeap<QueueItem> = BinaryHeap::new();
    let mut in_heap: HashSet<BlameKey> = HashSet::new();
    in_heap.insert(target_key.clone());
    heap.push(QueueItem {
        time: target_change.time,
        rev_id: target_key.0.clone(),
        path: target_key.1.clone(),
    });

    while let Some(item) = heap.pop() {
        let key: BlameKey = (item.rev_id, item.path);
        in_heap.remove(&key);
        if active.is_empty() {
            break;
        }

        let Some(mut pending) = active.remove(&key) else {
            continue;
        };
        if pending.is_empty() {
            continue;
        }

        if !nodes.contains_key(&key) {
            let change = get_or_load_change(store, change_cache, &key.0)?;
            let Some((kind, blob_id)) = get_or_lookup_entry(
                tree_cache,
                &mut entry_cache,
                &key,
                &change.tree,
                path.folding,
            )?
            else {
                continue;
            };
            if !matches!(kind, EntryKind::File | EntryKind::Executable) {
                continue;
            }
            let child_entry = Entry {
                kind,
                target: blob_id.clone(),
            };
            let valid_parents = resolve_file_parents(
                store,
                change_cache,
                tree_cache,
                &mut entry_cache,
                &key,
                &change.tree,
                &child_entry,
                &change.parents,
                path.folding,
                options.find_renames,
            )?;
            nodes.insert(
                key.clone(),
                BlameNode {
                    parents: valid_parents,
                    blob_id,
                },
            );
        }
        popped.insert(key.clone());

        let Some(node) = nodes.get(&key) else {
            continue;
        };

        // Fast path: if any parent has the exact same blob ObjectId, this revision
        // did not touch the file content relative to that parent; forward all runs directly.
        if let Some(same_parent) = node.parents.iter().find(|parent_key| {
            entry_cache
                .get(*parent_key)
                .and_then(|entry| entry.as_ref())
                .is_some_and(|(_, p_blob_id)| *p_blob_id == node.blob_id)
        }) {
            if !is_cycle_edge(&nodes, &popped, &key, same_parent) {
                active
                    .entry(same_parent.clone())
                    .or_default()
                    .extend_from(pending);
                enqueue_if_needed(&mut heap, &mut in_heap, change_cache, same_parent);
            }
            continue;
        }

        // Diff against each parent in order; lines matching a parent pass to it.
        if !node.parents.is_empty() {
            let child_bytes = blob_cache.get_or_load(store, &node.blob_id)?;
            if !is_binary_content(&child_bytes) {
                for parent_key in &node.parents {
                    if pending.is_empty() {
                        break;
                    }
                    let Some(Some((_, p_blob_id))) = entry_cache.get(parent_key) else {
                        continue;
                    };
                    let parent_bytes = blob_cache.get_or_load(store, p_blob_id)?;
                    if is_binary_content(&parent_bytes) {
                        continue;
                    }
                    let matched_runs = match_blame_runs(&parent_bytes, &child_bytes);
                    let parent_is_cycle = is_cycle_edge(&nodes, &popped, &key, parent_key);
                    let forwarded = if parent_is_cycle {
                        pending.split_by_matches(&matched_runs, None)
                    } else {
                        let mut dest = PendingLines::default();
                        let did_forward = pending.split_by_matches(&matched_runs, Some(&mut dest));
                        if did_forward {
                            active
                                .entry(parent_key.clone())
                                .or_default()
                                .extend_from(dest);
                        }
                        did_forward
                    };

                    if forwarded {
                        enqueue_if_needed(&mut heap, &mut in_heap, change_cache, parent_key);
                    }
                }
            }
        }

        // Any lines still pending after checking all parents were introduced by `key`.
        if !pending.is_empty() {
            let rev_idx = intern_origin(&mut rev_indices, &mut revs, &mut origin_paths, &key);
            for run in pending.runs {
                raw_runs.push(BlameRun {
                    start: run.target_start,
                    len: run.len,
                    rev_idx,
                });
            }
        }
    }

    // Sort attributed runs by target start and fill any unattributed gaps
    // (defensive fallback for damaged repositories with cycles) with `target_key`.
    raw_runs.sort_unstable_by_key(|r| r.start);
    let mut final_runs: Vec<BlameRun> = Vec::with_capacity(raw_runs.len());
    let mut cursor = 0usize;
    let mut fallback_idx: Option<usize> = None;

    let push_blame_run = |out: &mut Vec<BlameRun>, start: usize, len: usize, rev_idx: usize| {
        if len == 0 {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.rev_idx == rev_idx
            && last.start.saturating_add(last.len) == start
        {
            last.len = last.len.saturating_add(len);
            return;
        }
        out.push(BlameRun {
            start,
            len,
            rev_idx,
        });
    };

    for run in raw_runs {
        if run.start >= blame_len {
            break;
        }
        let end = run.start.saturating_add(run.len).min(blame_len);
        if run.start > cursor {
            let fb = *fallback_idx.get_or_insert_with(|| {
                intern_origin(&mut rev_indices, &mut revs, &mut origin_paths, &target_key)
            });
            push_blame_run(
                &mut final_runs,
                cursor,
                run.start.saturating_sub(cursor),
                fb,
            );
            cursor = run.start;
        }
        if end > cursor {
            push_blame_run(
                &mut final_runs,
                cursor,
                end.saturating_sub(cursor),
                run.rev_idx,
            );
            cursor = end;
        }
    }
    if cursor < blame_len {
        let fb = *fallback_idx.get_or_insert_with(|| {
            intern_origin(&mut rev_indices, &mut revs, &mut origin_paths, &target_key)
        });
        push_blame_run(
            &mut final_runs,
            cursor,
            blame_len.saturating_sub(cursor),
            fb,
        );
    }

    Ok(BlameRuns {
        total_len: blame_len,
        revs,
        origin_paths,
        runs: final_runs,
    })
}

/// Walks the revision DAG lazily in descending `(change.time, rev_id)` order
/// to attribute every line in `target_range` of `path` at `target_rev` to the
/// revision that introduced it, memoizing `Change`, `Tree`, and `BlameNode`
/// lookups across the invocation.
pub fn blame_dag(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    blob_cache: &mut BlobCache,
    target_rev: &ObjectId,
    path: BlamePath<'_>,
    target_range: Range<usize>,
) -> Result<Vec<Option<ObjectId>>, CliError> {
    blame_dag_with_options(
        store,
        change_cache,
        tree_cache,
        blob_cache,
        target_rev,
        path,
        target_range,
        BlameOptions::default(),
    )
}

/// Like [`blame_dag`], with explicit [`BlameOptions`] controlling whether
/// file renames are followed across parent edges.
#[allow(clippy::too_many_arguments)]
pub fn blame_dag_with_options(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    blob_cache: &mut BlobCache,
    target_rev: &ObjectId,
    path: BlamePath<'_>,
    target_range: Range<usize>,
    options: BlameOptions,
) -> Result<Vec<Option<ObjectId>>, CliError> {
    blame_dag_runs_with_options(
        store,
        change_cache,
        tree_cache,
        blob_cache,
        target_rev,
        path,
        target_range,
        options,
    )
    .map(BlameRuns::into_vec)
}

fn join_path_segments(names: &[Vec<u8>]) -> Vec<u8> {
    names.join(&b'/')
}

fn split_path_segments(path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        Vec::new()
    } else {
        path.split(|&b| b == b'/').map(|s| s.to_vec()).collect()
    }
}

fn get_or_load_change(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    rev_id: &ObjectId,
) -> Result<Rc<Change>, CliError> {
    if let Some(cached) = change_cache.get(rev_id) {
        return Ok(Rc::clone(cached));
    }
    let loaded = Rc::new(load_change(store, rev_id)?);
    change_cache.insert(rev_id.clone(), Rc::clone(&loaded));
    Ok(loaded)
}

fn get_or_lookup_entry(
    tree_cache: &mut TreeCache<'_>,
    entry_cache: &mut HashMap<BlameKey, TreeEntry>,
    key: &BlameKey,
    tree_id: &ObjectId,
    folding: NameFolding,
) -> Result<TreeEntry, CliError> {
    if let Some(cached) = entry_cache.get(key) {
        return Ok(cached.clone());
    }
    let segments = split_path_segments(&key.1);
    let entry = tree_path::lookup_cached(tree_cache, tree_id, &segments, folding)?;
    entry_cache.insert(key.clone(), entry.clone());
    Ok(entry)
}

fn enqueue_if_needed(
    heap: &mut BinaryHeap<QueueItem>,
    in_heap: &mut HashSet<BlameKey>,
    change_cache: &HashMap<ObjectId, Rc<Change>>,
    key: &BlameKey,
) {
    if in_heap.insert(key.clone()) {
        let time = change_cache.get(&key.0).map_or(0, |c| c.time);
        heap.push(QueueItem {
            time,
            rev_id: key.0.clone(),
            path: key.1.clone(),
        });
    }
}

/// Returns `true` when forwarding from `child_key` to `parent_key` would close
/// a revision/path cycle in the already-expanded subgraph. Legitimate diamond
/// merges with skewed commit timestamps or diverging paths return `false`
/// because `child_key` is never reachable from `parent_key` in an acyclic DAG.
fn is_cycle_edge(
    nodes: &HashMap<BlameKey, BlameNode>,
    popped: &HashSet<BlameKey>,
    child_key: &BlameKey,
    parent_key: &BlameKey,
) -> bool {
    if !popped.contains(parent_key) {
        return false;
    }
    let mut visited: HashSet<&BlameKey> = HashSet::new();
    let mut stack: Vec<&BlameKey> = vec![parent_key];
    while let Some(curr) = stack.pop() {
        if curr == child_key {
            return true;
        }
        if !visited.insert(curr) {
            continue;
        }
        if let Some(node) = nodes.get(curr) {
            for next in &node.parents {
                stack.push(next);
            }
        }
    }
    false
}

/// Resolves the nearest ancestor `(revision, path)` pairs where the tracked
/// file is a regular or executable file, bridging transparently through
/// `EntryKind::Conflict` ancestors and optionally following renames on demand
/// when a parent tree lacks the active path.
#[allow(clippy::too_many_arguments)]
fn resolve_file_parents(
    store: &dyn ObjectStore,
    change_cache: &mut HashMap<ObjectId, Rc<Change>>,
    tree_cache: &mut TreeCache<'_>,
    entry_cache: &mut HashMap<BlameKey, TreeEntry>,
    child_key: &BlameKey,
    child_tree: &ObjectId,
    child_entry: &Entry,
    direct_parents: &[ObjectId],
    folding: NameFolding,
    find_renames: Option<u8>,
) -> Result<Vec<BlameKey>, CliError> {
    let mut valid_parents = Vec::new();
    let mut added_parents: HashSet<BlameKey> = HashSet::new();
    let mut visited_conflicts: HashSet<BlameKey> = HashSet::new();
    let mut queue: VecDeque<BlameKey> = direct_parents
        .iter()
        .map(|p| (p.clone(), child_key.1.clone()))
        .collect();

    while let Some(cand_key) = queue.pop_front() {
        if &cand_key == child_key {
            continue;
        }
        let cand_change = get_or_load_change(store, change_cache, &cand_key.0)?;
        let Some((p_kind, _)) = get_or_lookup_entry(
            tree_cache,
            entry_cache,
            &cand_key,
            &cand_change.tree,
            folding,
        )?
        else {
            if let Some(threshold) = find_renames
                && let Some(matched) = resolve_rename_source(
                    store,
                    tree_cache,
                    &cand_change.tree,
                    child_tree,
                    child_entry,
                    threshold,
                )?
            {
                let renamed_key: BlameKey = (cand_key.0, matched.old_path);
                if &renamed_key != child_key {
                    entry_cache.insert(
                        renamed_key.clone(),
                        Some((matched.old_entry.kind, matched.old_entry.target)),
                    );
                    if added_parents.insert(renamed_key.clone()) {
                        valid_parents.push(renamed_key);
                    }
                }
            }
            continue;
        };
        match p_kind {
            EntryKind::File | EntryKind::Executable => {
                if added_parents.insert(cand_key.clone()) {
                    valid_parents.push(cand_key);
                }
            }
            EntryKind::Conflict => {
                if visited_conflicts.insert(cand_key.clone()) {
                    for gp in &cand_change.parents {
                        queue.push_back((gp.clone(), cand_key.1.clone()));
                    }
                }
            }
            EntryKind::Directory | EntryKind::Symlink | EntryKind::Submodule => {}
        }
    }

    Ok(valid_parents)
}
